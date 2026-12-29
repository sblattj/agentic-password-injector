// Issue #22: the Bitwarden backend over `bw serve`, against a stub server that
// behaves like bw 2026.11.x: list carries every secret, locked = 400, the vault
// stays unlocked until POST /lock. No real `bw`, no Keychain, runs on CI.
import { afterAll, beforeEach, expect, test } from "bun:test";
import {
  BitwardenVault, bitwardenLookupWith, listReviver, normalizeTotpSeed, parseItemList, readBwConfig,
  type BwIo, type BwRequest,
} from "../src/vault/bitwarden.ts";
import { parseStoreOrder, productionBackends, resolveCredentialWith, DEFAULT_STORE_ORDER } from "../src/vault/index.ts";
import { fillCredential, fillTotp, listCredentials, login, type Deps } from "../src/tools.ts";
import { totpCode } from "../src/totp.ts";
import { keychainBwMasterPassword, keychainLookup, keychainSecret } from "../src/vault/keychain.ts";
import type { Send } from "../src/cdp.ts";

// Sentinels: none of these may ever appear in anything a lookup returns.
const PW1 = "SENTINEL-PW-ONE";
const PW2 = "SENTINEL-PW-TWO";
const SEED = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"; // RFC 6238 SHA-1 test key "12345678901234567890"
const SENTINELS = [PW1, PW2, SEED, "SENTINEL-NOTE", "SENTINEL-FIELD", "SENTINEL-HIST", "SENTINEL-FIDO", "SENTINEL-CIPHERKEY", "SENTINEL-SESSION"];
const MASTER = "SENTINEL-MASTER";

const ID1 = "53216e9e-1b33-45a2-8629-b51f016b5c1a";
const ID2 = "f5119e51-1b7f-43fe-bf4d-b51f016bd27c";
const ID3 = "9089079e-c51d-427f-acad-b51f016bf33f";

function item(id: string, user: string, uri: string, pw: string, totp: string | null) {
  return {
    object: "item", id, type: 1, name: `Dummy ${user}`, key: "SENTINEL-CIPHERKEY", notes: "SENTINEL-NOTE",
    fields: [{ name: "f", value: "SENTINEL-FIELD", type: 1 }],
    passwordHistory: [{ password: "SENTINEL-HIST", lastUsedDate: "x" }],
    login: {
      uris: [{ match: null, uri }], username: user, password: pw, totp,
      fido2Credentials: [{ keyValue: "SENTINEL-FIDO" }], passwordRevisionDate: null,
    },
  };
}
let ITEMS: any[] = [
  item(ID1, "agent-dummy-1", "https://example.com", PW1, null),
  item(ID2, "agent-dummy-2", "https://login.example.org/path", PW2, null),
  item(ID3, "agent-dummy-totp", "https://example.net", PW1, `otpauth://totp/x?secret=${SEED}&issuer=x`),
  { object: "item", id: "00000000-0000-4000-8000-000000000000", type: 2, name: "a note", notes: "SENTINEL-NOTE" },
];

// ── the stub `bw serve` ─────────────────────────────────────────────────────
let unlocked = false;
let log: string[] = [];
let failItemRead = false;
let failLock = false;
const stub = Bun.serve({
  hostname: "127.0.0.1", port: 0,
  async fetch(req) {
    const u = new URL(req.url);
    log.push(`${req.method} ${u.pathname}`);
    const ok = (data: unknown) => Response.json({ success: true, data });
    if (req.method === "POST" && u.pathname === "/unlock") {
      const b = await req.json() as { password?: string };
      if (b.password !== MASTER) return Response.json({ success: false, message: "Invalid master password." }, { status: 400 });
      unlocked = true;
      return ok({ object: "message", title: "Your vault is now unlocked!", raw: "SENTINEL-SESSION" });
    }
    if (req.method === "POST" && u.pathname === "/lock") {
      if (failLock) return new Response("no", { status: 500 });
      unlocked = false; return ok({ object: "message" });
    }
    if (!unlocked) return Response.json({ success: false, message: "Vault is locked." }, { status: 400 });
    if (req.method === "POST" && u.pathname === "/sync") return ok({ object: "message" });
    if (u.pathname === "/list/object/items") {
      const q = u.searchParams.get("url");
      const host = q ? new URL(q).hostname : null;
      const data = ITEMS.filter((i: any) => !host || (i.login?.uris ?? []).some((x: any) => new URL(/:\/\//.test(x.uri) ? x.uri : `https://${x.uri}`).hostname.endsWith(host)));
      return ok({ object: "list", data });
    }
    const m = u.pathname.match(/^\/object\/item\/(.+)$/);
    if (m) {
      if (failItemRead) return new Response("boom", { status: 500 });
      const it = ITEMS.find((i) => i.id === m[1]);
      return it ? ok(it) : Response.json({ success: false }, { status: 404 });
    }
    return new Response("?", { status: 404 });
  },
});
afterAll(() => stub.stop(true));

const request: BwRequest = async (method, path, body) => {
  try {
    const r = await fetch(`http://127.0.0.1:${stub.port}${path}`, { method, body: body === undefined ? undefined : JSON.stringify(body), headers: body === undefined ? {} : { "content-type": "application/json" } });
    return { status: r.status, text: await r.text() };
  } catch { return { status: 0, text: "" }; }
};
let kills = 0;
let serverCalls = 0;
function io(over: Partial<BwIo> = {}): BwIo {
  return { server: async () => { serverCalls++; return request; }, kill: () => { kills++; unlocked = false; }, masterPassword: async () => MASTER, ...over };
}
const vault = (over: Partial<BwIo> = {}) => new BitwardenVault(io(over), { syncEveryMs: 0 });

beforeEach(() => { unlocked = false; log = []; failItemRead = false; failLock = false; kills = 0; serverCalls = 0; });

const noSentinel = (v: unknown) => { const s = JSON.stringify(v); for (const x of SENTINELS) expect(s).not.toContain(x); };

// ── parse time ──────────────────────────────────────────────────────────────

test("parseItemList: every secret-bearing field is gone, has_totp survives as a boolean", () => {
  const text = JSON.stringify({ success: true, data: { object: "list", data: ITEMS } });
  const out = parseItemList(text);
  noSentinel(out);
  expect(out.map((i) => i.id)).toEqual([ID1, ID2, ID3]); // the note (type 2) is not a login
  expect(out.find((i) => i.id === ID3)!.hasTotp).toBe(true);
  expect(out.find((i) => i.id === ID1)!.hasTotp).toBe(false);
  expect(Object.keys(out[0]!).sort()).toEqual(["hasTotp", "id", "name", "uris", "username"]);
});

test("parseItemList: a reply that is not a success list is a fault, not an empty list", () => {
  expect(() => parseItemList("not json")).toThrow();
  expect(() => parseItemList(JSON.stringify({ success: false }))).toThrow();
});

// ── the lookup: metadata only, locked after ─────────────────────────────────

test("lookup returns metadata, binds the matched URI's origin, never fetches an item, and locks", async () => {
  const v = vault();
  const c = await bitwardenLookupWith(v, "example.org", {});
  expect(c).not.toBeNull();
  expect(c!.origin).toBe("https://login.example.org");
  expect(c!.username).toBe("agent-dummy-2");
  noSentinel({ origin: c!.origin, username: c!.username, hasTotp: c!.hasTotp });
  expect(log).toEqual(["POST /unlock", "POST /sync", "GET /list/object/items", "POST /lock"]);
  expect(unlocked).toBe(false);
});

test("lookup: the injector's own matcher decides, a look-alike host is a miss", async () => {
  ITEMS.push(item("11111111-1111-4111-8111-111111111111", "evil", "https://evilexample.com", "x", null));
  try {
    const c = await bitwardenLookupWith(vault(), "example.com", {});
    expect(c!.username).toBe("agent-dummy-1");
  } finally { ITEMS.pop(); }
});

test("lookup: name selects by username; two hits with no name is a fault, never a first pick", async () => {
  ITEMS.push(item("22222222-2222-4222-8222-222222222222", "second", "https://example.com/login", "x", null));
  try {
    await expect(bitwardenLookupWith(vault(), "example.com", {})).rejects.toMatchObject({ code: "vault_error" });
    expect(unlocked).toBe(false);
    const c = await bitwardenLookupWith(vault(), "example.com", { name: "second" });
    expect(c!.username).toBe("second");
    expect(await bitwardenLookupWith(vault(), "example.com", { name: "nobody" })).toBeNull();
  } finally { ITEMS.pop(); }
});

test("bw not installed is a miss; a wrong master password is vault_locked", async () => {
  expect(await bitwardenLookupWith(vault({ server: async () => null }), "example.com", {})).toBeNull();
  await expect(bitwardenLookupWith(vault({ masterPassword: async () => "wrong" }), "example.com", {})).rejects.toMatchObject({ code: "vault_locked" });
  expect(log).toEqual(["POST /unlock", "POST /lock"]);
  expect(unlocked).toBe(false);
});

test("an unlock with no answer kills the serve instead of trusting a later /lock", async () => {
  // The unlock may still land after a /lock that said 200; only a kill is sure.
  const slow: BwRequest = async (m, p, b) => (p === "/unlock" ? (await request(m, p, b), { status: 0, text: "" }) : request(m, p, b));
  await expect(bitwardenLookupWith(vault({ server: async () => slow }), "example.com", {})).rejects.toMatchObject({ code: "vault_error" });
  expect(kills).toBe(1);
  expect(log).toEqual(["POST /unlock"]);
});

test("serve unreachable is vault_error, not a miss", async () => {
  const dead: BwRequest = async () => ({ status: 0, text: "" });
  await expect(bitwardenLookupWith(vault({ server: async () => dead }), "example.com", {})).rejects.toMatchObject({ code: "vault_error" });
});

// ── the secret: after the gate, by id, locked after (and on error) ──────────

test("getSecret fetches by id in its own cycle and locks", async () => {
  const c = await bitwardenLookupWith(vault(), "example.com", {});
  log = [];
  expect(await c!.getSecret()).toBe(PW1);
  expect(log).toEqual(["POST /unlock", `GET /object/item/${ID1}`, "POST /lock"]);
  expect(unlocked).toBe(false);
});

test("an item read error still locks the vault", async () => {
  const c = await bitwardenLookupWith(vault(), "example.com", {});
  failItemRead = true;
  await expect(Promise.resolve(c!.getSecret())).rejects.toMatchObject({ code: "vault_error" });
  expect(log.at(-1)).toBe("POST /lock");
  expect(unlocked).toBe(false);
});

test("a lock that fails kills the server (a restarted serve is locked)", async () => {
  failLock = true;
  await bitwardenLookupWith(vault(), "example.com", {}).catch(() => {});
  expect(kills).toBe(1);
  expect(unlocked).toBe(false);
});

test("an item edited off its bound origin between lookup and fill is refused", async () => {
  const c = await bitwardenLookupWith(vault(), "example.com", {});
  const saved = ITEMS[0]!.login.uris[0]!.uri;
  ITEMS[0]!.login.uris[0]!.uri = "https://attacker.example";
  try {
    await expect(Promise.resolve(c!.getSecret())).rejects.toMatchObject({ code: "vault_error" });
    expect(unlocked).toBe(false);
  } finally { ITEMS[0]!.login.uris[0]!.uri = saved; }
});

test("an item edited to another username between lookup and fill is refused", async () => {
  const c = await bitwardenLookupWith(vault(), "example.com", {});
  const saved = ITEMS[0]!.login.username;
  ITEMS[0]!.login.username = "someone-else";
  try {
    await expect(Promise.resolve(c!.getSecret())).rejects.toMatchObject({ code: "vault_error" });
    expect(unlocked).toBe(false);
  } finally { ITEMS[0]!.login.username = saved; }
});

test("a bare-host URI (Bitwarden reads it as https) matches and binds https", async () => {
  ITEMS.push(item("33333333-3333-4333-8333-333333333333", "bare", "bare.example.io", PW2, null));
  try {
    const c = await bitwardenLookupWith(vault(), "bare.example.io", {});
    expect(c!.origin).toBe("https://bare.example.io");
    expect(await c!.getSecret()).toBe(PW2);
  } finally { ITEMS.pop(); }
});

test("concurrent calls are serialized: no call's lock lands inside another's read", async () => {
  const v = vault();
  const c = await bitwardenLookupWith(v, "example.com", {});
  log = [];
  await Promise.all([c!.getSecret(), bitwardenLookupWith(v, "example.net", {}), c!.getSecret()]);
  // Every unlock is followed by its own call and lock before the next unlock.
  const unlocks = log.map((l, i) => (l === "POST /unlock" ? i : -1)).filter((i) => i >= 0);
  for (const i of unlocks) expect(log[i - 1] === undefined || log[i - 1] === "POST /lock").toBe(true);
  expect(log.at(-1)).toBe("POST /lock");
});

// ── TOTP ────────────────────────────────────────────────────────────────────

test("TOTP: the seed from an otpauth URI computes the RFC 6238 vector locally", async () => {
  const c = await bitwardenLookupWith(vault(), "example.net", {});
  expect(c!.hasTotp).toBe(true);
  const seed = await c!.getTotpSeed!();
  expect(seed).toBe(SEED);
  expect(totpCode(seed!, 59)).toBe("287082"); // RFC 6238 SHA-1, T=59, last 6 of 94287082
  expect(totpCode(seed!, 1111111109)).toBe("081804"); // 07081804
  expect(unlocked).toBe(false);
});

test("normalizeTotpSeed: bare base32 passes; unsupported or junk is refused, never guessed", () => {
  expect(normalizeTotpSeed("gezd gnbv gy3t qojq")).toBe("GEZDGNBVGY3TQOJQ");
  const K = "GEZDGNBVGY3TQOJQ";
  expect(normalizeTotpSeed(`otpauth://totp/x?SECRET=${K}&Issuer=x`)).toBe(K);
  for (const bad of [
    "not-base32!", "A", "GEZDGNBVGY3TQOJ", "", "steam://ABC1",
    `otpauth://totp/x?secret=${K}&digits=8`, `otpauth://totp/x?secret=${K}&algorithm=SHA256`,
    `otpauth://totp/x?secret=${K}&Digits=8`, `otpauth://totp/x?secret=${K}&Algorithm=SHA256`, `otpauth://totp/x?secret=${K}&PERIOD=60`,
    `otpauth://totp/x?secret=${K}&digits=6&digits=8`, `otpauth://totp/x?secret=${K}&encoder=steam`,
    `otpauth://hotp/x?secret=${K}`,
  ]) {
    expect(() => normalizeTotpSeed(bad)).toThrow();
  }
});

test("a Bitwarden login with no seed carries no TOTP fields, so the Keychain seed path still applies", async () => {
  const c = await bitwardenLookupWith(vault(), "example.com", {});
  expect(c!.hasTotp).toBeUndefined();
  expect(c!.getTotpSeed).toBeUndefined();
});

// ── off by default ──────────────────────────────────────────────────────────

test("setting off: bitwarden is not in the default order and production wiring has no slot to call", async () => {
  expect(DEFAULT_STORE_ORDER).not.toContain("bitwarden");
  let calls = 0;
  const spy = async () => { calls++; return null; };
  const off = productionBackends(parseStoreOrder(undefined), spy);
  expect("bitwarden" in off).toBe(false);
  const offExplicit = productionBackends(parseStoreOrder("helium,vivaldi"), spy);
  expect("bitwarden" in offExplicit).toBe(false);
  const r = await resolveCredentialWith({ ...off, helium: async () => null, vivaldi: async () => null, keychain: async () => null }, "example.com", {}, parseStoreOrder(undefined));
  expect(r).toEqual({ found: false, tried: ["helium", "vivaldi", "keychain"] });
  expect(calls).toBe(0);
  const on = productionBackends(parseStoreOrder("bitwarden,helium"), spy);
  expect(typeof on.bitwarden).toBe("function");
});

test("importing the modules starts nothing: no serve, no signal or exit hooks", () => {
  // A fresh process, so this test's own stub and imports cannot mask it. realBwIo
  // installs the hooks; if anything ran it at import, the counts would be > 0.
  const code = `await import("./src/tools.ts"); await import("./src/vault/index.ts");` +
    `console.log(JSON.stringify(["SIGTERM","SIGINT","SIGHUP","exit"].map((s) => process.listenerCount(s))));`;
  const r = Bun.spawnSync(["bun", "-e", code], { cwd: `${import.meta.dir}/..`, env: { PATH: process.env.PATH ?? "", HOME: process.env.HOME ?? "" } });
  expect(r.exitCode).toBe(0);
  expect(JSON.parse(r.stdout.toString().trim().split("\n").at(-1)!)).toEqual([0, 0, 0, 0]);
});

test("the master password lives under apinj-bw:, a namespace no fill tool reads", async () => {
  const seen: string[][] = [];
  const run = (args: string[]) => { seen.push(args); if (args.includes("apinj-bw:bitwarden-agent")) return "SENTINEL-MASTER\n"; const e: any = new Error("nf"); e.status = 44; e.stderr = "could not be found"; throw e; };
  expect(await keychainBwMasterPassword("bitwarden-agent", { run })).toBe(MASTER);
  // The fill-side lookups for the same name never reach the apinj-bw: entry.
  expect(await keychainLookup("bitwarden-agent", { run })).toBeNull();
  expect(await keychainSecret("bitwarden-agent", { run })).toBeNull();
  expect(seen.filter((a) => a.includes("apinj-bw:bitwarden-agent")).length).toBe(1);
});

test("listReviver alone drops every secret key (not only the allowlist after it)", () => {
  const raw = JSON.stringify({ success: true, data: { data: ITEMS } });
  const parsed = JSON.parse(raw, listReviver);
  noSentinel(parsed);
  expect(parsed.data.data[2].login.totp).toBe(true);
});

test("readBwConfig: an app data dir is required, so bw's default profile is never used", () => {
  expect(() => readBwConfig({}, () => "/x/bw")).toThrow();
  expect(() => readBwConfig({ APINJ_BW_APPDATA_DIR: "relative" }, () => "/x/bw")).toThrow();
  const c = readBwConfig({ APINJ_BW_APPDATA_DIR: "/tmp/a" }, () => null);
  expect(c).toMatchObject({ bin: null, appDataDir: "/tmp/a", passwordEntry: "bitwarden-agent", syncEveryMs: 300_000 });
});

// ── through the tools layer ─────────────────────────────────────────────────

function deps(tabOrigin: string, typed: string[], v: BitwardenVault): Deps {
  const send: Send = (async () => ({ result: {} })) as Send;
  const d: Partial<Deps> = {
    resolveCredential: (domain: string, opts: { name?: string }) => resolveCredentialWith({ bitwarden: (d, o) => bitwardenLookupWith(v, d, o), keychain: async () => null }, domain, opts, ["bitwarden"]),
    resolveSecret: async () => null,
    resolveTarget: async () => ({ wsUrl: "ws://stub", url: `${tabOrigin}/login` }),
    withConn: async (_ws: string, fn: (s: Send) => Promise<unknown>) => fn(send),
    getOrigin: async () => tabOrigin,
    getLoaderId: async () => "LOADER-1",
    confirmInjection: async () => true,
    confirmSecret: async () => true,
    detectLoginFields: async () => ({ user: "#u", pass: "#p" }),
    typeIntoField: async (_s: Send, _sel: string, value: string) => { typed.push(value); },
    probeFields: async () => [],
    inspectField: async () => ({}),
    totpCode: (seed: string) => totpCode(seed),
    keychainHasTotp: () => { throw new Error("keychain must not be asked for a Bitwarden cred"); },
    keychainTotpSeed: () => { throw new Error("keychain must not be asked for a Bitwarden cred"); },
    sleep: async () => {},
  } as unknown as Partial<Deps>;
  return d as Deps;
}

test("login: fills on the bound origin, and the vault is locked after the fill", async () => {
  const typed: string[] = [];
  const r = await login({ tabId: "T1", domain: "example.com" }, deps("https://example.com", typed, vault()));
  expect(r).toMatchObject({ filled: true });
  expect(typed).toEqual(["agent-dummy-1", PW1]);
  expect(log.filter((l) => l.startsWith("GET /object/item/")).length).toBe(1);
  expect(log.at(-1)).toBe("POST /lock");
  expect(unlocked).toBe(false);
});

test("login on a mismatched origin never fetches the item, and the vault is locked", async () => {
  const typed: string[] = [];
  const r = await login({ tabId: "T1", domain: "example.com" }, deps("https://evil.example.net", typed, vault()));
  expect(r).toEqual({ filled: false, reason: "origin_mismatch" });
  expect(typed).toEqual([]);
  expect(log.some((l) => l.startsWith("GET /object/item/"))).toBe(false);
  expect(unlocked).toBe(false);
});

test("fill_credential password: a read error is reported and the vault is still locked", async () => {
  const typed: string[] = [];
  failItemRead = true;
  const r = await fillCredential({ tabId: "T1", domain: "example.com", field: "password" }, deps("https://example.com", typed, vault()));
  expect(r).toEqual({ filled: false, reason: "vault_error" });
  expect(typed).toEqual([]);
  expect(unlocked).toBe(false);
});

test("list_credentials: has_totp from Bitwarden metadata, no item fetch, no secret in the result", async () => {
  const out = await listCredentials({ domain: "example.net" }, deps("https://example.net", [], vault()));
  expect(out.credentials).toEqual([{ origin: "https://example.net", username: "agent-dummy-totp", backend: "bitwarden", has_totp: true }]);
  noSentinel(out);
  expect(log.some((l) => l.startsWith("GET /object/item/"))).toBe(false);
  expect(unlocked).toBe(false);
});

test("fill_totp: a seed that cannot be used types nothing", async () => {
  const typed: string[] = [];
  const saved = ITEMS[2]!.login.totp;
  ITEMS[2]!.login.totp = `otpauth://totp/x?secret=${SEED}&Digits=8`;
  try {
    const r = await fillTotp({ tabId: "T1", domain: "example.net", selector: "#otp" }, deps("https://example.net", typed, vault()));
    expect(r).toEqual({ filled: false, reason: "bad_totp_seed" });
    expect(typed).toEqual([]);
    expect(unlocked).toBe(false);
  } finally { ITEMS[2]!.login.totp = saved; }
});

test("fill_totp: types a locally computed code from the Bitwarden seed, then the vault is locked", async () => {
  const typed: string[] = [];
  const r = await fillTotp({ tabId: "T1", domain: "example.net", selector: "#otp" }, deps("https://example.net", typed, vault()));
  expect(r).toEqual({ filled: true });
  expect(typed.length).toBe(1);
  expect(typed[0]).toMatch(/^\d{6}$/);
  expect(typed[0]).not.toContain(SEED);
  expect(unlocked).toBe(false);
});
