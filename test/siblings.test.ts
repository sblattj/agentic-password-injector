import { afterAll, beforeAll, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkSiblingList, listableHost, parseSiblingHost, registrableDomain, siblingHint, siblingOrigins } from "../src/siblings.ts";
import { fillCredential, fillSmsCode, fillTotp, listCredentials, login, type CodeDeps, type Deps } from "../src/tools.ts";
import type { CodeSource } from "../src/codes/types.ts";
import { CdpError, type Send } from "../src/cdp.ts";
import { keychainClearSiblingHosts, keychainSiblingHosts, keychainStoreSiblingHosts } from "../src/vault/keychain.ts";
import { run as cli } from "../src/sibling-hosts-cli.ts";

// Issue #12: a saved login may also fill on an explicit, stored list of sibling
// hosts on the SAME registrable domain.

const SAVED = "https://online.example.com";
const ARGS = { tabId: "T1", domain: "example.com" };

function deps(o: {
  tab: string; saved?: string; siblings?: string[] | (() => string[]); live?: () => string;
  over?: Partial<Deps>;
}) {
  const spy = { typed: [] as string[], consent: [] as string[], logs: [] as string[] };
  const send = (async (method: string, params: any) => {
    if (method === "Runtime.evaluate" && /input\[type=password\]/.test(params?.expression ?? "")) return { result: { value: true } };
    return { result: {} };
  }) as unknown as Send;
  const d = {
    resolveCredential: async () => ({ cred: { origin: o.saved ?? SAVED, username: "alice", getSecret: () => "pw-SECRET" }, backend: "vivaldi" }),
    resolveSecret: async () => null,
    resolveTarget: async () => ({ wsUrl: "ws://stub", url: o.tab }),
    withConn: async (_w: string, fn: (s: Send) => Promise<unknown>) => fn(send),
    getOrigin: async () => (o.live ? o.live() : o.tab),
    getLoaderId: async () => "L1",
    confirmInjection: async (bound: string) => { spy.consent.push(bound); return true; },
    confirmSecret: async () => true,
    detectLoginFields: async () => ({ user: "#u", pass: "#p" }),
    typeIntoField: async (_s: Send, sel: string) => { spy.typed.push(sel); },
    probeFields: async (_s: Send, attr: string, token: string) =>
      [{ sel: `[${attr}="${token}-0"]`, type: "text", name: "otp", id: "", placeholder: "", label: "", autocomplete: "one-time-code", focused: false }],
    inspectField: async () => ({ type: "password", visible: true }),
    totpCode: () => "123456",
    keychainHasTotp: () => true,
    keychainTotpSeed: () => "JBSWY3DPEHPK3PXP",
    sleep: async () => {},
    log: (l: string) => { spy.logs.push(l); },
    ...(o.siblings ? { siblingHosts: typeof o.siblings === "function" ? o.siblings : () => o.siblings as string[] } : {}),
    ...o.over,
  } as unknown as Deps;
  return { d, spy };
}

// ── The brief's red / green ──────────────────────────────────────────────────

test("red: www. with a login saved for online. and no list is origin_mismatch, nothing typed, no prompt", async () => {
  const { d, spy } = deps({ tab: "https://www.example.com" });
  expect(await login(ARGS, d)).toMatchObject({ filled: false, reason: "origin_mismatch", hint: expect.stringContaining("apinj-sibling-hosts set") });
  expect(spy.typed).toEqual([]);
  expect(spy.consent).toEqual([]);
});

test("red: a list-capable dep that returns no entries changes nothing", async () => {
  const { d } = deps({ tab: "https://www.example.com", siblings: [] });
  expect(await login(ARGS, d)).toMatchObject({ filled: false, reason: "origin_mismatch", hint: expect.stringContaining("apinj-sibling-hosts set") });
});

test("green: www. fills once it is on the credential's list, and the result names the host", async () => {
  const { d, spy } = deps({ tab: "https://www.example.com", siblings: ["www.example.com"] });
  expect(await login(ARGS, d)).toEqual({ filled: true, submitted: false, siblingHost: "www.example.com" });
  expect(spy.typed).toEqual(["#u", "#p"]);
  expect(spy.consent).toEqual(["https://www.example.com"]);
  expect(spy.logs.join("\n")).toContain("sibling host www.example.com matched the stored list for https://online.example.com");
  expect(JSON.stringify(spy.logs)).not.toContain("pw-SECRET");
});

test("green: the saved origin itself still fills with no siblingHost field (unchanged result shape)", async () => {
  const { d } = deps({ tab: SAVED, siblings: ["www.example.com"] });
  expect(await login(ARGS, d)).toEqual({ filled: true, submitted: false });
});

test("green: apex saved, deep sibling host (signin.my.) fills", async () => {
  const { d } = deps({ tab: "https://signin.my.example.com", saved: "https://example.com", siblings: ["signin.my.example.com"] });
  expect(await fillCredential({ ...ARGS, field: "username" }, d)).toEqual({ filled: true, siblingHost: "signin.my.example.com" });
});

test("green: fill_credential password, fill_totp and the code tools all honour the list", async () => {
  const tab = "https://identity.example.com";
  const siblings = ["identity.example.com"];
  expect(await fillCredential({ ...ARGS, field: "password" }, deps({ tab, siblings }).d)).toEqual({ filled: true, siblingHost: "identity.example.com" });
  // fill_totp reports a sibling as siblingHost, never as a TOTP mapping.
  expect(await fillTotp(ARGS, deps({ tab, siblings }).d)).toEqual({ filled: true, siblingHost: "identity.example.com" });
  // fill_sms_code: the code step after the password lands on the same sibling host.
  const now = Date.now();
  const src: CodeSource = { kind: "sms", fetchSince: async () => [{ at: now, sender: "+15550009999", body: "Your example.com code is 731904" }] };
  const asked: string[] = [];
  const c: CodeDeps = { usedCodes: new Map(), sms: () => src, email: () => src, sleep: async () => {}, now: () => now, confirm: async (_k, o) => { asked.push(o); return true; } };
  const k = deps({ tab, siblings });
  expect(await fillSmsCode(ARGS, k.d, c)).toEqual({ filled: true, siblingHost: "identity.example.com" });
  expect(asked).toEqual(["https://identity.example.com"]); // the dialog names where the code lands
  expect(await fillSmsCode(ARGS, deps({ tab }).d, c)).toMatchObject({ filled: false, reason: "origin_mismatch", hint: expect.stringContaining("apinj-sibling-hosts set") });
});

// ── Refusals at fill time ────────────────────────────────────────────────────

test("refused: a host not on the list, even on the same registrable domain", async () => {
  const { d, spy } = deps({ tab: "https://login.example.com", siblings: ["www.example.com"] });
  expect(await login(ARGS, d)).toMatchObject({ filled: false, reason: "origin_mismatch", hint: expect.stringContaining("apinj-sibling-hosts set") });
  expect(spy.consent).toEqual([]);
});

test("refused: another registrable domain that merely contains the name (example.com.evil.test)", async () => {
  const { d } = deps({ tab: "https://example.com.evil.test", siblings: ["example.com.evil.test", "www.example.com"] });
  expect(await login(ARGS, d)).toEqual({ filled: false, reason: "origin_mismatch" });
});

test("refused: a homoglyph lookalike (Cyrillic a, punycode) on the list or in the tab", async () => {
  const look = new URL("https://www.exаmple.com").hostname; // xn--...
  expect(look.startsWith("www.xn--")).toBe(true);
  const { d } = deps({ tab: `https://${look}`, siblings: [look, "www.example.com"] });
  expect(await login(ARGS, d)).toEqual({ filled: false, reason: "origin_mismatch" });
});

test("refused: public-suffix trick, two different sites under co.uk", async () => {
  const { d } = deps({ tab: "https://other.co.uk", saved: "https://bank.co.uk", siblings: ["other.co.uk"] });
  expect(await login(ARGS, d)).toEqual({ filled: false, reason: "origin_mismatch" });
});

test("refused: private suffix, two different sites under github.io", async () => {
  const { d } = deps({ tab: "https://b.github.io", saved: "https://a.github.io", siblings: ["b.github.io"] });
  expect(await login(ARGS, d)).toEqual({ filled: false, reason: "origin_mismatch" });
});

test("refused: http tab on a listed host (siblings are https only)", async () => {
  const { d } = deps({ tab: "http://www.example.com", siblings: ["www.example.com"] });
  expect(await login(ARGS, d)).toEqual({ filled: false, reason: "origin_mismatch" });
});

test("refused: a list stored for a DIFFERENT saved origin is never consulted (the key is the saved origin)", async () => {
  const asked: string[] = [];
  const { d } = deps({ tab: "https://www.example.com", over: { siblingHosts: (o: string) => { asked.push(o); return o === "https://other.example.com" ? ["www.example.com"] : []; } } });
  expect(await login(ARGS, d)).toMatchObject({ filled: false, reason: "origin_mismatch", hint: expect.stringContaining("apinj-sibling-hosts set") });
  expect(asked).toEqual([SAVED]);
});

test("refused: navigating from one listed sibling to another during consent aborts", async () => {
  let n = 0;
  const { d } = deps({
    tab: "https://www.example.com", siblings: ["www.example.com", "login.example.com"],
    live: () => (n++ < 1 ? "https://www.example.com" : "https://login.example.com"),
  });
  expect(await login(ARGS, d)).toEqual({ filled: false, reason: "navigated_during_consent" });
});

test("fault reading the list: the saved origin still fills; a sibling tab reports the fault, not a mismatch", async () => {
  const boom = () => { throw new CdpError("vault_locked", "x"); };
  expect(await login(ARGS, deps({ tab: SAVED, over: { siblingHosts: boom } }).d)).toEqual({ filled: true, submitted: false });
  expect(await login(ARGS, deps({ tab: "https://www.example.com", over: { siblingHosts: boom } }).d)).toEqual({ filled: false, reason: "vault_locked" });
});

test("list_credentials shows sibling_hosts only when there are valid ones", async () => {
  const a = await listCredentials(ARGS, deps({ tab: SAVED, siblings: ["www.example.com", "evil.test"] }).d);
  expect(a.credentials[0].sibling_hosts).toEqual(["www.example.com"]);
  const b = await listCredentials(ARGS, deps({ tab: SAVED }).d);
  expect("sibling_hosts" in b.credentials[0]).toBe(false);
});

// ── Pure checks ──────────────────────────────────────────────────────────────

test("registrableDomain uses the real PSL, private suffixes included, and fails closed", () => {
  expect(registrableDomain("online.example.com")).toBe("example.com");
  expect(registrableDomain("shop.example.co.uk")).toBe("example.co.uk");
  expect(registrableDomain("x.co.uk")).toBe("x.co.uk");
  expect(registrableDomain("a.github.io")).toBe("a.github.io");
  for (const h of ["127.0.0.1", "localhost", "com", "co.uk", "github.io", "", "a..b.com"]) expect(registrableDomain(h)).toBeNull();
});

test("parseSiblingHost takes bare hostnames only", () => {
  expect(parseSiblingHost("WWW.Example.com")).toBe("www.example.com");
  for (const bad of ["*.example.com", "https://www.example.com", "www.example.com:8443", "www.example.com/login", "www.example.com.", "wwẃ.example.com", "", 7, null])
    expect(parseSiblingHost(bad)).toBeNull();
});

test("save-time check: a list entry on another registrable domain refuses the whole list", () => {
  expect(checkSiblingList(SAVED, ["www.example.com", "www.evil.test"])).toEqual({ ok: false, reason: "other_registrable_domain", entry: "www.evil.test" });
  expect(checkSiblingList(SAVED, ["example.com.evil.test"])).toEqual({ ok: false, reason: "other_registrable_domain", entry: "example.com.evil.test" });
  expect(checkSiblingList("https://bank.co.uk", ["other.co.uk"])).toEqual({ ok: false, reason: "other_registrable_domain", entry: "other.co.uk" });
  expect(checkSiblingList("https://a.github.io", ["b.github.io"])).toEqual({ ok: false, reason: "other_registrable_domain", entry: "b.github.io" });
  expect(checkSiblingList(SAVED, ["*.example.com"])).toEqual({ ok: false, reason: "bad_sibling_host", entry: "*.example.com" });
  expect(checkSiblingList(SAVED, ["www.example.com:444"]).ok).toBe(false);
  expect(checkSiblingList(SAVED, ["www.example.com", "WWW.example.com", "online.example.com"])).toEqual({ ok: true, hosts: ["www.example.com"] });
  expect(checkSiblingList("https://bank.co.uk", ["login.bank.co.uk"])).toEqual({ ok: true, hosts: ["login.bank.co.uk"] });
});

test("saved origins that cannot carry a list: http, a port, an IP, localhost", () => {
  for (const o of ["http://localhost", "https://localhost", "https://127.0.0.1", "https://online.example.com:8443", "http://online.example.com", "junk"])
    expect(listableHost(o)).toBeNull();
  expect(siblingOrigins("https://online.example.com:8443", ["www.example.com"])).toEqual([]);
});

test("read-time filter drops hand-edited bad entries one by one, keeps the good ones", () => {
  expect(siblingOrigins(SAVED, ["www.evil.test", "*.example.com", "www.example.com", "www.example.com", "online.example.com"]))
    .toEqual(["https://www.example.com"]);
});

// ── Real `security`, on a throwaway keychain ─────────────────────────────────

const isMac = process.platform === "darwin";
let dir = "", kc = "";
beforeAll(() => {
  if (!isMac) return;
  dir = mkdtempSync(join(tmpdir(), "apinj-sib-"));
  kc = join(dir, "sib.keychain-db");
  execFileSync("security", ["create-keychain", "-p", "apinj-test", kc]);
  execFileSync("security", ["unlock-keychain", "-p", "apinj-test", kc]);
});
afterAll(() => {
  if (!isMac) return;
  try { execFileSync("security", ["delete-keychain", kc]); } catch { /* gone */ }
  rmSync(dir, { recursive: true, force: true });
});
const run = (args: string[]) => execFileSync("security", [...args, kc], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });

test.if(isMac)("keychain round trip: store, read attributes-only, replace, clear", async () => {
  const io = { keychain: kc, run };
  expect(await keychainSiblingHosts(SAVED, io)).toEqual([]);
  expect(await keychainStoreSiblingHosts(SAVED, ["www.example.com", "login.example.com"], io)).toEqual(["www.example.com", "login.example.com"]);
  expect(await keychainSiblingHosts(SAVED, io)).toEqual(["www.example.com", "login.example.com"]);
  await keychainStoreSiblingHosts(SAVED, ["identity.example.com"], io);
  expect(await keychainSiblingHosts(SAVED, io)).toEqual(["identity.example.com"]);
  // Keyed by saved host: another credential's origin sees nothing.
  expect(await keychainSiblingHosts("https://members.example.com", io)).toEqual([]);
  await expect(keychainStoreSiblingHosts(SAVED, ["www.evil.test"], io)).rejects.toThrow();
  expect(await keychainSiblingHosts(SAVED, io)).toEqual(["identity.example.com"]);
  expect(await keychainClearSiblingHosts(SAVED, io)).toBe(true);
  expect(await keychainSiblingHosts(SAVED, io)).toEqual([]);
});

test.if(isMac)("CLI: set refuses another registrable domain and writes nothing; set/show/clear work", async () => {
  const out: string[] = [], err: string[] = [];
  const io = { run };
  const c = (a: string[]) => cli([...a, "--keychain", kc], io, (s) => out.push(s), (s) => err.push(s));
  expect(await c(["set", SAVED, "www.example.com", "www.evil.test"])).toBe(1);
  expect(err.pop()).toBe("refused: other_registrable_domain (www.evil.test)");
  expect(await keychainSiblingHosts(SAVED, { keychain: kc, run })).toEqual([]);
  expect(await c(["set", "https://bank.co.uk", "other.co.uk"])).toBe(1);
  expect(await c(["set", SAVED, "*.example.com"])).toBe(1);
  expect(await c(["set", SAVED, "www.example.com"])).toBe(0);
  expect(out.pop()).toBe("stored https://online.example.com hosts=www.example.com");
  expect(await c(["show", SAVED])).toBe(0);
  expect(out.pop()).toBe("https://online.example.com hosts=www.example.com");
  expect(await c(["clear", SAVED])).toBe(0);
  expect(out.pop()).toBe("cleared https://online.example.com");
});

// ── Issue #20: origin_mismatch on a same-site host points to the list ────────

test("issue #20: a same-site unlisted tab gets a hint naming the exact command, with listed hosts kept", async () => {
  const { d, spy } = deps({ tab: "https://login.example.com", siblings: ["www.example.com"] });
  const r = await login(ARGS, d);
  expect(r.filled).toBe(false);
  expect(r.reason).toBe("origin_mismatch");
  expect(r.hint).toContain("apinj-sibling-hosts set https://online.example.com www.example.com login.example.com");
  expect(r.hint).toContain("bun <checkout>/src/sibling-hosts-cli.ts set https://online.example.com www.example.com login.example.com");
  // The hint changes nothing: still refused, nothing typed, no prompt.
  expect(spy.typed).toEqual([]);
  expect(spy.consent).toEqual([]);
});

test("issue #20: an apex-saved login and an account. sign-in host: hint, and the listed host then fills", async () => {
  const saved = { over: { resolveCredential: async () => ({ cred: { origin: "https://example.com", username: "alice", getSecret: () => "pw" }, backend: "keychain" as const }) } };
  const before = await fillCredential({ ...ARGS, field: "username" }, deps({ tab: "https://account.example.com", ...saved }).d);
  expect(before).toMatchObject({ filled: false, reason: "origin_mismatch" });
  expect(before.hint).toContain("apinj-sibling-hosts set https://example.com account.example.com");
  const after = await fillCredential({ ...ARGS, field: "username" }, deps({ tab: "https://account.example.com", siblings: ["account.example.com"], ...saved }).d);
  expect(after).toEqual({ filled: true, siblingHost: "account.example.com" });
});

test("issue #20 control: another site's tab, a lookalike, an http tab and a public-suffix neighbour get no hint", async () => {
  for (const tab of ["https://example.com.evil.test", "https://evil.test", "http://www.example.com", "https://www.example.com:8443"]) {
    expect(await login(ARGS, deps({ tab }).d)).toEqual({ filled: false, reason: "origin_mismatch" });
  }
});

test("issue #20: siblingHint unit rules", () => {
  expect(siblingHint("https://www.example.com", SAVED, [])).toContain("set https://online.example.com www.example.com");
  expect(siblingHint("https://online.example.com", SAVED, [])).toBeUndefined(); // the saved host itself
  expect(siblingHint("https://www.other.com", SAVED, [])).toBeUndefined();
  expect(siblingHint("https://b.github.io", "https://a.github.io", [])).toBeUndefined();
  expect(siblingHint("https://www.example.com", "http://localhost:3000", [])).toBeUndefined();
  expect(siblingHint("not a url", SAVED, [])).toBeUndefined();
  // A hand-edited bad entry on the stored list is not carried into the command.
  expect(siblingHint("https://www.example.com", SAVED, ["evil.test", "login.example.com"])).toContain("set https://online.example.com login.example.com www.example.com");
});
