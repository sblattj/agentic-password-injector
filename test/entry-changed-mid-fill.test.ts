// test/entry-changed-mid-fill.test.ts
//
// A saved entry that comes to belong to another site or user while a fill is
// under way must end the fill with nothing typed.
//
// Everything is made up: an in-memory store (or a temp file store) stands in for
// the Keychain, and the tab is a stub that records what was typed.
import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { passkeyLogin, REAL_PASSKEY_DEPS, type PasskeyDeps } from "../src/passkeys.ts";
import { fillCredential, fillSecret, fillTotp, login, REAL_DEPS, type Deps } from "../src/tools.ts";
import { resolveCredentialWith } from "../src/vault/index.ts";
import * as K from "../src/vault/keychain.ts";
import { passkeyLookup, passkeyStore, type PasskeyRecord } from "../src/vault/passkey.ts";
import { FileStore, LibsecretStore, runCompat, runCompatStdin, type SecretStore } from "../src/vault/store.ts";

const A = "https://a.example.com";
const B = "https://b.example.net";
const SEED_A = "JBSWY3DPEHPK3PXP";
const SEED_B = "KRSXG5CTMVRXEZLU";

type Item = { service: string; account: string | null; comment: string; secret: string };

/** First match wins and (service, account) is unique, like the Keychain. */
class MemoryStore implements SecretStore {
  readonly kind = "file" as const;
  items: Item[] = [];
  private at(s: string, a?: string) { return this.items.findIndex((i) => i.service === s && (a === undefined || i.account === a)); }
  find(s: string, a?: string) { return this.items[this.at(s, a)] ?? null; }
  read(s: string, a?: string) { return this.items[this.at(s, a)]?.secret ?? null; }
  add(it: Item, update: boolean) {
    const i = this.at(it.service, it.account ?? undefined);
    if (i >= 0 && !update) throw Object.assign(new Error("duplicate"), { status: 45 });
    if (i >= 0) this.items[i] = it; else this.items.push(it);
  }
  remove(s: string, a?: string) { const i = this.at(s, a); if (i >= 0) this.items.splice(i, 1); return i >= 0; }
  list() { return this.items; }
}

type When = "consent" | "search" | "before secret" | "after secret";
interface World {
  store: SecretStore;
  typed: string[];
  /** Runs `act` once, at that point of the next fill. */
  on(when: When, act: () => unknown): void;
  deps: Deps;
  passkeys: PasskeyDeps;
  /** CDP methods sent to the tab. */
  sent: string[];
  save: typeof K.keychainStore;
}

function tab(hit: (w: When) => Promise<void>, typed: string[]) {
  const box = { sel: "#x", type: "text", name: "otp", id: "", placeholder: "", label: "", autocomplete: "one-time-code", focused: false };
  return {
    resolveTarget: async () => ({ wsUrl: "x", url: "" }),
    withConn: async (_: string, f: any) => f(async () => ({})),
    getOrigin: async () => A,
    getLoaderId: async () => "L",
    confirmInjection: async () => { await hit("consent"); return true; },
    confirmSecret: async () => { await hit("consent"); return true; },
    detectLoginFields: async () => { await hit("search"); return { user: "#u", pass: "#p" }; },
    probeFields: async (_s: any, _a: any, _t: any, o?: { includePassword?: boolean }) => { await hit("search"); return [o?.includePassword ? { ...box, type: "password" } : box]; },
    inspectField: async () => ({ type: "password", visible: true }),
    typeIntoField: async (_s: any, _f: any, v: string, guard?: () => Promise<void>) => { await guard?.(); typed.push(v); },
    totpCode: (seed: string) => `code-of-${seed}`,
    siblingHosts: undefined, scanFrames: undefined, drawHiddenForm: undefined, front: undefined, log: () => {},
  };
}

const RECORD: PasskeyRecord = { credentialId: "AAAA", rpId: "example.com", privateKey: "a2V5QQ==", userHandle: "", signCount: 1 };

function world(kind: "memory" | "file", file?: string): World {
  const hooks = new Map<When, () => unknown>();
  const hit = async (w: When) => { const h = hooks.get(w); hooks.delete(w); await h?.(); };
  const typed: string[] = [], sent: string[] = [];
  const store: SecretStore = kind === "memory" ? new MemoryStore() : new FileStore(file!);
  // Memory: every `security` run can be hooked. File: the functions run exactly as
  // the server wires them, down to the platform-neutral store runner.
  const run = async (args: string[]) => {
    const secret = args.includes("-w");
    if (secret) await hit("before secret");
    const out = runCompat(args, () => store);
    if (secret) await hit("after secret");
    return out;
  };
  const io = kind === "memory" ? { run, runStdin: async (l: string) => runCompatStdin(l, () => store) } : {};
  const mem: Partial<Deps> = kind === "file" ? {} : {
    resolveSecret: (n) => K.keychainSecret(n, io),
    keychainHasTotp: (n) => K.keychainHasTotp(n, io),
    keychainTotpSeed: (n: string, ...seen: any[]) => (K.keychainTotpSeed as any)(n, io, ...seen),
    keychainTotpEntry: (n, a?: string) => (K.keychainTotpEntry as any)(n, io, a),
    keychainTotpName: (d, n) => K.keychainTotpName(d, n, io),
    keychainTotpNameForLogin: (d, u, o) => K.keychainTotpNameForLogin(d, u, o, io),
  };
  const deps = {
    ...REAL_DEPS, ...mem, ...tab(hit, typed),
    resolveCredential: (d: string, o: { name?: string }) => resolveCredentialWith({ keychain: (n) => K.keychainLookup(n, io) }, d, o, []),
  } as unknown as Deps;
  let count = 1;
  const send = async (method: string) => {
    sent.push(method);
    if (method === "Runtime.evaluate") return { result: { value: "visible" } };
    if (method === "WebAuthn.addVirtualAuthenticator") return { authenticatorId: "1" };
    if (method === "WebAuthn.getCredentials") return { credentials: [{ credentialId: "AAAA", privateKey: "", signCount: ++count }] };
    return {};
  };
  const passkeys = {
    ...REAL_PASSKEY_DEPS,
    resolveTarget: async () => ({ wsUrl: "x", url: "" }), withConn: async (_: string, f: any) => f(send),
    getOrigin: async () => A, getLoaderId: async () => "L",
    confirm: async () => { await hit("consent"); return true; },
    ...(kind === "memory" ? { lookup: (n: string) => passkeyLookup(n, io), store: (n: string, o: string, r: PasskeyRecord, p: any) => passkeyStore(n, o, r, p, io) } : {}),
  } as PasskeyDeps;
  return { store, typed, sent, deps, passkeys, on: (w, a) => { hooks.set(w, a); }, save: (c, o) => K.keychainStore(c, o, io) };
}

let dir = "";
const saved = { ...process.env };
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "apinj-mid-"));
  Object.assign(process.env, { APINJ_SECRET_STORE: "file", APINJ_SECRET_STORE_FILE: join(dir, "s.json"), APINJ_STORE_PASSPHRASE: "made up" });
});
afterEach(() => {
  for (const k of ["APINJ_SECRET_STORE", "APINJ_SECRET_STORE_FILE", "APINJ_STORE_PASSPHRASE"]) {
    if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k];
  }
  rmSync(dir, { recursive: true, force: true });
});

const SVC = "apinj:x";
const alice: Item = { service: SVC, account: "alice", comment: `${A} sel=allow`, secret: "pw-A" };
const REFUSED = { filled: false, reason: "vault_error" };

const fills: Record<string, { go: (w: World) => Promise<unknown>; types: (pw: string) => string[] }> = {
  login: { go: (w) => login({ tabId: "T1", domain: "a.example.com", name: "x" }, w.deps), types: (pw) => ["alice", pw] },
  "fill_credential password": { go: (w) => fillCredential({ tabId: "T1", domain: "a.example.com", name: "x", field: "password" }, w.deps), types: (pw) => [pw] },
  "fill_credential username": { go: (w) => fillCredential({ tabId: "T1", domain: "a.example.com", name: "x", field: "username" }, w.deps), types: () => ["alice"] },
  fill_secret: { go: (w) => fillSecret({ tabId: "T1", name: "x" }, w.deps), types: (pw) => [pw] },
};

/** What the entry turns into. */
const changes: Record<string, (w: World) => unknown> = {
  "another site and user, by save_credential": (w) => w.save({ name: "x", origin: B, username: "bob", password: "pw-B" }, { replace: { account: "alice" } }),
  "another site, same user, by save_credential": (w) => w.save({ name: "x", origin: B, username: "alice", password: "pw-B" }, { replace: { account: "alice" } }),
  "another user on the same site, by save_credential": (w) => w.save({ name: "x", origin: A, username: "bob", password: "pw-B" }, { replace: { account: "alice" } }),
  "another site and user, by another process": (w) => { w.store.remove(SVC); w.store.add({ ...alice, account: "bob", comment: B, secret: "pw-B" }, false); },
  "other flags": (w) => w.store.add({ ...alice, comment: A, secret: "pw-B" }, true),
  gone: (w) => w.store.remove(SVC),
};

for (const kind of ["memory", "file"] as const) describe(`${kind} store`, () => {
  const make = () => { const w = world(kind, join(dir, "s.json")); w.store.add(alice, false); return w; };

  for (const [tool, f] of Object.entries(fills)) describe(tool, () => {
    for (const when of ["consent", "search"] as const) for (const [what, change] of Object.entries(changes)) {
      test(`${what}, during the ${when}: refused, nothing typed`, async () => {
        const w = make();
        w.on(when, () => change(w));
        const r = await f.go(w);
        expect(w.typed).toEqual([]);
        expect(r).toMatchObject(REFUSED);
      });
    }
    test("no change: fills", async () => {
      const w = make();
      expect(await f.go(w)).toMatchObject({ filled: true });
      expect(w.typed).toEqual(f.types("pw-A"));
    });
    for (const when of ["consent", "search"] as const) test(`only the password changed, during the ${when}: fills the new one`, async () => {
      const w = make();
      w.on(when, () => w.store.add({ ...alice, secret: "pw-A2" }, true));
      expect(await f.go(w)).toMatchObject({ filled: true });
      expect(w.typed).toEqual(f.types("pw-A2"));
    });
    test("a second user's entry under the same name for a moment: its password is never typed", async () => {
      const w = make();
      w.on("search", () => {
        const bob = { ...alice, account: "bob", comment: B, secret: "pw-B" };
        w.store.remove(SVC); w.store.add(bob, false); w.store.add(alice, false); // bob's is found first now
      });
      expect(await f.go(w)).toMatchObject({ filled: true });
      expect(w.typed).toEqual(f.types("pw-A"));
    });
  });
});

describe("around the secret read itself", () => {
  for (const [tool, f] of Object.entries(fills)) if (tool !== "fill_credential username") {
    for (const when of ["before secret", "after secret"] as const) for (const what of ["another site and user, by another process", "other flags", "gone"]) {
      test(`${tool}: ${what}, right ${when}: refused, nothing typed`, async () => {
        const w = world("memory"); w.store.add(alice, false);
        // The entry's own slot is held here, so this can only be another process.
        w.on(when, () => changes[what]!(w));
        const r = await f.go(w);
        expect(w.typed).toEqual([]);
        expect(r).toMatchObject(REFUSED);
      });
    }
  }
});

test("a named secret with no account still fills, and still refuses a change", async () => {
  for (const comment of [A, B]) {
    const w = world("memory"); w.store.add({ ...alice, account: null, comment: A }, false);
    w.on("consent", () => { w.store.remove(SVC); w.store.add({ ...alice, account: null, comment, secret: "new" }, false); });
    const r = await fills.fill_secret!.go(w);
    expect(r).toMatchObject(comment === A ? { filled: true } : REFUSED);
    expect(w.typed).toEqual(comment === A ? ["new"] : []);
  }
});

test("a site that sits behind a line break in the comment still counts as a change", async () => {
  const w = world("memory"); w.store.add({ ...alice, comment: `sel=allow\n${A}` }, false);
  w.on("consent", () => { w.store.remove(SVC); w.store.add({ ...alice, comment: `sel=allow\n${B}`, secret: "pw-B" }, false); });
  expect(await fills.fill_secret!.go(w)).toMatchObject(REFUSED);
  expect(w.typed).toEqual([]);
});

test("a change behind a quote in the comment still counts as a change", async () => {
  const w = world("memory"); w.store.add({ ...alice, comment: `${A}" one` }, false);
  w.on("consent", () => { w.store.remove(SVC); w.store.add({ ...alice, comment: `${A}" two`, secret: "pw-B" }, false); });
  expect(await fills.fill_secret!.go(w)).toMatchObject(REFUSED);
  expect(w.typed).toEqual([]);
});

test("nothing else runs for the entry between its secret read and the check after it", async () => {
  const w = world("memory"); w.store.add(alice, false);
  let save: Promise<unknown> | undefined;
  // Asked for in the middle of the read: it waits, so the fill is not refused, and the save still lands.
  w.on("after secret", async () => {
    save = w.save({ name: "x", origin: B, username: "bob", password: "pw-B" }, { replace: { account: "alice" } });
    await Bun.sleep(5);
  });
  expect(await fills.fill_secret!.go(w)).toMatchObject({ filled: true });
  expect(w.typed).toEqual(["pw-A"]);
  await save;
  expect(w.store.find(SVC)?.account).toBe("bob");
});

test("libsecret: an item with no account is not read while another user's item has its name", () => {
  const items = [{ account: null, secret: "pw-A" }, { account: "bob", secret: "pw-B" }];
  const store = (n: number, atLookup = n) => new LibsecretStore((cmd, args) => {
    if (cmd === "secret-tool") n = atLookup;
    const ok = (o: unknown) => ({ status: 0, stdout: typeof o === "string" ? o : JSON.stringify(o) });
    if (cmd === "secret-tool") return ok(items[n - 1]!.secret); // the last match, as the real tool is free to do
    if (args.includes("SearchItems")) return ok({ data: [items.slice(0, n).map((_, i) => `/i/${i}`), []] });
    const it = items[Number(args.find((a) => a.startsWith("/i/"))!.slice(3))]!;
    return ok(`${JSON.stringify({ data: { apinj_service: SVC, ...(it.account ? { apinj_account: it.account } : {}) } })}\n${JSON.stringify({ data: "apinj" })}`);
  });
  expect(store(1).read(SVC)).toBe("pw-A");
  expect(() => store(2).read(SVC)).toThrow();
  expect(() => store(1, 2).read(SVC)).toThrow(); // added between the search and the lookup
});

test("a fill and a save of one entry at once: both end, and the fill is all old or refused", async () => {
  for (let i = 0; i < 20; i++) {
    const w = world("memory"); w.store.add(alice, false);
    const [a, b] = [fills.login!.go(w), fills.login!.go(w)];
    for (let n = 0; n < i; n++) await Promise.resolve();
    await w.save({ name: "x", origin: B, username: "bob", password: "pw-B" }, { replace: { account: "alice" } });
    await Promise.all([a, b]);
    expect(w.typed).not.toContain("pw-B");
  }
});

for (const kind of ["memory", "file"] as const) describe(`fill_totp, ${kind} store`, () => {
  const base = (service: string, account: string, comment: string): Item => ({ service, account, comment, secret: SEED_A });
  const cases: Record<string, { item: Item; name?: string }> = {
    "entry of that name": { item: base("apinj-totp:x", "alice", A), name: "x" },
    "entry with no origin": { item: base("apinj-totp:x", "alice", ""), name: "x" },
    "alias entry": { item: base("apinj-totp:example-x", "x", A), name: "x" },
    "entry of the resolved login": { item: base("apinj-totp:alice", "alice", A) },
  };
  for (const [how, c] of Object.entries(cases)) {
    const make = () => {
      const w = world(kind, join(dir, "s.json"));
      w.store.add({ ...alice, service: c.name ? SVC : "apinj:a.example.com" }, false);
      w.store.add(c.item, false);
      return w;
    };
    const go = (w: World) => fillTotp({ tabId: "T1", domain: "a.example.com", ...(c.name ? { name: c.name } : {}) }, w.deps);
    const swap = (w: World, account = "bob") => () => { w.store.remove(c.item.service); w.store.add({ ...c.item, account, comment: B, secret: SEED_B }, false); };

    test(`${how}, no change: fills`, async () => {
      const w = make();
      expect(await go(w)).toMatchObject({ filled: true });
      expect(w.typed).toEqual([`code-of-${SEED_A}`]);
    });
    for (const [who, account] of [["another site and user", "bob"], ["another site, same user", c.item.account!]] as const) {
      test(`${how}, now ${who}, during the consent: refused, nothing typed`, async () => {
        const w = make();
        w.on("consent", swap(w, account));
        const r = await go(w);
        expect(w.typed).toEqual([]);
        expect(r).toMatchObject(REFUSED);
      });
    }
    if (kind === "memory") for (const when of ["before secret", "after secret"] as const) {
      test(`${how}, changed right ${when}: refused, nothing typed`, async () => {
        const w = make();
        w.on(when, swap(w));
        const r = await go(w);
        expect(w.typed).toEqual([]);
        expect(r).toMatchObject(REFUSED);
      });
    }
    // Between picking the entry by account and site, and reading where it may be typed.
    const pickedBy = how === "alias entry" ? ["bob"] : how === "entry of the resolved login" ? ["bob", "alice"] : [];
    for (const who of pickedBy) test(`${how}, changed to ${who} on another site right after it was picked: refused, nothing typed`, async () => {
      const w = make();
      const real = w.deps.keychainTotpEntry!;
      w.deps.keychainTotpEntry = (n, a?: string) => { swap(w, who)(); return (real as any)(n, a); };
      const r = await go(w);
      expect(w.typed).toEqual([]);
      expect(r).toMatchObject(REFUSED);
    });
  }
  // The code entry has no site of its own or gets the new one: only the login shows that the page is the old site's.
  for (const comment of ["", A]) for (const when of ["login read", "consent"] as const) if (comment === "" || when === "login read") {
    test(`login and code entry (${comment ? "with" : "no"} origin) both moved to another site, at the ${when}: refused, nothing typed`, async () => {
      const w = world(kind, join(dir, "s.json"));
      w.store.add(alice, false);
      w.store.add(base("apinj-totp:x", "alice", comment), false);
      const move = async () => {
        await w.save({ name: "x", origin: B, username: "bob", password: "pw-B" }, { replace: { account: "alice" } });
        w.store.add({ ...base("apinj-totp:x", "alice", comment && B), secret: SEED_B }, true);
      };
      if (when === "consent") w.on("consent", move);
      else { const real = w.deps.resolveCredential; w.deps.resolveCredential = async (...a) => { const r = await real(...a); await move(); return r; }; }
      const r = await fillTotp({ tabId: "T1", domain: "a.example.com", name: "x" }, w.deps);
      expect(w.typed).toEqual([]);
      expect(r).toMatchObject(REFUSED);
    });
  }
  test("two users' entries under one alias: the one picked by its account is used", async () => {
    const w = world(kind, join(dir, "s.json"));
    w.store.add(alice, false);
    w.store.add({ ...base("apinj-totp:example-x", "bob", B), secret: SEED_B }, false);
    w.store.add(base("apinj-totp:example-x", "x", A), false);
    expect(await fillTotp({ tabId: "T1", domain: "a.example.com", name: "x" }, w.deps)).toMatchObject({ filled: true });
    expect(w.typed).toEqual([`code-of-${SEED_A}`]);
  });
  test("a seed added while the fill runs is not used", async () => {
    const w = world(kind, join(dir, "s.json"));
    w.store.add(alice, false);
    w.on("consent", () => w.store.add(base("apinj-totp:x", "bob", B), false));
    expect(await fillTotp({ tabId: "T1", domain: "a.example.com", name: "x" }, w.deps)).toMatchObject({ filled: false });
    expect(w.typed).toEqual([]);
  });
});

for (const kind of ["memory", "file"] as const) describe(`passkey_login, ${kind} store`, () => {
  const svc = "apinj-passkey:x";
  const item = (origin: string, rec: PasskeyRecord): Item => ({ service: svc, account: rec.rpId, comment: origin, secret: JSON.stringify(rec) });
  const go = (w: World) => passkeyLogin({ tabId: "T1", name: "x" }, w.passkeys);
  const make = () => { const w = world(kind, join(dir, "s.json")); w.store.add(item(A, RECORD), false); return w; };

  test("no change: used", async () => {
    const w = make();
    expect(await go(w)).toEqual({ used: true });
    expect(w.sent).toContain("WebAuthn.addCredential");
  });
  for (const [what, origin, rpId] of [
    ["another site", B, "b.example.net"],
    ["another host of the same rpId", "https://b.example.com", "example.com"],
    ["another rpId that still fits the tab", "https://a.example.com", "a.example.com"],
  ] as const) test(`now for ${what}: the key never reaches the tab`, async () => {
    const w = make();
    w.on("consent", () => { w.store.remove(svc); w.store.add(item(origin, { ...RECORD, rpId, privateKey: "a2V5Qg==" }), false); });
    expect(await go(w)).toEqual({ used: false, reason: "vault_error" });
    expect(w.sent).not.toContain("WebAuthn.addCredential");
  });
});
