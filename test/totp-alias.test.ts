// Issue #27: a TOTP seed saved under `apinj-totp:<site>-<username>` (for example
// `github-alice`) was never found by `fill_totp {domain: "github.com", name:
// "alice"}`, which looked only under `apinj-totp:alice`, so the fill failed with
// `no_totp` although the seed was saved. These tests run against a throwaway
// keychain file holding FAKE seeds only; nothing reads the login keychain.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fillTotp, listCredentials, type Deps } from "../src/tools.ts";
import * as kc from "../src/vault/keychain.ts";

// ── Name resolution with a stubbed `security` (runs on every platform) ─────────

/** A fake `security`: answers attribute lookups from a table, records every argv. */
function fakeSecurity(entries: { svc: string; acct: string }[]) {
  const argv: string[][] = [];
  const run = (args: string[]) => {
    argv.push(args);
    const s = args[args.indexOf("-s") + 1];
    const a = args.includes("-a") ? args[args.indexOf("-a") + 1] : undefined;
    if (entries.some((e) => e.svc === s && (a === undefined || e.acct === a))) return `"svce"<blob>="${s}"\n`;
    throw Object.assign(new Error("not found"), { status: 44 });
  };
  return { run, argv };
}

test("keychainTotpName: exact name first, then <site>-<name> only with a matching account", () => {
  const f = fakeSecurity([
    { svc: "apinj-totp:github-alice", acct: "alice" },
    { svc: "apinj-totp:github-bob", acct: "mallory" },
    { svc: "apinj-totp:carol", acct: "carol" },
    { svc: "apinj-totp:example.co.uk-dave", acct: "dave" },
  ]);
  expect(kc.keychainTotpName("github.com", "alice", { run: f.run })).toBe("github-alice");
  expect(kc.keychainTotpName("github.com", "carol", { run: f.run })).toBe("carol");
  expect(kc.keychainTotpName("github.com", "bob", { run: f.run })).toBeNull();
  expect(kc.keychainTotpName("github.com", undefined, { run: f.run })).toBeNull();
  expect(kc.keychainTotpName("www.example.co.uk", "dave", { run: f.run })).toBe("example.co.uk-dave");
  // Attributes only: no lookup ever asks for the secret.
  expect(f.argv.some((a) => a.includes("-w") || a.includes("-g"))).toBe(false);
});

test("keychainTotpName: a locked keychain is a fault, not a miss", () => {
  const run = () => { throw Object.assign(new Error("locked"), { status: 51 }); };
  expect(() => kc.keychainTotpName("github.com", "alice", { run })).toThrow();
});

// ── End to end on a throwaway keychain (macOS only: needs `security`) ─────────

const isMac = process.platform === "darwin";
const FAKE_SEED = "JBSWY3DPEHPK3PXP";
const OTHER_FAKE_SEED = "KRSXG5CTMVRXEZLU";
const dir = isMac ? mkdtempSync(join(tmpdir(), "apinj-totp-alias-")) : "";
const KC = join(dir, "t.keychain-db");
const run = (args: string[]) => execFileSync("security", args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
const io = { keychain: KC, run };

beforeAll(() => {
  if (!isMac) return;
  execFileSync("security", ["create-keychain", "-p", "apinj-test", KC]);
  execFileSync("security", ["unlock-keychain", "-p", "apinj-test", KC]);
  // The shapes save_totp entries have been stored under, all fake.
  kc.keychainStoreTotp({ name: "github-alice", account: "alice", origin: "https://github.com", seed: FAKE_SEED }, io);
  // An alias-shaped entry whose ACCOUNT is someone else: must never be used for alice's sibling bob.
  kc.keychainStoreTotp({ name: "github-bob", account: "mallory", origin: "https://github.com", seed: OTHER_FAKE_SEED }, io);
  kc.keychainStoreTotp({ name: "carol", account: "carol", origin: "https://github.com", seed: OTHER_FAKE_SEED }, io);
});
afterAll(() => {
  if (!isMac) return;
  try { execFileSync("security", ["delete-keychain", KC]); } catch {}
  rmSync(dir, { recursive: true, force: true });
});

function deps(username: string, seen: { seed: string | null }): Deps {
  return {
    resolveCredential: async () => ({ cred: { origin: "https://github.com", username, getSecret: () => "pw" }, backend: "vivaldi" }),
    resolveSecret: async () => { throw new Error("unused"); },
    resolveTarget: async () => ({ wsUrl: "ws://stub", url: "https://github.com/sessions/two-factor/app" }),
    withConn: async (_ws, fn) => fn((async () => ({ result: {} })) as any),
    getOrigin: async () => "https://github.com",
    getLoaderId: async () => "L1",
    confirmInjection: async () => true,
    confirmSecret: async () => true,
    detectLoginFields: async () => ({}),
    typeIntoField: async () => {},
    probeFields: async () => [],
    inspectField: async () => ({ type: "text", visible: true }),
    // The seed never leaves the test: it is only compared with the fake one.
    totpCode: (seed) => { seen.seed = seed; return "000000"; },
    keychainHasTotp: (n) => kc.keychainHasTotp(n, io),
    keychainTotpSeed: (n) => kc.keychainTotpSeed(n, io),
    keychainTotpEntry: (n) => kc.keychainTotpEntry(n, io),
    keychainTotpName: (domain: string, name?: string) => kc.keychainTotpName(domain, name, io),
    sleep: async () => {},
  } as Deps;
}

const ARGS = (name: string) => ({ tabId: "T1", domain: "github.com", name, selector: "#otp" });

describe.skipIf(!isMac)("issue #27 end to end on a temp keychain", () => {
test("issue #27: fill_totp {github.com, alice} finds the seed saved as apinj-totp:github-alice", async () => {
  const seen = { seed: null as string | null };
  expect(await fillTotp(ARGS("alice"), deps("alice", seen))).toEqual({ filled: true });
  expect(seen.seed).toBe(FAKE_SEED);
});

test("issue #27: list_credentials reports has_totp for the aliased seed", async () => {
  const out = await listCredentials({ domain: "github.com", name: "alice" }, deps("alice", { seed: null }));
  expect(out.credentials[0]?.has_totp).toBe(true);
});

test("an exact apinj-totp:<name> entry still wins and still works", async () => {
  const seen = { seed: null as string | null };
  expect(await fillTotp(ARGS("carol"), deps("carol", seen))).toEqual({ filled: true });
  expect(seen.seed).toBe(OTHER_FAKE_SEED);
});

test("an alias-shaped entry stored for ANOTHER account is never used", async () => {
  const seen = { seed: null as string | null };
  expect(await fillTotp(ARGS("bob"), deps("bob", seen))).toEqual({ filled: false, reason: "no_totp" });
  expect(seen.seed).toBeNull();
});

test("no name: the domain entry only, no alias guessing", async () => {
  const seen = { seed: null as string | null };
  expect(await fillTotp({ tabId: "T1", domain: "github.com", selector: "#otp" }, deps("alice", seen))).toEqual({ filled: false, reason: "no_totp" });
});
});
