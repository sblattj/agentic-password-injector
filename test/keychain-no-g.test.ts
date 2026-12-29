// Issue #21: a keychain LOOKUP must never decrypt the password.
//
// `security find-generic-password -g` prints the password on stderr, so a
// lookup that passes `-g` reads the plaintext into the server process before
// the origin gate has run. These tests put a stub `security` binary first on
// PATH (no `io.run` injection, so the real `execFileSync` runner is exercised)
// and record its argv. The stub never touches a real keychain.

import { afterAll, beforeAll, beforeEach, expect, test } from "bun:test";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { keychainLookup, keychainSecret } from "../src/vault/keychain.ts";
import { resolveCredentialWith } from "../src/vault/index.ts";
import { fillCredential, listCredentials, login, type Deps } from "../src/tools.ts";
import type { Send } from "../src/cdp.ts";

const STUB_SECRET = "stub-not-a-real-secret";
let dir = "";
let log = "";
let savedPath: string | undefined;
let savedStore: string | undefined;

beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "apinj-stub-security-"));
  log = join(dir, "argv.log");
  // One argv per line, args joined by a unit separator. `-g` behaves like the
  // real tool: attributes on stdout, the password on stderr. `-w` prints only
  // the password.
  writeFileSync(join(dir, "security"), `#!/bin/sh
printf '%s\\037' "$@" >> "${log}"
printf '\\n' >> "${log}"
for a in "$@"; do
  if [ "$a" = "-w" ]; then echo "${STUB_SECRET}"; exit 0; fi
done
printf '%s\\n' 'keychain: "/tmp/stub.keychain-db"' 'attributes:' '    "acct"<blob>="alice"' '    "icmt"<blob>="https://auth.example.com"' '    "svce"<blob>="apinj:example"'
for a in "$@"; do
  if [ "$a" = "-g" ]; then echo 'password: "${STUB_SECRET}"' >&2; fi
done
exit 0
`);
  chmodSync(join(dir, "security"), 0o755);
  savedPath = process.env.PATH;
  process.env.PATH = `${dir}:${savedPath ?? ""}`;
  // These tests are about the KEYCHAIN runner's argv. Off macOS the default
  // runner answers from the Linux secret store instead, so pin the backend.
  savedStore = process.env.APINJ_SECRET_STORE;
  process.env.APINJ_SECRET_STORE = "keychain";
});

afterAll(() => {
  process.env.PATH = savedPath;
  if (savedStore === undefined) delete process.env.APINJ_SECRET_STORE; else process.env.APINJ_SECRET_STORE = savedStore;
  if (dir) rmSync(dir, { recursive: true, force: true });
});

beforeEach(() => writeFileSync(log, ""));

const calls = (): string[][] =>
  readFileSync(log, "utf8").split("\n").filter(Boolean).map((l) => l.split("\x1f").filter(Boolean));
const passwordReads = () => calls().filter((a) => a.includes("-g") || a.includes("-w"));

test("the stub is the security binary the real runner executes", async () => {
  const cred = await keychainLookup("example");
  expect(cred?.username).toBe("alice");
  expect(cred?.origin).toBe("https://auth.example.com");
  expect(calls().length).toBe(1);
  expect(calls()[0]).toEqual(expect.arrayContaining(["find-generic-password", "-s", "apinj:example"]));
});

test("keychainLookup reads attributes without -g and without -w", async () => {
  await keychainLookup("example");
  for (const argv of calls()) expect(argv).not.toContain("-g");
  expect(passwordReads()).toEqual([]);
});

test("keychainSecret reads attributes without -g and without -w", async () => {
  const e = await keychainSecret("example");
  expect(e?.origin).toBe("https://auth.example.com");
  for (const argv of calls()) expect(argv).not.toContain("-g");
  expect(passwordReads()).toEqual([]);
});

test("the password is read with -w only when getSecret() is called", async () => {
  const cred = await keychainLookup("example");
  expect(passwordReads()).toEqual([]);
  expect(await cred!.getSecret()).toBe(STUB_SECRET);
  const reads = passwordReads();
  expect(reads.length).toBe(1);
  expect(reads[0]).toContain("-w");
  expect(reads[0]).not.toContain("-g");
});

// ── Through the tools layer: a denied origin never reads the secret ──────────

function deps(tabOrigin: string): Deps {
  const send: Send = (async () => ({ result: {} })) as Send;
  const fail = async () => { throw new Error("must not be reached"); };
  return {
    // The real chain with no browser stores: the hit comes from the stubbed Keychain.
    resolveCredential: (domain, opts) => resolveCredentialWith({ keychain: (n: string) => keychainLookup(n) } as any, domain, opts, []),
    resolveSecret: (name) => keychainSecret(name),
    resolveTarget: async () => ({ wsUrl: "ws://stub", url: `${tabOrigin}/login` }),
    withConn: async (_ws, fn) => fn(send),
    getOrigin: async () => tabOrigin,
    getLoaderId: async () => "LOADER-1",
    confirmInjection: fail as any,
    confirmSecret: fail as any,
    detectLoginFields: fail as any,
    typeIntoField: fail as any,
    probeFields: fail as any,
    inspectField: fail as any,
    totpCode: () => "000000",
    keychainHasTotp: () => false,
    keychainTotpSeed: () => null,
    sleep: async () => {},
  } as Deps;
}

test("login on a denied origin never decrypts the keychain password", async () => {
  const r = await login({ tabId: "T1", domain: "example.com" }, deps("https://evil.example.net"));
  expect(r).toEqual({ filled: false, reason: "origin_mismatch" });
  expect(calls().length).toBeGreaterThan(0); // the lookup did run
  expect(passwordReads()).toEqual([]);
});

test("fill_credential on a denied origin never decrypts the keychain password", async () => {
  const r = await fillCredential({ tabId: "T1", domain: "example.com", field: "password" }, deps("https://evil.example.net"));
  expect(r).toEqual({ filled: false, reason: "origin_mismatch" });
  expect(calls().length).toBeGreaterThan(0);
  expect(passwordReads()).toEqual([]);
});

test("list_credentials never decrypts the keychain password", async () => {
  await listCredentials({ domain: "example.com" }, deps("https://auth.example.com"));
  expect(calls().length).toBeGreaterThan(0);
  expect(passwordReads()).toEqual([]);
});
