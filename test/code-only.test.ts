import { afterAll, beforeAll, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type Send } from "../src/cdp.ts";
import type { CodeSource } from "../src/codes/types.ts";
import {
  fillCredential, fillEmailCode, fillSecret, fillSmsCode, listCredentials, login, MANIFEST,
  type CodeDeps, type Deps,
} from "../src/tools.ts";
import { keychainCodeOnlyEntry, keychainLookup, keychainSecret, keychainStoreCodeOnly } from "../src/vault/keychain.ts";
import { run as cli } from "../src/code-only-cli.ts";

// Issue #15: a CODE-ONLY saved entry (origin + username, no password) for sites
// that sign in with an emailed or texted code. It binds the code tools' origin
// gate; it is never a password.

const SAVED = "https://www.example.com";
const ARGS = { tabId: "T1", domain: "example.com" };
const CODE = "482913";
const BODY = `Your sign-in code is ${CODE}`;
const NOW = 1_800_000_000_000;

function deps(o: { tab?: string; siblings?: string[]; codeOnly?: boolean; secretFlags?: Record<string, string> } = {}) {
  const tab = o.tab ?? SAVED;
  const spy = { typed: [] as { sel: string; value: string }[], consent: 0, connects: 0, secretReads: 0, codeConsent: 0 };
  const send = (async () => ({ result: {} })) as unknown as Send;
  const d = {
    resolveCredential: async () => ({
      cred: {
        origin: SAVED, username: "alice@example.com", codeOnly: o.codeOnly ?? true,
        getSecret: () => { spy.secretReads++; return "-"; },
      },
      backend: "keychain",
    }),
    resolveSecret: async () => ({
      origin: SAVED, flags: o.secretFlags ?? { code: "only" },
      getSecret: () => { spy.secretReads++; return "-"; },
    }),
    resolveTarget: async () => { spy.connects++; return { wsUrl: "ws://stub", url: tab }; },
    withConn: async (_w: string, fn: (s: Send) => Promise<unknown>) => fn(send),
    getOrigin: async () => tab,
    getLoaderId: async () => "L1",
    confirmInjection: async () => { spy.consent++; return true; },
    confirmSecret: async () => { spy.consent++; return true; },
    detectLoginFields: async () => ({ user: "#u", pass: "#p" }),
    typeIntoField: async (_s: Send, sel: string, value: string) => { spy.typed.push({ sel, value }); },
    probeFields: async (_s: Send, attr: string, token: string) =>
      [{ sel: `[${attr}="${token}-0"]`, type: "text", name: "otp", id: "", placeholder: "", label: "", autocomplete: "one-time-code", focused: false }],
    inspectField: async () => ({ type: "password", visible: true }),
    totpCode: () => "000000",
    keychainHasTotp: () => false,
    keychainTotpSeed: () => null,
    sleep: async () => {},
    log: () => {},
    ...(o.siblings ? { siblingHosts: () => o.siblings! } : {}),
  } as unknown as Deps;
  const src: CodeSource = { kind: "email", fetchSince: async () => [{ at: NOW, sender: "noreply@example.com", body: BODY }] };
  const c: CodeDeps = {
    usedCodes: new Map(),
    sms: () => ({ ...src, kind: "sms" }), email: () => src,
    sleep: async () => {}, now: () => NOW,
    confirm: async () => { spy.codeConsent++; return true; },
  };
  return { d, c, spy };
}

// ── The code tools accept a code-only entry ──────────────────────────────────

test("fill_email_code fills on a code-only entry, never reading a stored value", async () => {
  const m = deps();
  expect(await fillEmailCode(ARGS, m.d, m.c)).toEqual({ filled: true });
  expect(m.spy.typed).toEqual([{ sel: expect.stringContaining("data-apinj-otp"), value: CODE }]);
  expect(m.spy.secretReads).toBe(0);
  expect(m.spy.codeConsent).toBe(1);
});

test("fill_sms_code fills on a code-only entry too", async () => {
  const m = deps();
  expect(await fillSmsCode(ARGS, m.d, m.c)).toEqual({ filled: true });
  expect(m.spy.secretReads).toBe(0);
});

test("a code-only entry still binds: another origin is origin_mismatch, nothing typed, no prompt", async () => {
  const m = deps({ tab: "https://evil.test" });
  expect(await fillEmailCode(ARGS, m.d, m.c)).toEqual({ filled: false, reason: "origin_mismatch" });
  expect(m.spy.typed).toEqual([]);
  expect(m.spy.codeConsent).toBe(0);
});

test("sibling hosts (0.13.0 rules) apply: a listed host fills, an unlisted one does not", async () => {
  const ok = deps({ tab: "https://login.example.com", siblings: ["login.example.com"] });
  expect(await fillEmailCode(ARGS, ok.d, ok.c)).toEqual({ filled: true, siblingHost: "login.example.com" });
  const no = deps({ tab: "https://other.example.com", siblings: ["login.example.com"] });
  expect(await fillEmailCode(ARGS, no.d, no.c)).toMatchObject({ filled: false, reason: "origin_mismatch", hint: expect.stringContaining("apinj-sibling-hosts set") });
});

// ── Password paths refuse it cleanly, before any connection or prompt ────────

test("login refuses a code-only entry with no_password: no connection, no prompt, no read, nothing typed", async () => {
  const m = deps();
  expect(await login({ ...ARGS, submit: true }, m.d)).toEqual({ filled: false, reason: "no_password" });
  expect(m.spy).toMatchObject({ connects: 0, consent: 0, secretReads: 0, typed: [] });
});

test("fill_credential password refuses with no_password; username still fills", async () => {
  const m = deps();
  expect(await fillCredential({ ...ARGS, field: "password" }, m.d)).toEqual({ filled: false, reason: "no_password" });
  expect(m.spy).toMatchObject({ connects: 0, consent: 0, secretReads: 0, typed: [] });
  expect(await fillCredential({ ...ARGS, field: "username" }, m.d)).toEqual({ filled: true });
  expect(m.spy.typed).toEqual([{ sel: "#u", value: "alice@example.com" }]);
  expect(m.spy.secretReads).toBe(0);
});

test("an ordinary login is unchanged: login still types the password", async () => {
  const m = deps({ codeOnly: false });
  expect(await login(ARGS, m.d)).toEqual({ filled: true, submitted: false });
  expect(m.spy.secretReads).toBe(1);
});

test("fill_secret refuses a code-only entry with no_password, never typing the placeholder", async () => {
  const m = deps();
  expect(await fillSecret({ tabId: "T1", name: "example.com" }, m.d)).toEqual({ filled: false, reason: "no_password" });
  expect(m.spy).toMatchObject({ connects: 0, consent: 0, secretReads: 0, typed: [] });
});

test("list_credentials marks a code-only entry", async () => {
  const m = deps();
  const r = await listCredentials({ domain: "example.com" }, m.d);
  expect(r.credentials[0]).toMatchObject({ origin: SAVED, username: "alice@example.com", code_only: true });
  const plain = await listCredentials({ domain: "example.com" }, deps({ codeOnly: false }).d);
  expect(plain.credentials[0]).not.toHaveProperty("code_only");
});

test("no MCP tool creates a code-only entry: save_credential still requires the password dialog", () => {
  const names = MANIFEST.map((t) => t.name);
  expect(names.some((n) => /code.?only/i.test(n))).toBe(false);
  const save = MANIFEST.find((t) => t.name === "save_credential")!;
  expect(Object.keys((save.inputSchema as any).properties)).not.toContain("codeOnly");
});

// ── Vault: parse, laziness ──────────────────────────────────────────────────

const ATTRS = '"acct"<blob>="alice@example.com"\n"icmt"<blob>="https://www.example.com code=only"\n"svce"<blob>="apinj:example.com"';

test("keychainLookup marks code=only, and getSecret refuses no_password without a password read", async () => {
  const calls: string[][] = [];
  const cred = await keychainLookup("example.com", { run: (a) => { calls.push(a); return ATTRS; } });
  expect(cred).toMatchObject({ origin: SAVED, username: "alice@example.com", codeOnly: true });
  expect(() => cred!.getSecret()).toThrow(expect.objectContaining({ code: "no_password" }));
  expect(calls.filter((a) => a.includes("-w")).length).toBe(0);
});

test("keychainSecret exposes the code=only flag so fill_secret can refuse", async () => {
  const e = await keychainSecret("example.com", { run: () => ATTRS });
  expect(e?.flags.code).toBe("only");
});

// ── Real keychain round trip + CLI (throwaway keychain file) ────────────────

const isMac = process.platform === "darwin";
let dir = "", kc = "";
beforeAll(() => {
  if (!isMac) return;
  dir = mkdtempSync(join(tmpdir(), "apinj-codeonly-"));
  kc = join(dir, "t.keychain-db");
  execFileSync("security", ["create-keychain", "-p", "t", kc]);
  execFileSync("security", ["unlock-keychain", "-p", "t", kc]);
});
afterAll(() => {
  if (!isMac) return;
  try { execFileSync("security", ["delete-keychain", kc]); } catch { /* gone */ }
  rmSync(dir, { recursive: true, force: true });
});
const run = (args: string[]) => execFileSync("security", [...args, kc], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });

test.if(isMac)("keychain round trip: store code-only, look it up, no password ever readable", async () => {
  const io = { keychain: kc, run };
  await keychainStoreCodeOnly({ name: "rt.example", origin: SAVED, username: "alice@example.com" }, {}, io);
  expect(await keychainCodeOnlyEntry("rt.example", io)).toEqual({ codeOnly: true, origin: SAVED, account: "alice@example.com" });
  const cred = await keychainLookup("rt.example", { run });
  expect(cred).toMatchObject({ origin: SAVED, username: "alice@example.com", codeOnly: true });
  expect(() => cred!.getSecret()).toThrow();
});

test.if(isMac)("CLI: set/show/clear; refuses to overwrite or delete a real login; replace needs --replace", async () => {
  const out: string[] = [], err: string[] = [];
  const c = (a: string[]) => cli([...a, "--keychain", kc], { run }, (s) => out.push(s), (s) => err.push(s));
  // A real login under the same name: never clobbered, never deleted.
  execFileSync("security", ["add-generic-password", "-s", "apinj:bank.example", "-a", "bob", "-j", "https://bank.example.com", "-w", "pw", kc]);
  expect(await c(["set", "bank.example", "https://bank.example.com", "bob", "--replace"])).toBe(1);
  expect(err.pop()).toBe("refused: has_password (apinj:bank.example holds a real login; it is left alone)");
  expect(await c(["clear", "bank.example"])).toBe(1);
  expect(err.pop()).toBe("refused: has_password (apinj:bank.example holds a real login; it is left alone)");
  expect(run(["find-generic-password", "-s", "apinj:bank.example", "-w"]).trim()).toBe("pw");

  expect(await c(["set", "Bad Name", SAVED, "alice@example.com"])).toBe(2);
  expect(await c(["set", "cli.example", "http://www.example.com", "alice@example.com"])).toBe(2);
  expect(await c(["set", "cli.example", SAVED, "a\"b"])).toBe(2);

  expect(await c(["set", "cli.example", SAVED, "alice@example.com"])).toBe(0);
  expect(out.pop()).toBe("stored apinj:cli.example code-only https://www.example.com alice@example.com");
  expect(await c(["set", "cli.example", SAVED, "carol@example.com"])).toBe(1);
  expect(err.pop()).toBe("refused: exists (pass --replace to overwrite)");
  expect(await c(["set", "cli.example", SAVED, "carol@example.com", "--replace"])).toBe(0);
  expect(await c(["show", "cli.example"])).toBe(0);
  expect(out.pop()).toBe("apinj:cli.example code-only https://www.example.com carol@example.com");
  // Exactly one item under the service after a different-account replace.
  expect(run(["find-generic-password", "-s", "apinj:cli.example"])).toContain("carol@example.com");
  expect(await c(["clear", "cli.example"])).toBe(0);
  expect(out.pop()).toBe("cleared apinj:cli.example");
  expect(await keychainCodeOnlyEntry("cli.example", { keychain: kc, run })).toBe(null);
});
