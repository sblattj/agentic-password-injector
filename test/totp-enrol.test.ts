// test/totp-enrol.test.ts
//
// Issue #10: TOTP seeds off argv, a `save_totp` tool that reads the seed from
// the page (never from a tool argument), and a STORED, logged fill-origin
// mapping for `fill_totp`. Every seed here is made up.
import { describe, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { MANIFEST, TOOLS, fillTotp, type Deps } from "../src/tools.ts";
import { normalizeTotpSeed, parseOtpauth, saveTotp, seedFromTexts, type TotpSaveDeps } from "../src/totp-enrol.ts";
import { keychainHasTotp, keychainStoreTotp, keychainTotpEntry, keychainTotpSeed } from "../src/vault/keychain.ts";
import { totpCode } from "../src/totp.ts";
import type { Send } from "../src/cdp.ts";

const SEED = "S3NTZNELSEEDAAAAJBSWY3DPEHPK3PXP"; // base32, 32 chars, made up
const SEED_GROUPED = "s3nt znel seed aaaa jbsw y3dp ehpk 3pxp";
const ENROL = "https://account.example.net";
const CRED_ORIGIN = "https://auth.example.com";

// ── 1. Docs: no secret literal after -w ─────────────────────────────────────

const REPO = join(import.meta.dir, "..");
const DOCS = ["README.md", ...readdirSync(join(REPO, "docs")).filter((f) => f.endsWith(".md")).map((f) => `docs/${f}`)];

test("docs never show a secret literal on a security command line (-w 'value')", () => {
  for (const f of DOCS) {
    const lines = readFileSync(join(REPO, f), "utf8").split("\n");
    lines.forEach((l, i) => {
      // `-w` followed by a quoted or bare literal. A trailing `-w` (prompt) and
      // a `-w "%s"` inside a printf format fed to `security -i` are allowed.
      const m = l.match(/\s-w\s+(['"]?)([^\s'"]+)\1/);
      if (m && !/^%s$/.test(m[2]) && !/^\\$/.test(m[2])) {
        throw new Error(`${f}:${i + 1} puts a secret on argv: ${l.trim()}`);
      }
    });
  }
});

test("the TOTP seed docs show the stdin path (security -i) and a hidden read", () => {
  const doc = readFileSync(join(REPO, "docs/keychain-setup.md"), "utf8");
  const totp = doc.slice(doc.indexOf("## TOTP seeds"));
  expect(totp).toContain("security -i");
  expect(totp).toContain("read -rs");
});

// ── 2. Seed parsing ──────────────────────────────────────────────────────────

describe("normalizeTotpSeed", () => {
  test("accepts grouped, lower-case, padded base32", () => {
    expect(normalizeTotpSeed(SEED_GROUPED)).toBe(SEED);
    expect(normalizeTotpSeed("JBSW-Y3DP-EHPK-3PXP")).toBe("JBSWY3DPEHPK3PXP");
    expect(normalizeTotpSeed("JBSWY3DPEHPK3PXP====")).toBe("JBSWY3DPEHPK3PXP");
  });
  test("refuses non-base32, too short and too long", () => {
    expect(normalizeTotpSeed("JBSWY3DPEHPK3PX1")).toBe(null); // 1 is not base32
    expect(normalizeTotpSeed("JBSWY3DPEHPK")).toBe(null);
    expect(normalizeTotpSeed("A".repeat(129))).toBe(null);
    expect(normalizeTotpSeed("Secret key: JBSWY3DPEHPK3PXP")).toBe(null);
  });
});

describe("parseOtpauth", () => {
  test("reads the secret from a default totp URI", () => {
    expect(parseOtpauth(`otpauth://totp/Example:alice?secret=${SEED}&issuer=Example`)).toEqual({ seed: SEED });
    expect(parseOtpauth(`otpauth://totp/x?secret=${SEED}&algorithm=SHA1&digits=6&period=30`)).toEqual({ seed: SEED });
  });
  test("refuses parameters totpCode cannot honour", () => {
    for (const q of ["algorithm=SHA256", "digits=8", "period=60"]) {
      expect(parseOtpauth(`otpauth://totp/x?secret=${SEED}&${q}`)).toEqual({ reason: "seed_unsupported" });
    }
    expect(parseOtpauth(`otpauth://hotp/x?secret=${SEED}&counter=0`)).toEqual({ reason: "seed_unsupported" });
  });
  test("not an otpauth URI is null", () => expect(parseOtpauth("https://example.com")).toBe(null));
});

describe("seedFromTexts", () => {
  test("an otpauth link wins; a bare key element works; prose does not", () => {
    expect(seedFromTexts([`otpauth://totp/x?secret=${SEED}`])).toEqual({ seed: SEED });
    expect(seedFromTexts(["", SEED_GROUPED])).toEqual({ seed: SEED });
    expect(seedFromTexts(["Use your AUTHENTICATORAPP to scan"])).toEqual({ reason: "no_seed" });
  });
});

// ── 2b. save_totp ────────────────────────────────────────────────────────────

const send: Send = (async () => ({ result: {} })) as Send;

function saveDeps(over: Partial<TotpSaveDeps> = {}) {
  const stored: { name: string; account: string; origin: string; seed: string }[] = [];
  const typed: string[] = [];
  const d: TotpSaveDeps = {
    resolveTarget: async () => ({ wsUrl: "ws://stub", url: `${ENROL}/mfa` }),
    withConn: async (_ws, fn) => fn(send),
    getOrigin: async () => ENROL,
    getLoaderId: async () => "L1",
    confirm: async () => "allow",
    hasTotp: () => false,
    storeTotp: (e) => { stored.push(e); },
    readSeed: (name) => stored.find((s) => s.name === name)?.seed ?? null,
    totpCode: (s) => totpCode(s),
    readPage: async () => ({ texts: [SEED_GROUPED] }),
    decodeQr: async () => null,
    probeFields: async (_s, attr, token) => [
      { sel: `[${attr}="${token}-0"]`, type: "text", name: "otp", id: "", placeholder: "6-digit code",
        label: "", autocomplete: "one-time-code", focused: false },
    ],
    typeIntoField: async (_s, _sel, v) => { typed.push(v); },
    ...over,
  };
  return { d, stored, typed };
}
const SARGS = { tabId: "T1", name: "example", origin: ENROL, selector: "#secret" };

describe("save_totp", () => {
  test("is registered and takes NO seed argument", () => {
    const t = MANIFEST.find((m) => m.name === "save_totp");
    expect(t).toBeDefined();
    expect(typeof TOOLS.save_totp).toBe("function");
    const props = Object.keys((t!.inputSchema as { properties: object }).properties);
    for (const p of props) expect(p).not.toMatch(/seed|secret|key|uri/i);
    expect((t!.inputSchema as { additionalProperties: boolean }).additionalProperties).toBe(false);
  });

  test("reads the seed from the page, stores it, verifies the round trip, returns metadata only", async () => {
    const { d, stored } = saveDeps();
    const r = await saveTotp(SARGS, d);
    expect(r).toEqual({ saved: true, name: "example", origin: ENROL, account: "example", verified: true });
    expect(stored).toEqual([{ name: "example", account: "example", origin: ENROL, seed: SEED }]);
    expect(JSON.stringify(r)).not.toContain(SEED.slice(-6));
  });

  test("confirm:true types the first code into the OTP field on the same tab", async () => {
    const { d, typed } = saveDeps({ totpCode: () => "112233" });
    const r = await saveTotp({ ...SARGS, confirm: true }, d);
    expect(r).toMatchObject({ saved: true, confirmTyped: true });
    expect(typed).toEqual(["112233"]);
    expect(JSON.stringify(r)).not.toContain("112233");
  });

  test("refuses to overwrite an existing seed, before any dialog or page read", async () => {
    let asked = 0, read = 0;
    const { d, stored } = saveDeps({ hasTotp: () => true, confirm: async () => { asked++; return "allow"; },
      readPage: async () => { read++; return { texts: [SEED] }; } });
    expect(await saveTotp(SARGS, d)).toEqual({ saved: false, reason: "exists" });
    expect([asked, read, stored.length]).toEqual([0, 0, 0]);
  });

  test("tab on another origin: origin_mismatch, nothing read", async () => {
    let read = 0;
    const { d } = saveDeps({ getOrigin: async () => "https://evil.example.org", readPage: async () => { read++; return { texts: [SEED] }; } });
    expect(await saveTotp(SARGS, d)).toEqual({ saved: false, reason: "origin_mismatch" });
    expect(read).toBe(0);
  });

  test("denied consent saves nothing", async () => {
    const { d, stored } = saveDeps({ confirm: async () => "deny" });
    expect(await saveTotp(SARGS, d)).toEqual({ saved: false, reason: "user_denied" });
    expect(stored.length).toBe(0);
  });

  test("bad input is refused before the browser is touched", async () => {
    const { d } = saveDeps({ resolveTarget: async () => { throw new Error("touched"); } });
    expect(await saveTotp({ ...SARGS, name: "bad name" }, d)).toEqual({ saved: false, reason: "invalid_name" });
    expect(await saveTotp({ ...SARGS, origin: "http://example.com" }, d)).toEqual({ saved: false, reason: "invalid_origin" });
    expect(await saveTotp({ ...SARGS, account: 'a"b' }, d)).toEqual({ saved: false, reason: "invalid_account" });
  });

  test("a seed argument is ignored, never stored", async () => {
    const { d, stored } = saveDeps({ readPage: async () => ({ texts: ["nothing here"] }) });
    const r = await saveTotp({ ...SARGS, seed: "JBSWY3DPEHPK3PXP" }, d);
    expect(r).toEqual({ saved: false, reason: "no_seed" });
    expect(stored.length).toBe(0);
  });

  test("QR element: decodes via decodeQr, else qr_unsupported", async () => {
    const ok = saveDeps({ readPage: async () => ({ qr: true }), decodeQr: async () => `otpauth://totp/x?secret=${SEED}` });
    expect(await saveTotp(SARGS, ok.d)).toMatchObject({ saved: true, verified: true });
    const no = saveDeps({ readPage: async () => ({ qr: true }), decodeQr: async () => null });
    expect(await saveTotp(SARGS, no.d)).toEqual({ saved: false, reason: "qr_unsupported" });
  });

  test("a store that does not read back is verify_failed", async () => {
    const { d } = saveDeps({ readSeed: () => "JBSWY3DPEHPK3PXP" });
    expect(await saveTotp(SARGS, d)).toEqual({ saved: false, reason: "verify_failed" });
  });

  test("no branch leaks the seed or the code", async () => {
    const variants: Partial<TotpSaveDeps>[] = [
      {}, { confirm: async () => "deny" }, { hasTotp: () => true }, { getOrigin: async () => "https://evil.example.org" },
      { storeTotp: () => { throw new Error(`boom ${SEED}`); } }, { readSeed: () => null },
      { typeIntoField: async () => { throw new Error(`typed ${SEED}`); } },
    ];
    for (const v of variants) {
      const { d } = saveDeps({ totpCode: () => "998877", ...v });
      const r = await saveTotp({ ...SARGS, confirm: true }, d).catch((e) => ({ error: String(e) }));
      const j = JSON.stringify(r);
      expect(j).not.toContain(SEED);
      expect(j).not.toContain("JBSWY3DPEHPK3PXP");
      expect(j).not.toContain("998877");
    }
  });
});

// ── 3. fill_totp: stored, logged fill-origin mapping ─────────────────────────

function fillDeps(tabOrigin: string, entry: { origin: string; fill: string[] } | null, log: string[], typed: string[]): Deps {
  return {
    resolveCredential: async () => ({ cred: { origin: CRED_ORIGIN, username: "alice", getSecret: () => "pw" }, backend: "keychain" }),
    resolveSecret: async () => null,
    resolveTarget: async () => ({ wsUrl: "ws://stub", url: tabOrigin }),
    withConn: async (_ws, fn) => fn(send),
    getOrigin: async () => tabOrigin,
    getLoaderId: async () => "L1",
    confirmInjection: async () => true,
    confirmSecret: async () => true,
    detectLoginFields: async () => ({}),
    typeIntoField: async (_s, _sel, v) => { typed.push(v); },
    probeFields: async (_s, attr, token) => [
      { sel: `[${attr}="${token}-0"]`, type: "text", name: "otp", id: "", placeholder: "", label: "",
        autocomplete: "one-time-code", focused: false },
    ],
    inspectField: async () => ({ type: "text", visible: true }),
    totpCode: () => "445566",
    keychainHasTotp: () => true,
    keychainTotpSeed: () => SEED,
    keychainTotpEntry: () => entry,
    log: (l) => log.push(l),
  };
}
const FARGS = { tabId: "T1", domain: "example.com", name: "example" };

describe("fill_totp origin mapping", () => {
  test("credential origin: filled, not mapped, no log line", async () => {
    const log: string[] = [], typed: string[] = [];
    expect(await fillTotp(FARGS, fillDeps(CRED_ORIGIN, { origin: ENROL, fill: [] }, log, typed))).toEqual({ filled: true });
    expect(log).toEqual([]);
  });

  test("the seed entry's own origin (where it was enrolled) is a mapped fill, logged", async () => {
    const log: string[] = [], typed: string[] = [];
    const r = await fillTotp(FARGS, fillDeps(ENROL, { origin: ENROL, fill: [] }, log, typed));
    expect(r).toEqual({ filled: true, mappedOrigin: ENROL });
    expect(typed).toEqual(["445566"]);
    expect(log.length).toBe(1);
    expect(log[0]).toContain("apinj-totp:example");
    expect(log[0]).toContain(ENROL);
    expect(log[0]).toContain(CRED_ORIGIN);
    expect(log[0]).not.toContain(SEED);
    expect(log[0]).not.toContain("445566");
  });

  test("a fill= origin stored by hand is a mapped fill", async () => {
    const log: string[] = [], typed: string[] = [];
    const other = "https://verify.example.org";
    expect(await fillTotp(FARGS, fillDeps(other, { origin: "", fill: [other] }, log, typed)))
      .toEqual({ filled: true, mappedOrigin: other });
  });

  test("an unmapped origin is still origin_mismatch", async () => {
    const log: string[] = [], typed: string[] = [];
    expect(await fillTotp(FARGS, fillDeps("https://evil.example.org", { origin: ENROL, fill: [] }, log, typed)))
      .toEqual({ filled: false, reason: "origin_mismatch" });
    expect(typed).toEqual([]);
  });

  test("a mapping passed as a call argument is ignored", async () => {
    const log: string[] = [], typed: string[] = [];
    const evil = "https://evil.example.org";
    const r = await fillTotp({ ...FARGS, fillOrigin: evil, fill: [evil] }, fillDeps(evil, null, log, typed));
    expect(r).toEqual({ filled: false, reason: "origin_mismatch" });
  });

  test("consent for a mapped fill names the mapped origin", async () => {
    const log: string[] = [], typed: string[] = [];
    const asked: string[] = [];
    const d = fillDeps(ENROL, { origin: ENROL, fill: [] }, log, typed);
    d.confirmInjection = async (o) => { asked.push(o); return true; };
    await fillTotp(FARGS, d);
    expect(asked).toEqual([ENROL]);
  });
});

// ── Real `security` on a throwaway keychain (macOS only; CI is Linux) ────────

describe.skipIf(process.platform !== "darwin")("keychain round trip on a temp keychain", () => {
  test("seed goes over stdin, never argv; entry carries origin and fill=; reads back", async () => {
    const dir = mkdtempSync(join(tmpdir(), "apinj-totp-"));
    const kc = join(dir, "test.keychain-db");
    const argv: string[][] = [];
    try {
      execFileSync("security", ["create-keychain", "-p", "apinj-test", kc]);
      execFileSync("security", ["unlock-keychain", "-p", "apinj-test", kc]);
      const run = (args: string[]) => { argv.push(args); return execFileSync("security", args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }); };
      const io = { keychain: kc, run };
      expect(await keychainHasTotp("example", io)).toBe(false);
      await keychainStoreTotp({ name: "example", account: "alice@example.com", origin: ENROL, seed: SEED, fill: ["https://verify.example.org"] }, io);
      expect(await keychainHasTotp("example", io)).toBe(true);
      const e = (await keychainTotpEntry("example", io))!;
      expect(e).toMatchObject({ origin: ENROL, fill: ["https://verify.example.org"] });
      expect(await keychainTotpSeed("example", io)).toBe(SEED);
      // Held to the entry that was read: the seed comes back while it is that one, and not once it is another.
      expect(await keychainTotpSeed("example", io, e.seen)).toBe(SEED);
      execFileSync("security", ["add-generic-password", "-U", "-s", "apinj-totp:example", "-a", "alice@example.com", "-j", "https://other.example.org", "-w", "made-up", kc]);
      await expect(keychainTotpSeed("example", io, e.seen)).rejects.toThrow("vault_error");
      for (const a of argv) expect(a.join(" ")).not.toContain(SEED);
    } finally {
      try { execFileSync("security", ["delete-keychain", kc]); } catch { /* already gone */ }
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

test("totp-enrol.ts loads first without an init-order cycle (fresh process)", () => {
  const r = Bun.spawnSync(["bun", "-e", 'const m = await import("./src/totp-enrol.ts"); const t = await import("./src/tools.ts"); if (typeof m.saveTotp !== "function" || typeof t.TOOLS.save_totp !== "function") process.exit(3);'], { cwd: `${import.meta.dir}/..` });
  expect(r.stderr.toString()).not.toContain("before initialization");
  expect(r.exitCode).toBe(0);
});
