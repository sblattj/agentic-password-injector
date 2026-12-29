import { afterAll, beforeEach, describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  keychainClearCodeOnly, keychainClearSiblingHosts, keychainCodeOnlyEntry, keychainExisting, keychainHasTotp,
  keychainLookup, keychainSecret, keychainSiblingHosts, keychainStore, keychainStoreCodeOnly,
  keychainStoreSiblingHosts, keychainStoreTotp, keychainTotpEntry, keychainTotpName, keychainTotpSeed,
} from "../src/vault/keychain.ts";
import { passkeyLookup, passkeyStore } from "../src/vault/passkey.ts";
import { resolveCredentialWith, productionBackends } from "../src/vault/index.ts";

// Linux has no `security` and no Keychain. These tests drive the PRODUCTION
// entry points with no io seam at all, so they pass only when the default path
// on Linux reaches a real secret store (the encrypted file store here, forced
// by APINJ_SECRET_STORE=file and pointed at a throwaway file).
//
// macOS is skipped on purpose: there the default path IS the login keychain,
// and no test may write to it.

const linux = process.platform === "linux";
const dir = mkdtempSync(join(tmpdir(), "apinj-store-"));
const file = join(dir, "secrets.json");
// A throwaway test value, not a real secret.
const PASS = "test-passphrase-not-secret";
const saved = { ...process.env };

beforeEach(() => {
  rmSync(file, { force: true });
  process.env.APINJ_SECRET_STORE = "file";
  process.env.APINJ_SECRET_STORE_FILE = file;
  process.env.APINJ_STORE_PASSPHRASE = PASS;
  delete process.env.APINJ_STORE_PASSPHRASE_FILE;
});
afterAll(() => {
  for (const k of ["APINJ_SECRET_STORE", "APINJ_SECRET_STORE_FILE", "APINJ_STORE_PASSPHRASE", "APINJ_STORE_PASSPHRASE_FILE"]) {
    if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k];
  }
  rmSync(dir, { recursive: true, force: true });
});

describe.skipIf(!linux)("Linux default secret store (no Keychain)", () => {
  test("save_credential's write, then login's lookup and lazy read, round-trip", async () => {
    expect(await keychainExisting("mybank")).toBe(null);
    await keychainStore({ name: "mybank", origin: "https://auth.mybank.example", username: "alice", password: "pw-1 with space" });
    expect(await keychainExisting("mybank")).toEqual({ account: "alice" });
    const c = await keychainLookup("mybank");
    expect(c?.username).toBe("alice");
    expect(c?.origin).toBe("https://auth.mybank.example");
    expect(await c?.getSecret()).toBe("pw-1 with space");
  });

  test("the store file holds no plaintext secret and is private to the user", async () => {
    await keychainStore({ name: "mybank", origin: "https://auth.mybank.example", username: "alice", password: "zebra-unique-pw-77" });
    await keychainStoreTotp({ name: "mybank", account: "alice", origin: "https://auth.mybank.example", seed: "JBSWY3DPEHPK3PXPJBSWY3DP" });
    const raw = readFileSync(file, "utf8");
    expect(raw.includes("zebra-unique-pw-77")).toBe(false);
    expect(raw.includes("JBSWY3DPEHPK3PXPJBSWY3DP")).toBe(false);
    expect(statSync(file).mode & 0o777).toBe(0o600);
  });

  test("replacing under the same and under a different account keeps one live entry", async () => {
    await keychainStore({ name: "site", origin: "https://a.example", username: "alice", password: "one" });
    await keychainStore({ name: "site", origin: "https://a.example", username: "alice", password: "two" }, { replace: { account: "alice" } });
    expect(await (await keychainLookup("site"))?.getSecret()).toBe("two");
    await keychainStore({ name: "site", origin: "https://a.example", username: "bob", password: "three" }, { replace: { account: "alice" } });
    const c = await keychainLookup("site");
    expect(c?.username).toBe("bob");
    expect(await c?.getSecret()).toBe("three");
  });

  test("a named secret reads its flags from the comment", async () => {
    await keychainStore({ name: "ssn", origin: "https://forms.example", username: "me", password: "123-45-6789" });
    const s = await keychainSecret("ssn");
    expect(s?.origin).toBe("https://forms.example");
    expect(await s?.getSecret()).toBe("123-45-6789");
  });

  test("TOTP seeds: save_totp's write, has_totp, alias lookup, seed and fill origins", async () => {
    expect(await keychainHasTotp("github-alice")).toBe(false);
    await keychainStoreTotp({
      name: "github-alice", account: "alice", origin: "https://github.com",
      seed: "JBSWY3DPEHPK3PXPJBSWY3DP", fill: ["https://verify.github.com"],
    });
    expect(await keychainHasTotp("github-alice")).toBe(true);
    expect(await keychainTotpName("github.com", "alice")).toBe("github-alice");
    expect(await keychainTotpName("github.com", "bob")).toBe(null);
    expect(await keychainTotpSeed("github-alice")).toBe("JBSWY3DPEHPK3PXPJBSWY3DP");
    const e = (await keychainTotpEntry("github-alice", {}, "alice"))!;
    expect(e).toMatchObject({ origin: "https://github.com", fill: ["https://verify.github.com"] });
    expect(await keychainTotpSeed("github-alice", {}, e.seen)).toBe("JBSWY3DPEHPK3PXPJBSWY3DP");
    // No replace path for a seed: a second write of the same entry is refused.
    await expect(keychainStoreTotp({ name: "github-alice", account: "alice", origin: "https://github.com", seed: "KRSXG5CTMVRXEZLUKRSXG5CT" })).rejects
      .toThrow();
    expect(await keychainTotpSeed("github-alice")).toBe("JBSWY3DPEHPK3PXPJBSWY3DP");
  });

  test("sibling hosts and code-only entries", async () => {
    expect(await keychainStoreSiblingHosts("https://online.example.com", ["www.example.com"])).toEqual(["www.example.com"]);
    expect(await keychainSiblingHosts("https://online.example.com")).toEqual(["www.example.com"]);
    expect(await keychainClearSiblingHosts("https://online.example.com")).toBe(true);
    expect(await keychainSiblingHosts("https://online.example.com")).toEqual([]);

    await keychainStoreCodeOnly({ name: "mailsite", origin: "https://www.mail.example", username: "alice" });
    expect(await keychainCodeOnlyEntry("mailsite")).toEqual({ codeOnly: true, origin: "https://www.mail.example", account: "alice" });
    expect(await keychainClearCodeOnly("mailsite")).toBe(true);
    expect(await keychainCodeOnlyEntry("mailsite")).toBe(null);
  });

  test("passkeys round-trip", async () => {
    const rec = { credentialId: "AAEC", rpId: "example.com", privateKey: "MIGHAgEA", userHandle: "", signCount: 0 };
    await passkeyStore("ex", "https://example.com", rec);
    const e = await passkeyLookup("ex");
    expect(e?.origin).toBe("https://example.com");
    expect(e?.rpId).toBe("example.com");
    expect(await e?.getRecord()).toEqual(rec);
  });

  test("login's resolver finds the stored credential with no browser installed", async () => {
    await keychainStore({ name: "mybank", origin: "https://auth.mybank.example", username: "alice", password: "pw" });
    const r = await resolveCredentialWith(productionBackends([]), "auth.mybank.example", { name: "mybank" }, []);
    expect("cred" in r && r.cred.username).toBe("alice");
  });

  test("a wrong passphrase is a vault fault, never a miss, and attributes stay readable", async () => {
    await keychainStore({ name: "mybank", origin: "https://auth.mybank.example", username: "alice", password: "pw" });
    process.env.APINJ_STORE_PASSPHRASE = "wrong-passphrase";
    const c = await keychainLookup("mybank");
    expect(c?.username).toBe("alice");
    await expect(c!.getSecret()).rejects.toThrow();
    await expect(keychainStore({ name: "other", origin: "https://o.example", username: "o", password: "pw" })).rejects.toThrow();
  });
});
