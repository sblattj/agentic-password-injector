import { afterAll, expect, test } from "bun:test";
import {
  keychainClearSiblingHosts, keychainExisting, keychainLookup, keychainSiblingHosts, keychainStore,
  keychainStoreSiblingHosts, keychainStoreTotp, keychainTotpEntry, keychainTotpSeed,
} from "../src/vault/keychain.ts";
import { passkeyLookup, passkeyStore } from "../src/vault/passkey.ts";
import { LibsecretStore, libsecretUsable, selectBackend } from "../src/vault/store.ts";

// The libsecret backend against a REAL Secret Service. Opt-in only
// (APINJ_TEST_LIBSECRET=1): it writes to whatever keyring the session bus
// offers, so run it only inside a throwaway one, e.g.
//
//   dbus-run-session -- sh -c 'eval "$(printf pw | gnome-keyring-daemon --unlock --components=secrets)";
//     APINJ_TEST_LIBSECRET=1 bun test test/secret-store-libsecret.test.ts'

const on = process.platform === "linux" && process.env.APINJ_TEST_LIBSECRET === "1";
const saved = process.env.APINJ_SECRET_STORE;
const savedFile = process.env.APINJ_SECRET_STORE_FILE;

afterAll(() => {
  if (!on) return;
  const s = new LibsecretStore();
  for (const i of s.list()) if (i.service.endsWith(":ls-test") || i.service.includes("ls-test")) s.remove(i.service, i.account ?? undefined);
  if (saved === undefined) delete process.env.APINJ_SECRET_STORE; else process.env.APINJ_SECRET_STORE = saved;
  if (savedFile === undefined) delete process.env.APINJ_SECRET_STORE_FILE; else process.env.APINJ_SECRET_STORE_FILE = savedFile;
});

test.if(on)("an unlocked keyring is detected and picked when no store file exists", () => {
  delete process.env.APINJ_SECRET_STORE;
  process.env.APINJ_SECRET_STORE_FILE = "/nonexistent/apinj-secrets.json";
  expect(libsecretUsable()).toBe(true);
  expect(selectBackend().backend.kind).toBe("libsecret");
});

test.if(on)("production entry points round-trip through libsecret", async () => {
  delete process.env.APINJ_SECRET_STORE;
  process.env.APINJ_SECRET_STORE_FILE = "/nonexistent/apinj-secrets.json";
  await keychainStore({ name: "ls-test", origin: "https://auth.ls.example", username: "alice", password: 'pw "q" \\ x' });
  expect(await keychainExisting("ls-test")).toEqual({ account: "alice" });
  const c = await keychainLookup("ls-test");
  expect(c?.origin).toBe("https://auth.ls.example");
  expect(await c?.getSecret()).toBe('pw "q" \\ x');
  await keychainStore({ name: "ls-test", origin: "https://auth.ls.example", username: "bob", password: "second" }, { replace: { account: "alice" } });
  const d = await keychainLookup("ls-test");
  expect(d?.username).toBe("bob");
  expect(await d?.getSecret()).toBe("second");

  await keychainStoreTotp({ name: "ls-test", account: "alice", origin: "https://auth.ls.example", seed: "JBSWY3DPEHPK3PXP", fill: ["https://v.ls.example"] });
  expect(await keychainTotpSeed("ls-test")).toBe("JBSWY3DPEHPK3PXP");
  expect(await keychainTotpEntry("ls-test")).toMatchObject({ origin: "https://auth.ls.example", fill: ["https://v.ls.example"] });
  await expect(keychainStoreTotp({ name: "ls-test", account: "alice", origin: "https://auth.ls.example", seed: "KRSXG5CTMVRXEZLU" })).rejects.toThrow();

  expect(await keychainStoreSiblingHosts("https://online.example.com", ["www.example.com"])).toEqual(["www.example.com"]);
  expect(await keychainSiblingHosts("https://online.example.com")).toEqual(["www.example.com"]);
  expect(await keychainClearSiblingHosts("https://online.example.com")).toBe(true);

  const rec = { credentialId: "AAEC", rpId: "ls.example", privateKey: "MIGHAgEA", userHandle: "", signCount: 3 };
  await passkeyStore("ls-test", "https://ls.example", rec);
  expect(await (await passkeyLookup("ls-test"))?.getRecord()).toEqual(rec);
});

test.if(on)("attribute reads never carry the secret", () => {
  const s = new LibsecretStore((cmd, args, input) => {
    const r = Bun.spawnSync([cmd, ...args], { stdin: input === undefined ? "ignore" : Buffer.from(input) });
    const stdout = r.stdout.toString();
    if (cmd === "busctl") expect(stdout.includes("pw-never-in-attrs")).toBe(false);
    return { status: r.exitCode, stdout };
  });
  s.add({ service: "apinj:ls-test-attrs", account: "a", comment: "https://x.example", secret: "pw-never-in-attrs" }, false);
  expect(s.find("apinj:ls-test-attrs")).toEqual({ service: "apinj:ls-test-attrs", account: "a", comment: "https://x.example" });
  expect(s.list().some((i) => i.service === "apinj:ls-test-attrs")).toBe(true);
  expect(s.remove("apinj:ls-test-attrs")).toBe(true);
});
