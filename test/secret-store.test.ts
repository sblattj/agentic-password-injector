import { afterAll, beforeEach, describe, expect, test } from "bun:test";
import { chmodSync, mkdtempSync, readFileSync, rmSync, statSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  isItemNotFound, keychainExisting, keychainLookup, keychainStore, keychainStoreTotp, keychainTotpSeed,
  keychainTotpNameForLogin, securityQuote, keychainBwMasterPassword,
} from "../src/vault/keychain.ts";
import {
  FileStore, libsecretUsable, runCompat, runCompatStdin, selectBackend, splitSecurityLine, storePassphrase,
  type Exec, type SecretStore,
} from "../src/vault/store.ts";
import { run as cli } from "../src/secret-store-cli.ts";

// The store layer, on every platform, with no Keychain anywhere: a FileStore
// on a throwaway file, reached through the same `security`-shaped runners the
// production seams use off macOS.

const dir = mkdtempSync(join(tmpdir(), "apinj-store-unit-"));
const PASS = "unit-test-passphrase-not-secret";
let n = 0;
let path = "";
let env: Record<string, string> = {};
let store: FileStore;
const io = () => ({
  run: (a: string[]) => runCompat(a, () => store),
  runStdin: (i: string) => runCompatStdin(i, () => store),
});

beforeEach(() => {
  path = join(dir, `s${n++}`, "secrets.json");
  env = { APINJ_STORE_PASSPHRASE: PASS };
  store = new FileStore(path, env);
});
afterAll(() => rmSync(dir, { recursive: true, force: true }));

describe("backend selection", () => {
  const none = () => false;
  test("macOS stays on the Keychain unless told otherwise", () => {
    expect(selectBackend({ env: {}, platform: "darwin", fileExists: none, libsecretUsable: () => true }).backend).toEqual({ kind: "keychain" });
    expect(selectBackend({ env: { APINJ_SECRET_STORE: "file", HOME: "/h" }, platform: "darwin" }).backend)
      .toEqual({ kind: "file", path: "/h/.local/share/agentic-password-injector/secrets.json" });
  });
  test("Linux: an existing file wins, then an unlocked keyring, else the file", () => {
    const e = { HOME: "/h" };
    expect(selectBackend({ env: e, platform: "linux", fileExists: () => true, libsecretUsable: () => true }).backend.kind).toBe("file");
    expect(selectBackend({ env: e, platform: "linux", fileExists: none, libsecretUsable: () => true }).backend.kind).toBe("libsecret");
    const f = selectBackend({ env: e, platform: "linux", fileExists: none, libsecretUsable: none });
    expect(f).toEqual({ backend: { kind: "file", path: "/h/.local/share/agentic-password-injector/secrets.json" }, reason: "no unlocked Secret Service running" });
  });
  test("XDG_DATA_HOME and APINJ_SECRET_STORE_FILE move the file", () => {
    expect(selectBackend({ env: { HOME: "/h", XDG_DATA_HOME: "/d" }, platform: "linux", fileExists: none, libsecretUsable: none }).backend)
      .toEqual({ kind: "file", path: "/d/agentic-password-injector/secrets.json" });
    expect(selectBackend({ env: { APINJ_SECRET_STORE_FILE: "/x/s.json" }, platform: "linux", fileExists: none, libsecretUsable: none }).backend)
      .toEqual({ kind: "file", path: "/x/s.json" });
  });
  test("a bad APINJ_SECRET_STORE is a fault, not a silent default", () => {
    expect(() => selectBackend({ env: { APINJ_SECRET_STORE: "vault" }, platform: "linux" })).toThrow(/must be keychain, file or libsecret/);
  });
});

describe("libsecret detection never starts a keyring and needs an unlocked default", () => {
  const fake = (owner: boolean, locked: boolean | "missing"): { x: Exec; calls: string[][] } => {
    const calls: string[][] = [];
    const x: Exec = (cmd, args) => {
      calls.push([cmd, ...args]);
      if (args.includes("NameHasOwner")) return { status: 0, stdout: JSON.stringify({ type: "b", data: [owner] }) + "\n" };
      if (args.includes("Locked")) return locked === "missing" ? { status: 1, stdout: "" } : { status: 0, stdout: JSON.stringify({ type: "b", data: locked }) + "\n" };
      return { status: 1, stdout: "" };
    };
    return { x, calls };
  };
  test("no owner: false, and the collection is never touched (that would D-Bus-activate a daemon)", () => {
    const f = fake(false, false);
    expect(libsecretUsable(f.x)).toBe(false);
    expect(f.calls.some((c) => c.includes("Locked"))).toBe(false);
  });
  test("running but no default collection, or locked: false", () => {
    expect(libsecretUsable(fake(true, "missing").x)).toBe(false);
    expect(libsecretUsable(fake(true, true).x)).toBe(false);
  });
  test("running and unlocked: true", () => expect(libsecretUsable(fake(true, false).x)).toBe(true));
});

describe("security -i line parsing", () => {
  test("every value securityQuote writes splits back byte for byte", () => {
    for (const v of ['a\\b', 'a\\\\b', 'ab\\', 'a"b', "it's", "$HOME", "{}[]|&;#!*?~%^", "two words", ""]) {
      expect(splitSecurityLine(`add-generic-password -s ${securityQuote("apinj:x")} -w ${v === "" ? '""' : securityQuote(v)}`))
        .toEqual(["add-generic-password", "-s", "apinj:x", "-w", v]);
    }
  });
  test("an unterminated quote is a fault", () => {
    expect(() => splitSecurityLine('add-generic-password -s "apinj:x')).toThrow();
  });
});

describe("the security-shaped answers keychain.ts relies on", () => {
  test("a miss is exit 44, which isItemNotFound reads as a miss", () => {
    let e: unknown;
    try { runCompat(["find-generic-password", "-s", "apinj:none"], () => store); } catch (x) { e = x; }
    expect(isItemNotFound(e)).toBe(true);
  });
  test("an unknown option is a fault, never a miss", () => {
    let e: unknown;
    try { runCompat(["find-generic-password", "-s", "apinj:x", "-g"], () => store); } catch (x) { e = x; }
    expect(isItemNotFound(e)).toBe(false);
  });
  test("keychain.ts round-trips a login, a TOTP seed and a Bitwarden master password", async () => {
    await keychainStore({ name: "bank", origin: "https://bank.example", username: "alice", password: 'p"w\\x y' }, {}, io());
    expect(await keychainExisting("bank", io())).toEqual({ account: "alice" });
    const c = await keychainLookup("bank", io());
    expect(c?.origin).toBe("https://bank.example");
    expect(await c?.getSecret()).toBe('p"w\\x y');
    // The registrable-domain check needs a real public suffix, so .com here.
    await keychainStoreTotp({ name: "alice", account: "alice", origin: "https://login.mybank.com", seed: "JBSWY3DPEHPK3PXP" }, io());
    expect(await keychainTotpNameForLogin("www.mybank.com", "alice", "https://www.mybank.com", io())).toBe("alice");
    expect(await keychainTotpNameForLogin("www.mybank.com", "alice", "https://other.com", io())).toBe(null);
    expect(await keychainTotpSeed("alice", io())).toBe("JBSWY3DPEHPK3PXP");
    store.add({ service: "apinj-bw:main", account: "me", comment: "", secret: "bw-master" }, false);
    expect(await keychainBwMasterPassword("main", { run: io().run })).toBe("bw-master");
  });
});

describe("encrypted file store", () => {
  test("attributes read with no passphrase at all; the secret needs it", () => {
    store.add({ service: "apinj:a", account: "u", comment: "https://a.example", secret: "s3cret-value" }, false);
    const bare = new FileStore(path, {});
    expect(bare.find("apinj:a")).toEqual({ service: "apinj:a", account: "u", comment: "https://a.example" });
    expect(() => bare.read("apinj:a")).toThrow(/passphrase is not set/);
    expect(store.read("apinj:a")).toBe("s3cret-value");
  });
  test("the file is 0600 in a 0700 directory and holds no plaintext", () => {
    store.add({ service: "apinj:a", account: "u", comment: "https://a.example", secret: "s3cret-value" }, false);
    expect(statSync(path).mode & 0o777).toBe(0o600);
    expect(statSync(join(path, "..")).mode & 0o777).toBe(0o700);
    expect(readFileSync(path, "utf8").includes("s3cret-value")).toBe(false);
  });
  test("a wrong passphrase is a fault on read AND on write, and writes nothing", () => {
    store.add({ service: "apinj:a", account: "u", comment: "", secret: "one" }, false);
    const before = readFileSync(path, "utf8");
    const wrong = new FileStore(path, { APINJ_STORE_PASSPHRASE: "wrong" });
    expect(() => wrong.read("apinj:a")).toThrow(/passphrase is wrong/);
    expect(() => wrong.add({ service: "apinj:b", account: "u", comment: "", secret: "two" }, false)).toThrow(/passphrase is wrong/);
    expect(readFileSync(path, "utf8")).toBe(before);
  });
  test("an edited origin binding or a moved ciphertext fails to decrypt", () => {
    store.add({ service: "apinj:a", account: "u", comment: "https://a.example", secret: "for-a" }, false);
    store.add({ service: "apinj:b", account: "u", comment: "https://b.example", secret: "for-b" }, false);
    const d = JSON.parse(readFileSync(path, "utf8"));
    d.items[0].comment = "https://evil.example";
    d.items[1].secret = JSON.parse(readFileSync(path, "utf8")).items[0].secret;
    writeFileSync(path, JSON.stringify(d));
    expect(() => store.read("apinj:a")).toThrow(/integrity/);
    expect(() => store.read("apinj:b")).toThrow(/integrity/);
  });
  test("add without -U refuses a duplicate (exit 45); -U replaces; remove takes the first match", () => {
    store.add({ service: "apinj:a", account: "u", comment: "c1", secret: "one" }, false);
    let st: number | undefined;
    try { store.add({ service: "apinj:a", account: "u", comment: "c2", secret: "two" }, false); } catch (e) { st = (e as { status?: number }).status; }
    expect(st).toBe(45);
    store.add({ service: "apinj:a", account: "u", comment: "c2", secret: "two" }, true);
    expect(store.find("apinj:a")?.comment).toBe("c2");
    expect(store.read("apinj:a")).toBe("two");
    store.add({ service: "apinj:a", account: "v", comment: "c3", secret: "three" }, false);
    expect(store.remove("apinj:a", "u")).toBe(true);
    expect(store.find("apinj:a")?.account).toBe("v");
    expect(store.remove("apinj:a", "u")).toBe(false);
  });
  test("a damaged file is a fault, never an empty store", () => {
    store.add({ service: "apinj:a", account: "u", comment: "", secret: "x" }, false);
    writeFileSync(path, "{not json");
    expect(() => store.find("apinj:a")).toThrow(/damaged/);
  });
  test("a lock file left by a crashed writer (over 30 s old) is broken, not waited on forever", () => {
    store.add({ service: "apinj:a", account: "u", comment: "", secret: "x" }, false);
    writeFileSync(`${path}.lock`, "");
    const t = new Date(Date.now() - 60_000);
    utimesSync(`${path}.lock`, t, t);
    store.add({ service: "apinj:b", account: "u", comment: "", secret: "y" }, false);
    expect(store.find("apinj:b")?.account).toBe("u");
  });
});

describe("passphrase file", () => {
  test("read when private, refused when group or world can read it", () => {
    const f = join(dir, `pp${n++}`);
    writeFileSync(f, "from-file\n", { mode: 0o600 });
    expect(storePassphrase({ APINJ_STORE_PASSPHRASE_FILE: f })).toBe("from-file");
    chmodSync(f, 0o644);
    expect(() => storePassphrase({ APINJ_STORE_PASSPHRASE_FILE: f })).toThrow(/chmod 600/);
  });
  test("the env var wins over the file", () => {
    expect(storePassphrase({ APINJ_STORE_PASSPHRASE: "env", APINJ_STORE_PASSPHRASE_FILE: "/nonexistent" })).toBe("env");
  });
});

describe("apinj-secret-store CLI", () => {
  const capture = (s: SecretStore, secret = "cli-secret") => {
    const o: string[] = [], e: string[] = [];
    return { o, e, io: { store: s, readSecret: () => secret, out: (x: string) => o.push(x), err: (x: string) => e.push(x) } };
  };
  test("init, add, list, delete; list and add never print the secret", () => {
    const c = capture(store);
    expect(cli(["init"], c.io)).toBe(0);
    expect(cli(["init"], c.io)).toBe(1);
    expect(cli(["add", "-s", "apinj:bank", "-a", "alice", "-j", "https://bank.example sel=allow"], c.io)).toBe(0);
    expect(cli(["add", "-s", "apinj:bank", "-a", "alice", "-j", "https://bank.example"], c.io)).toBe(1);
    expect(c.e.at(-1)).toContain("exists");
    expect(cli(["list"], c.io)).toBe(0);
    expect(c.o).toContain("apinj:bank\talice\thttps://bank.example sel=allow");
    expect([...c.o, ...c.e].join("\n").includes("cli-secret")).toBe(false);
    expect(store.read("apinj:bank")).toBe("cli-secret");
    expect(cli(["delete", "-s", "apinj:bank", "-a", "alice"], c.io)).toBe(0);
    expect(store.find("apinj:bank")).toBe(null);
  });
  test("refuses a bad service, a missing account and a secret the read path would mangle", () => {
    expect(cli(["add", "-s", "bank", "-a", "u"], capture(store).io)).toBe(2);
    expect(cli(["add", "-s", "apinj:bank"], capture(store).io)).toBe(2);
    expect(cli(["add", "-s", "apinj:bank", "-a", "u"], capture(store, " padded ").io)).toBe(2);
    expect(cli(["add", "-s", "apinj:bank", "-a", "u"], capture(store, "").io)).toBe(2);
    expect(store.find("apinj:bank")).toBe(null);
  });
});
