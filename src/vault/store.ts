import { execFile, spawnSync } from "node:child_process";
import { createCipheriv, createDecipheriv, createHash, randomBytes, scryptSync } from "node:crypto";
import { chmodSync, closeSync, existsSync, mkdirSync, openSync, readFileSync, renameSync, statSync, unlinkSync, writeSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

// ── Where secrets live, per platform ─────────────────────────────────────────
//
// Every read and write of a saved login, TOTP seed, passkey, sibling list or
// code-only binding goes through two runner seams that speak `security`'s
// vocabulary (src/vault/keychain.ts, src/vault/passkey.ts):
//
//   find-generic-password   -s SVC [-a ACCT] [-w] [KEYCHAIN]
//   delete-generic-password -s SVC [-a ACCT] [KEYCHAIN]
//   -i, one line per item:  add-generic-password [-U] -s .. -a .. -j .. -w .. [KEYCHAIN]
//
// On macOS (the default there) those runners spawn `security` exactly as they
// always did. Everywhere else there is no `security`, so the same calls are
// answered by a `SecretStore`, with `security`'s output shape (`"acct"<blob>=`,
// `"icmt"<blob>=`) and exit codes (44 = no such item, 45 = duplicate). Keeping
// the vocabulary means every caller's invariants hold unchanged on Linux: reads
// are attributes-first and the secret is read lazily, a miss is null and a
// fault throws, and nothing secret is ever on argv.
//
// Two Linux backends:
//
// - `file` (the default when no unlocked keyring is running, which is every
//   fresh WSL 2 install): an encrypted JSON file. Attributes (service, account,
//   comment) sit in the clear, like Keychain attributes, so a lookup or
//   `list_credentials` never needs the passphrase and never decrypts anything.
//   Each secret is sealed on its own with AES-256-GCM under a key scrypt derives
//   from a passphrase the person sets; the item's service, account and comment
//   are the GCM associated data, so an edited origin binding or a ciphertext
//   moved to another entry fails to decrypt instead of filling.
// - `libsecret`: the freedesktop Secret Service (gnome-keyring, KeePassXC, ...),
//   used when one is already running with an unlocked default collection.
//   Attributes are read over D-Bus with `busctl` (no secret crosses), the secret
//   with `secret-tool lookup` (stdout), writes with `secret-tool store` (stdin).

/** `security`'s exit status for errSecItemNotFound; `isItemNotFound` keys on it. */
export const NOT_FOUND = 44;
/** `security`'s exit status for errSecDuplicateItem. */
export const DUPLICATE = 45;

/** An error shaped like a failed `execFileSync("security")`. Its message is fixed text. */
export class StoreStatusError extends Error {
  constructor(public status: number, msg: string) { super(msg); }
}
const miss = () => new StoreStatusError(NOT_FOUND, "The specified item could not be found in the keychain.");
const fault = (msg: string) => new StoreStatusError(1, msg);

export interface StoreItem { service: string; account: string | null; comment: string }
export interface NewStoreItem { service: string; account: string | null; comment: string; secret: string }

export interface SecretStore {
  readonly kind: "file" | "libsecret";
  /** Attributes only. null on a miss, throws on a fault. Never reads the secret. */
  find(service: string, account?: string): StoreItem | null;
  /** The secret. null on a miss, throws on a fault (a wrong passphrase is a fault). */
  read(service: string, account?: string): string | null;
  /** Adds an item, or with `update` replaces the one with the same service and account. Throws DUPLICATE otherwise. */
  add(item: NewStoreItem, update: boolean): void;
  /** Removes the first item that matches. True when one existed. */
  remove(service: string, account?: string): boolean;
  /** Every item's attributes, no secrets. */
  list(): StoreItem[];
}

// ── Backend selection ─────────────────────────────────────────────────────────

export type Backend = { kind: "keychain" } | { kind: "file"; path: string } | { kind: "libsecret" };
type Env = Record<string, string | undefined>;

function xdg(env: Env, key: string, fallback: string): string {
  const v = env[key];
  return v && v.startsWith("/") ? v : join(env.HOME || homedir(), fallback);
}
export function defaultStorePath(env: Env = process.env): string {
  return env.APINJ_SECRET_STORE_FILE || join(xdg(env, "XDG_DATA_HOME", ".local/share"), "agentic-password-injector", "secrets.json");
}
export function defaultPassphrasePath(env: Env = process.env): string {
  return env.APINJ_STORE_PASSPHRASE_FILE || join(xdg(env, "XDG_CONFIG_HOME", ".config"), "agentic-password-injector", "passphrase");
}

export interface SelectOpts {
  env?: Env;
  platform?: string;
  fileExists?: (p: string) => boolean;
  libsecretUsable?: () => boolean;
}

/**
 * Which store answers, and why. `APINJ_SECRET_STORE` (keychain | file |
 * libsecret) wins on every platform. Unset: macOS is the Keychain, as before.
 * Elsewhere the choice is STICKY: a store file that already exists keeps
 * winning, so starting a keyring later never hides the logins saved in the
 * file; then a running, unlocked Secret Service; else the file.
 */
export function selectBackend(o: SelectOpts = {}): { backend: Backend; reason: string } {
  const env = o.env ?? process.env;
  const path = defaultStorePath(env);
  const forced = env.APINJ_SECRET_STORE;
  if (forced) {
    if (forced === "keychain") return { backend: { kind: "keychain" }, reason: "APINJ_SECRET_STORE=keychain" };
    if (forced === "file") return { backend: { kind: "file", path }, reason: "APINJ_SECRET_STORE=file" };
    if (forced === "libsecret") return { backend: { kind: "libsecret" }, reason: "APINJ_SECRET_STORE=libsecret" };
    throw fault("APINJ_SECRET_STORE must be keychain, file or libsecret");
  }
  if ((o.platform ?? process.platform) === "darwin") return { backend: { kind: "keychain" }, reason: "macOS default" };
  if ((o.fileExists ?? existsSync)(path)) return { backend: { kind: "file", path }, reason: "store file exists" };
  if ((o.libsecretUsable ?? libsecretUsable)()) return { backend: { kind: "libsecret" }, reason: "unlocked Secret Service running" };
  return { backend: { kind: "file", path }, reason: "no unlocked Secret Service running" };
}

// ── The runner seams ──────────────────────────────────────────────────────────

/**
 * Runs macOS `security` without blocking the event loop: a slow Keychain call (a
 * locked keychain, an access prompt a person has to answer) holds up only the
 * request that made it. Resolves with stdout. Rejects with an error that keeps
 * `execFileSync`'s shape, `status` for the exit code and `stderr`, because
 * `isItemNotFound` tells a miss (44) from a fault by `status`.
 * `input` goes to stdin, which is then closed; it never lands on argv.
 */
export function execSecurity(args: string[], input?: string): Promise<string> {
  return new Promise<string>((ok, err) => {
    const child = execFile("security", args, { encoding: "utf8" }, (e, stdout, stderr) => {
      if (!e) return ok(stdout);
      // Async `execFile` puts the exit code in `code`, which holds a string (ENOENT) when nothing ran.
      err(Object.assign(new Error("security failed"), { status: typeof e.code === "number" ? e.code : null, stderr }));
    });
    // `security` may exit before it reads its input. The exit code tells; an unhandled EPIPE would end the server.
    child.stdin?.on("error", () => {});
    child.stdin?.end(input);
  });
}

const lastFor = new Map<string, Promise<void>>();

/**
 * Runs `work` once everything already asked of the same Keychain service name in
 * this process has ended; other names go ahead. Two things rest on it:
 *  - a replace can take two `security` calls, and no read or write of that entry
 *    may land between them;
 *  - a caller that retries while an access prompt is open waits for that prompt
 *    instead of putting up another one.
 */
export async function oneAtATime<T>(service: string, work: () => Promise<T>): Promise<T> {
  const before = lastFor.get(service);
  const mine = (async () => { await before; return work(); })();
  const settled = mine.then(() => {}, () => {});
  lastFor.set(service, settled);
  try { return await mine; }
  finally { if (lastFor.get(service) === settled) lastFor.delete(service); }
}

/** The `-s` service name in these `security` args. */
export function serviceOf(args: string[]): string { return args[args.indexOf("-s") + 1]; }

/** The runner `keychain.ts` and `passkey.ts` use when no test seam is passed. */
export async function defaultRun(args: string[]): Promise<string> {
  const { backend } = selectBackend();
  if (backend.kind === "keychain") {
    return execSecurity(args);
  }
  return runCompat(args, (kc) => openStore(backend, kc));
}

/** The `security -i` runner `keychain.ts` and `passkey.ts` use when no test seam is passed. */
export async function defaultRunStdin(input: string): Promise<string> {
  const { backend } = selectBackend();
  if (backend.kind === "keychain") {
    return execSecurity(["-i"], input);
  }
  return runCompatStdin(input, (kc) => openStore(backend, kc));
}

/**
 * A trailing KEYCHAIN argument (the tests' throwaway keychain, the CLIs'
 * `--keychain FILE`) names a store FILE off macOS, whatever the backend.
 */
export function openStore(b: Exclude<Backend, { kind: "keychain" }>, keychain?: string): SecretStore {
  if (keychain) return new FileStore(keychain);
  return b.kind === "file" ? new FileStore(b.path) : new LibsecretStore();
}

interface Parsed { cmd: string; s?: string; a?: string; j?: string; w?: string; wFlag: boolean; U: boolean; keychain?: string }

function parse(argv: string[], valuedW: boolean): Parsed {
  const [cmd, ...rest] = argv;
  const p: Parsed = { cmd: cmd ?? "", wFlag: false, U: false };
  for (let i = 0; i < rest.length; i++) {
    const t = rest[i];
    if (t === "-s" || t === "-a" || t === "-j" || (t === "-w" && valuedW)) {
      const v = rest[++i];
      if (v === undefined) throw fault("store command is missing a value");
      p[t.slice(1) as "s" | "a" | "j" | "w"] = v;
    } else if (t === "-w") p.wFlag = true;
    else if (t === "-U") p.U = true;
    else if (t.startsWith("-")) throw fault("store command has an unknown option");
    else if (p.keychain === undefined) p.keychain = t;
    else throw fault("store command has an extra argument");
  }
  if (!p.s) throw fault("store command needs a service");
  return p;
}

const attr = (k: string, v: string | null) => `    "${k}"<blob>=${v === null ? "<NULL>" : `"${v}"`}`;

/** Answers one argv-form `security` call from a store, in `security`'s output shape. */
export function runCompat(argv: string[], open: (keychain?: string) => SecretStore): string {
  const p = parse(argv, false);
  const st = open(p.keychain);
  if (p.cmd === "find-generic-password") {
    if (p.wFlag) {
      const w = st.read(p.s!, p.a);
      if (w === null) throw miss();
      return w + "\n";
    }
    const it = st.find(p.s!, p.a);
    if (!it) throw miss();
    return [`keychain: "apinj-secret-store:${st.kind}"`, "class: \"genp\"", "attributes:",
      attr("acct", it.account), attr("icmt", it.comment), attr("svce", it.service)].join("\n") + "\n";
  }
  if (p.cmd === "delete-generic-password") {
    if (!st.remove(p.s!, p.a)) throw miss();
    return "password has been deleted.\n";
  }
  throw fault("store command not supported");
}

/** Splits one `security -i` line: whitespace separates, `"..."` quotes, `\"` and `\\` escape. */
export function splitSecurityLine(line: string): string[] {
  const out: string[] = [];
  let cur = "", inQ = false, has = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inQ) {
      if (ch === "\\" && i + 1 < line.length) { cur += line[++i]; continue; }
      if (ch === '"') { inQ = false; continue; }
      cur += ch;
    } else if (ch === '"') { inQ = true; has = true; }
    else if (/\s/.test(ch)) { if (has) { out.push(cur); cur = ""; has = false; } }
    else { cur += ch; has = true; }
  }
  if (inQ) throw fault("store command has an unterminated quote");
  if (has) out.push(cur);
  return out;
}

/** Answers `security -i` input (add-generic-password lines) from a store. */
export function runCompatStdin(input: string, open: (keychain?: string) => SecretStore): string {
  for (const line of input.split("\n")) {
    const argv = splitSecurityLine(line);
    if (argv.length === 0) continue;
    const p = parse(argv, true);
    if (p.cmd !== "add-generic-password") throw fault("store command not supported");
    if (p.w === undefined) throw fault("store add needs a secret");
    open(p.keychain).add({ service: p.s!, account: p.a ?? null, comment: p.j ?? "", secret: p.w }, p.U);
  }
  return "";
}

// ── Encrypted file store ──────────────────────────────────────────────────────

interface Box { iv: string; ct: string; tag: string }
interface FileItem { service: string; account: string | null; comment: string; secret: Box }
interface FileDoc {
  format: "apinj-secret-store";
  v: 1;
  kdf: { name: "scrypt"; N: number; r: number; p: number; salt: string };
  check: Box;
  items: FileItem[];
}

const FORMAT = "apinj-secret-store";
const CHECK_PLAIN = "apinj-secret-store check";
const CHECK_AAD = "apinj-secret-store:check";
const KDF = { N: 1 << 15, r: 8, p: 1 };
const itemAad = (i: { service: string; account: string | null; comment: string }) =>
  JSON.stringify(["apinj-secret-store:item", i.service, i.account, i.comment]);

/**
 * The passphrase, from `APINJ_STORE_PASSPHRASE`, else the passphrase file
 * (`APINJ_STORE_PASSPHRASE_FILE`, default ~/.config/agentic-password-injector/passphrase),
 * which must be readable by its owner only. Never logged, never in an error.
 */
export function storePassphrase(env: Env = process.env): string {
  const v = env.APINJ_STORE_PASSPHRASE;
  if (v) return v;
  const f = defaultPassphrasePath(env);
  let st;
  try { st = statSync(f); } catch { throw fault("secret store passphrase is not set"); }
  if ((st.mode & 0o077) !== 0) throw fault("secret store passphrase file must be private (chmod 600)");
  let s: string;
  try { s = readFileSync(f, "utf8").replace(/\r?\n$/, ""); } catch { throw fault("secret store passphrase file unreadable"); }
  if (!s) throw fault("secret store passphrase is empty");
  return s;
}

const keyCache = new Map<string, Buffer>();
function deriveKey(passphrase: string, kdf: FileDoc["kdf"]): Buffer {
  const id = createHash("sha256").update(`${kdf.salt}|${kdf.N}|${kdf.r}|${kdf.p}|`).update(passphrase).digest("hex");
  let k = keyCache.get(id);
  if (!k) {
    k = scryptSync(passphrase, Buffer.from(kdf.salt, "base64"), 32, { N: kdf.N, r: kdf.r, p: kdf.p, maxmem: 256 * kdf.N * kdf.r });
    keyCache.set(id, k);
  }
  return k;
}

function seal(key: Buffer, plain: string, aad: string): Box {
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key, iv);
  c.setAAD(Buffer.from(aad));
  const ct = Buffer.concat([c.update(plain, "utf8"), c.final()]);
  return { iv: iv.toString("base64"), ct: ct.toString("base64"), tag: c.getAuthTag().toString("base64") };
}

function open_(key: Buffer, b: Box, aad: string): string | null {
  try {
    const d = createDecipheriv("aes-256-gcm", key, Buffer.from(b.iv, "base64"));
    d.setAAD(Buffer.from(aad));
    d.setAuthTag(Buffer.from(b.tag, "base64"));
    return Buffer.concat([d.update(Buffer.from(b.ct, "base64")), d.final()]).toString("utf8");
  } catch { return null; }
}

const sleep = (ms: number) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

export class FileStore implements SecretStore {
  readonly kind = "file" as const;
  constructor(public readonly path: string, private readonly env: Env = process.env) {}

  private load(): FileDoc | null {
    let raw: string;
    try { raw = readFileSync(this.path, "utf8"); }
    catch (e) {
      if ((e as { code?: string }).code === "ENOENT") return null;
      throw fault("secret store file unreadable");
    }
    let d: FileDoc;
    try { d = JSON.parse(raw); } catch { throw fault("secret store file is damaged"); }
    if (d?.format !== FORMAT || d.v !== 1 || !Array.isArray(d.items) || d.kdf?.name !== "scrypt") {
      throw fault("secret store file is damaged");
    }
    return d;
  }

  /** The key for this file, checked against the file's verifier. A wrong passphrase is a fault. */
  private key(d: FileDoc): Buffer {
    const k = deriveKey(storePassphrase(this.env), d.kdf);
    if (open_(k, d.check, CHECK_AAD) !== CHECK_PLAIN) throw fault("secret store passphrase is wrong");
    return k;
  }

  private match(d: FileDoc, service: string, account?: string): number {
    return d.items.findIndex((i) => i.service === service && (account === undefined || i.account === account));
  }

  private save(d: FileDoc): void {
    mkdirSync(dirname(this.path), { recursive: true, mode: 0o700 });
    const tmp = `${this.path}.tmp-${process.pid}-${randomBytes(4).toString("hex")}`;
    const fd = openSync(tmp, "wx", 0o600);
    try { writeSync(fd, JSON.stringify(d, null, 1) + "\n"); } finally { closeSync(fd); }
    chmodSync(tmp, 0o600);
    renameSync(tmp, this.path);
  }

  /** One writer at a time: an O_EXCL lock file beside the store, stale after 30 s. */
  private locked<T>(fn: () => T): T {
    mkdirSync(dirname(this.path), { recursive: true, mode: 0o700 });
    const lock = `${this.path}.lock`;
    let fd = -1;
    for (let i = 0; fd < 0; i++) {
      try { fd = openSync(lock, "wx", 0o600); }
      catch (e) {
        if ((e as { code?: string }).code !== "EEXIST") throw fault("secret store lock failed");
        try { if (Date.now() - statSync(lock).mtimeMs > 30_000) { unlinkSync(lock); continue; } } catch { continue; }
        if (i > 200) throw fault("secret store is locked by another writer");
        sleep(25);
      }
    }
    try { return fn(); } finally { closeSync(fd); try { unlinkSync(lock); } catch { /* already gone */ } }
  }

  /** Creates an empty store keyed by the current passphrase. Refuses an existing file. */
  init(): void {
    this.locked(() => {
      if (this.load()) throw new StoreStatusError(DUPLICATE, "secret store file exists");
      this.save(this.fresh(storePassphrase(this.env)));
    });
  }

  private fresh(pass: string): FileDoc {
    const kdf = { name: "scrypt" as const, ...KDF, salt: randomBytes(16).toString("base64") };
    return { format: FORMAT, v: 1, kdf, check: seal(deriveKey(pass, kdf), CHECK_PLAIN, CHECK_AAD), items: [] };
  }

  find(service: string, account?: string): StoreItem | null {
    const d = this.load();
    if (!d) return null;
    const i = this.match(d, service, account);
    if (i < 0) return null;
    const { service: s, account: a, comment } = d.items[i];
    return { service: s, account: a, comment };
  }

  read(service: string, account?: string): string | null {
    const d = this.load();
    if (!d) return null;
    const i = this.match(d, service, account);
    if (i < 0) return null;
    const it = d.items[i];
    const v = open_(this.key(d), it.secret, itemAad(it));
    // The passphrase checked out, so a failed open is a tampered or damaged
    // entry (an edited origin binding, a ciphertext moved from another entry).
    if (v === null) throw fault("secret store entry failed its integrity check");
    return v;
  }

  add(item: NewStoreItem, update: boolean): void {
    this.locked(() => {
      const d = this.load() ?? this.fresh(storePassphrase(this.env));
      const key = this.key(d);
      const i = d.items.findIndex((x) => x.service === item.service && x.account === item.account);
      if (i >= 0 && !update) throw new StoreStatusError(DUPLICATE, "The specified item already exists in the keychain.");
      const meta = { service: item.service, account: item.account, comment: item.comment };
      const next: FileItem = { ...meta, secret: seal(key, item.secret, itemAad(meta)) };
      if (i >= 0) d.items[i] = next; else d.items.push(next);
      this.save(d);
    });
  }

  remove(service: string, account?: string): boolean {
    return this.locked(() => {
      const d = this.load();
      if (!d) return false;
      const i = this.match(d, service, account);
      if (i < 0) return false;
      d.items.splice(i, 1);
      this.save(d);
      return true;
    });
  }

  list(): StoreItem[] {
    return (this.load()?.items ?? []).map(({ service, account, comment }) => ({ service, account, comment }));
  }
}

// ── libsecret (freedesktop Secret Service) ────────────────────────────────────

const SS = "org.freedesktop.secrets";
const LABEL = "apinj";
export type Exec = (cmd: string, args: string[], input?: string) => { status: number | null; stdout: string };
const realExec: Exec = (cmd, args, input) => {
  const r = spawnSync(cmd, args, { input, encoding: "utf8", stdio: ["pipe", "pipe", "pipe"], timeout: 15_000 });
  return { status: r.error ? null : r.status, stdout: r.stdout ?? "" };
};

const busJson = (x: Exec, args: string[]): unknown => {
  const r = x("busctl", ["--user", "--json=short", ...args]);
  if (r.status !== 0) throw fault("secret service call failed");
  try { return JSON.parse(r.stdout.split("\n")[0]); } catch { throw fault("secret service reply unreadable"); }
};

let usableCache: boolean | undefined;
/**
 * True when a Secret Service is RUNNING (NameHasOwner, which never starts one)
 * and its default collection exists and is unlocked. A bare D-Bus activation
 * of gnome-keyring on a headless box yields neither, and any use would then
 * need a GUI unlock prompt that never comes.
 */
export function libsecretUsable(x: Exec = realExec): boolean {
  if (x === realExec && usableCache !== undefined) return usableCache;
  let ok = false;
  try {
    if (x === realExec && (!Bun.which("busctl") || !Bun.which("secret-tool"))) return (usableCache = false);
    const owner = busJson(x, ["call", "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "NameHasOwner", "s", SS]) as { data?: unknown[] };
    if (owner?.data?.[0] === true) {
      const locked = busJson(x, ["get-property", SS, "/org/freedesktop/secrets/aliases/default", "org.freedesktop.Secret.Collection", "Locked"]) as { data?: unknown };
      ok = locked?.data === false;
    }
  } catch { ok = false; }
  if (x === realExec) usableCache = ok;
  return ok;
}

export class LibsecretStore implements SecretStore {
  readonly kind = "libsecret" as const;
  constructor(private readonly x: Exec = realExec) {}

  /** Item paths matching the attributes (all items with none). Unlocked first, then locked. */
  private search(service?: string, account?: string): string[] {
    const pairs = [...(service !== undefined ? ["apinj_service", service] : []), ...(account !== undefined ? ["apinj_account", account] : [])];
    const r = busJson(this.x, ["call", SS, "/org/freedesktop/secrets", "org.freedesktop.Secret.Service", "SearchItems", "a{ss}", String(pairs.length / 2), ...pairs]) as { data?: string[][] };
    const [unlocked = [], locked = []] = r?.data ?? [];
    return [...unlocked, ...locked];
  }

  private attrs(path: string): StoreItem | null {
    const r = this.x("busctl", ["--user", "--json=short", "get-property", SS, path, "org.freedesktop.Secret.Item", "Attributes", "Label"]);
    if (r.status !== 0) throw fault("secret service call failed");
    let a: { data?: Record<string, string> }, l: { data?: string };
    try { const [x, y] = r.stdout.trim().split("\n"); a = JSON.parse(x); l = JSON.parse(y); } catch { throw fault("secret service reply unreadable"); }
    const at = a?.data ?? {};
    if (typeof at.apinj_service !== "string") return null;
    const label = typeof l?.data === "string" ? l.data : "";
    const comment = label === LABEL ? "" : label.startsWith(LABEL + " ") ? label.slice(LABEL.length + 1) : label;
    return { service: at.apinj_service, account: typeof at.apinj_account === "string" ? at.apinj_account : null, comment };
  }

  find(service: string, account?: string): StoreItem | null {
    for (const p of this.search(service, account)) {
      const it = this.attrs(p);
      if (it && it.service === service && (account === undefined || it.account === account)) return it;
    }
    return null;
  }

  read(service: string, account?: string): string | null {
    const it = this.find(service, account);
    if (!it) return null;
    const r = this.x("secret-tool", ["lookup", ...this.itemPairs(it)]);
    // `find` just saw the item, so a failed lookup is a locked or refused read.
    if (r.status !== 0) throw fault("secret service read failed");
    // An item with no account cannot be asked for alone: the lookup also matches any other user's item of that name.
    // Counted after the lookup, so one that was added just before it is seen.
    if (it.account === null && this.search(service).length !== 1) throw fault("not the only item under this name");
    return r.stdout;
  }

  private itemPairs(it: { service: string; account: string | null }): string[] {
    return ["apinj_service", it.service, ...(it.account !== null ? ["apinj_account", it.account] : [])];
  }

  add(item: NewStoreItem, update: boolean): void {
    if (this.find(item.service, item.account ?? undefined) && !update) {
      throw new StoreStatusError(DUPLICATE, "The specified item already exists in the keychain.");
    }
    const label = item.comment ? `${LABEL} ${item.comment}` : LABEL;
    // `secret-tool store` reads the secret from stdin and replaces an item with
    // the same attributes, which is `-U`.
    const r = this.x("secret-tool", ["store", `--label=${label}`, ...this.itemPairs(item)], item.secret);
    if (r.status !== 0) throw fault("secret service write failed");
  }

  remove(service: string, account?: string): boolean {
    const it = this.find(service, account);
    if (!it) return false;
    const r = this.x("secret-tool", ["clear", ...this.itemPairs(it)]);
    if (r.status !== 0) throw fault("secret service delete failed");
    return true;
  }

  list(): StoreItem[] {
    return this.search().map((p) => this.attrs(p)).filter((i): i is StoreItem => !!i);
  }
}
