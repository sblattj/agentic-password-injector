// Bitwarden backend over the official `bw` CLI's local REST server (`bw serve`).
//
// OFF BY DEFAULT. It is read only when `APINJ_BROWSER_STORES` lists `bitwarden`,
// and nothing here runs (no process, no port, no Keychain read) until the first
// lookup on that path. See README "Bitwarden (opt-in)".
//
// What `bw serve` does that shapes this file (measured on bw 2026.11.x):
//
// - `GET /list/object/items` returns every item WITH `login.password` and
//   `login.totp` (the seed). There is no metadata-only list. So secret-bearing
//   keys are dropped INSIDE `JSON.parse` (a reviver), and the survivors are then
//   copied through an allowlist. Nothing secret is kept from a list call.
// - While unlocked, `bw serve` answers any local process with no token, and it
//   never locks on its own. So every vault call here is one short
//   `unlock -> call -> lock` cycle, serialized, with the lock in a `finally`.
//   The lookup is one cycle; the secret fetch (after the origin gate and the
//   consent dialog) is another. Between them, and during the consent wait, the
//   vault is LOCKED. A lock that fails kills the server: a restarted
//   `bw serve` always comes up locked.
// - `GET /object/totp/<id>` needs Premium, so the code is computed locally from
//   the seed (`totpCode`), as the Keychain path does.
// - `bw serve` has no login route. The one-time `bw login` per Mac is a human
//   (or the AUTH desk) step; this file only unlocks.
//
// The master password is read from the Keychain entry `apinj:<APINJ_BW_PASSWORD_ENTRY>`
// (default `bitwarden-agent`) inside the unlock call and goes only into the
// POST body over 127.0.0.1. Never argv, never env, never a log. The session key
// in the unlock reply is never read out of the parsed body.

import { CdpError } from "../cdp.ts";
import { hostMatches, type Cred } from "./chromium.ts";
import { keychainBwMasterPassword } from "./keychain.ts";

/** What survives a list call. No password, no seed, no notes, no fields. */
export interface BwItemMeta {
  id: string;
  name: string;
  username: string;
  uris: string[];
  hasTotp: boolean;
}

/** One HTTP call to `bw serve`. `status` 0 means the server could not be reached. */
export type BwRequest = (method: "GET" | "POST", path: string, body?: unknown) => Promise<{ status: number; text: string }>;

/** The parts of the outside world this backend touches. Tests replace all of them. */
export interface BwIo {
  /** Ensure a `bw serve` this process owns is up; return the request function for it. Null = `bw` not installed (a miss). */
  server: () => Promise<BwRequest | null>;
  /** Kill the server (used when a lock fails: a restarted serve is locked). */
  kill: () => void;
  /** The master password, read at unlock time only. */
  masterPassword: () => Promise<string>;
  /** Monotonic-ish clock in ms, for the sync interval. */
  now?: () => number;
}

// ── parsing: secrets dropped at parse time ──────────────────────────────────

/**
 * Keys whose VALUES are secret (or can hold one) anywhere in a `bw serve`
 * response. Dropped inside `JSON.parse`, so they never become reachable
 * objects. `totp` is replaced by a boolean (is there a seed) rather than dropped,
 * so `has_totp` can be reported without the seed. `raw` is the session key in
 * the unlock reply.
 */
const DROP_KEYS = new Set([
  "password", "notes", "fields", "passwordHistory", "fido2Credentials", "attachments",
  "card", "identity", "secureNote", "sshKey", "key", "raw", "value",
]);

export function listReviver(this: unknown, k: string, v: unknown): unknown {
  if (k === "totp") return typeof v === "string" && v.length > 0;
  if (DROP_KEYS.has(k)) return undefined;
  return v;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Parse a list response into metadata. ALLOWLIST: only id, name, username, uris
 * and a has-seed boolean are copied, from login items (type 1) only. Anything
 * the reviver missed is still not copied.
 */
export function parseItemList(text: string): BwItemMeta[] {
  let body: any;
  try { body = JSON.parse(text, listReviver); } catch { throw new CdpError("vault_error", "bitwarden: list reply is not JSON"); }
  const data = body?.data?.data;
  if (body?.success !== true || !Array.isArray(data)) throw new CdpError("vault_error", "bitwarden: list reply has no items");
  const out: BwItemMeta[] = [];
  for (const it of data) {
    if (!it || it.type !== 1 || typeof it.id !== "string" || !UUID.test(it.id)) continue;
    const login = it.login ?? {};
    const uris = Array.isArray(login.uris) ? login.uris.map((u: any) => u?.uri).filter((u: unknown): u is string => typeof u === "string") : [];
    out.push({
      id: it.id,
      name: typeof it.name === "string" ? it.name : "",
      username: typeof login.username === "string" ? login.username : "",
      uris,
      hasTotp: login.totp === true,
    });
  }
  return out;
}

/**
 * A Bitwarden URI as an http(s) URL. Bitwarden accepts a bare host
 * (`example.com`) and treats it as https, so it is read as `https://` here too.
 * Anything else (android://, iosapp://, junk) is null.
 */
export function parseItemUri(raw: string): URL | null {
  const t = raw.trim();
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(t) ? t : `https://${t}`;
  try {
    const u = new URL(withScheme);
    return u.protocol === "https:" || u.protocol === "http:" ? u : null;
  } catch { return null; }
}

/** The first URI on `it` whose host matches `domain` on label boundaries; its origin is the binding. */
export function matchedOrigin(it: BwItemMeta, domain: string): string | null {
  for (const raw of it.uris) {
    const u = parseItemUri(raw);
    if (u && hostMatches(u.hostname, domain)) return u.origin;
  }
  return null;
}

/**
 * Bitwarden stores a TOTP key either as bare base32 or as an `otpauth://totp/`
 * URI. `totpCode` does SHA-1, 6 digits, 30 s and silently skips characters
 * outside base32, so anything else must be REFUSED here, not passed through to
 * type a wrong code.
 */
export function normalizeTotpSeed(raw: string): string {
  let s = raw.trim();
  if (/^otpauth:/i.test(s)) {
    let u: URL;
    try { u = new URL(s); } catch { throw new CdpError("bad_totp_seed", "bitwarden: otpauth URI does not parse"); }
    if (u.host.toLowerCase() !== "totp") throw new CdpError("bad_totp_seed", "bitwarden: only otpauth://totp is supported");
    // Parameter names are matched case-insensitively, and a repeated or unknown
    // one is refused: `Digits=8` must not slip past a case-sensitive `digits`.
    const p = new Map<string, string>();
    for (const [k, v] of u.searchParams) {
      const key = k.toLowerCase();
      if (!["secret", "issuer", "algorithm", "digits", "period", "image"].includes(key) || p.has(key)) {
        throw new CdpError("bad_totp_seed", "bitwarden: unsupported otpauth parameter");
      }
      p.set(key, v);
    }
    const alg = (p.get("algorithm") ?? "SHA1").toUpperCase();
    const digits = p.get("digits") ?? "6";
    const period = p.get("period") ?? "30";
    if (alg !== "SHA1" || digits !== "6" || period !== "30") throw new CdpError("bad_totp_seed", "bitwarden: only SHA1, 6 digits, 30 s codes are supported");
    s = p.get("secret") ?? "";
  }
  s = s.replace(/[\s-]/g, "").toUpperCase().replace(/=+$/, "");
  // 16 base32 characters = 80 bits, the RFC 4226 minimum. A shorter key decodes
  // to a near-empty HMAC key and would type a code that is simply wrong.
  if (!/^[A-Z2-7]{16,}$/.test(s)) throw new CdpError("bad_totp_seed", "bitwarden: the TOTP key is not base32 of at least 80 bits");
  return s;
}

// ── the unlock -> call -> lock cycle ────────────────────────────────────────

export interface BwOptions { /** Re-sync with the server at most this often (ms). 0 = every lookup. */ syncEveryMs?: number }

export class BitwardenVault {
  private chain: Promise<unknown> = Promise.resolve();
  private lastSync = -Infinity;
  constructor(private io: BwIo, private opts: BwOptions = {}) {}

  /**
   * Run `fn` with the vault unlocked, then lock it, whatever `fn` did. Calls are
   * serialized so one call's lock can never land in the middle of another's
   * fetch, and the vault is never unlocked for longer than one call.
   * Returns `null` (not a fault) when `bw` is not installed.
   */
  withUnlocked<T>(fn: (req: BwRequest) => Promise<T>): Promise<T | null> {
    const run = async (): Promise<T | null> => {
      const req = await this.io.server();
      if (!req) return null;
      await this.unlock(req);
      try {
        return await fn(req);
      } finally {
        await this.lock(req);
      }
    };
    const p = this.chain.then(run, run);
    this.chain = p.catch(() => undefined);
    return p;
  }

  private async unlock(req: BwRequest): Promise<void> {
    let password: string | null = null;
    try { password = await this.io.masterPassword(); }
    catch (e) { throw (e as CdpError)?.code === "vault_locked" ? e : new CdpError("vault_locked", "bitwarden: master password could not be read"); }
    let r: { status: number; text: string };
    try { r = await req("POST", "/unlock", { password }); }
    finally { password = null; }
    // The reply carries the session key (`data.raw`). It is never parsed out.
    if (r.status === 0) {
      // No answer is not "not unlocked": a slow unlock can still land after a
      // /lock that returned 200. A killed serve is locked for sure.
      this.io.kill();
      throw new CdpError("vault_error", "bitwarden: bw serve did not answer the unlock");
    }
    if (r.status !== 200) {
      await this.lock(req);
      throw new CdpError("vault_locked", "bitwarden: unlock refused");
    }
  }

  private async lock(req: BwRequest): Promise<void> {
    let ok = false;
    try { ok = (await req("POST", "/lock")).status === 200; } catch { ok = false; }
    // A server we could not lock must not stay up unlocked: a restarted serve is locked.
    if (!ok) this.io.kill();
  }

  /** Lookup cycle: optional sync, then a `?url=` list, stripped at parse time. */
  async list(domain: string): Promise<BwItemMeta[] | null> {
    return this.withUnlocked(async (req) => {
      const now = (this.io.now ?? Date.now)();
      if (now - this.lastSync >= (this.opts.syncEveryMs ?? 300_000)) {
        // A failed sync is not a miss and not a fault: the local copy is still
        // the user's data, only possibly stale. Retry on the next lookup.
        const s = await req("POST", "/sync").catch(() => ({ status: 0, text: "" }));
        if (s.status === 200) this.lastSync = now;
      }
      const r = await req("GET", `/list/object/items?url=${encodeURIComponent(`https://${domain}`)}`);
      if (r.status === 0) throw new CdpError("vault_error", "bitwarden: bw serve is not reachable");
      if (r.status !== 200) throw new CdpError(r.status === 400 ? "vault_locked" : "vault_error", "bitwarden: list refused");
      return parseItemList(r.text);
    });
  }

  /**
   * Secret cycle, by item id only (never by name or URL, which can match two).
   * The item must still carry the URI the credential was bound to and the
   * username the consent dialog showed; an item edited between lookup and fill
   * is refused, not filled.
   */
  async field(id: string, boundOrigin: string, username: string, which: "password" | "totp"): Promise<string | null> {
    if (!UUID.test(id)) throw new CdpError("vault_error", "bitwarden: bad item id");
    const out = await this.withUnlocked(async (req) => {
      const r = await req("GET", `/object/item/${id}`);
      if (r.status === 0) throw new CdpError("vault_error", "bitwarden: bw serve is not reachable");
      if (r.status !== 200) throw new CdpError(r.status === 400 ? "vault_locked" : "vault_error", "bitwarden: item read refused");
      return pickField(r.text, id, boundOrigin, username, which);
    });
    // `null` from withUnlocked = bw vanished since the lookup: that is a fault here, not a miss.
    if (out === null) throw new CdpError("vault_error", "bitwarden: bw is no longer available");
    return out.value;
  }
}

/** Parse ONE item reply and keep only the one field asked for. */
function pickField(text: string, id: string, boundOrigin: string, username: string, which: "password" | "totp"): { value: string | null } {
  let body: any;
  try { body = JSON.parse(text); } catch { throw new CdpError("vault_error", "bitwarden: item reply is not JSON"); }
  const it = body?.data;
  if (body?.success !== true || it?.id !== id || it?.type !== 1) throw new CdpError("vault_error", "bitwarden: item reply does not match the id");
  const uris: string[] = Array.isArray(it.login?.uris) ? it.login.uris.map((u: any) => u?.uri).filter((u: unknown) => typeof u === "string") : [];
  const stillBound = uris.some((raw) => parseItemUri(raw)?.origin === boundOrigin);
  if (!stillBound) throw new CdpError("vault_error", "bitwarden: item no longer carries the bound origin");
  if ((it.login?.username ?? "") !== username) throw new CdpError("vault_error", "bitwarden: item username changed since lookup");
  const v = it.login?.[which];
  return { value: typeof v === "string" && v.length > 0 ? v : null };
}

// ── the lookup the credential chain calls ──────────────────────────────────

/**
 * A Bitwarden credential is a plain `Cred`. `hasTotp`/`getTotpSeed` are set
 * only when the item holds a seed; otherwise they are absent and the tools use
 * the Keychain `apinj-totp:` seed, exactly as for the other stores.
 */
export type BitwardenCred = Cred;

/**
 * `name` selects by USERNAME, like the browser stores (the chain re-checks it).
 * Two or more logins left after that is a FAULT, never a silent first pick: the
 * consent dialog would show one account and the fill could be another's.
 */
export async function bitwardenLookupWith(vault: BitwardenVault, domain: string, opts: { name?: string }): Promise<BitwardenCred | null> {
  const items = await vault.list(domain);
  if (items === null) return null; // bw not installed: a miss
  const hits: { it: BwItemMeta; origin: string }[] = [];
  for (const it of items) {
    if (opts.name !== undefined && it.username !== opts.name) continue;
    const origin = matchedOrigin(it, domain);
    if (origin) hits.push({ it, origin });
  }
  if (hits.length === 0) return null;
  if (hits.length > 1) throw new CdpError("vault_error", "bitwarden: more than one login matches; pass name");
  const { it, origin } = hits[0]!;
  return {
    origin,
    username: it.username,
    getSecret: async () => {
      const pw = await vault.field(it.id, origin, it.username, "password");
      if (pw === null) throw new CdpError("vault_error", "bitwarden: item has no password");
      return pw;
    },
    ...(it.hasTotp ? {
      hasTotp: true,
      getTotpSeed: async () => {
        const raw = await vault.field(it.id, origin, it.username, "totp");
        return raw === null ? null : normalizeTotpSeed(raw);
      },
    } : {}),
  };
}

// ── the real server ─────────────────────────────────────────────────────────

/** Settings, all from env. Read lazily, only on the opt-in path. */
export interface BwConfig { bin: string | null; appDataDir: string; passwordEntry: string; syncEveryMs: number }

export function readBwConfig(env: Record<string, string | undefined> = process.env, which: (b: string) => string | null = (b) => Bun.which(b)): BwConfig {
  const appDataDir = env.APINJ_BW_APPDATA_DIR ?? "";
  // Required, so the injector never falls through to bw's default profile (the
  // user's own Bitwarden, if they use the CLI). The agent's vault lives here.
  if (!appDataDir.startsWith("/")) throw new CdpError("invalid_config", "bitwarden: set APINJ_BW_APPDATA_DIR to an absolute path");
  const passwordEntry = env.APINJ_BW_PASSWORD_ENTRY?.trim() || "bitwarden-agent";
  const syncS = Number(env.APINJ_BW_SYNC_SECONDS ?? "300");
  const bin = env.APINJ_BW_BIN?.trim() || which("bw");
  return { bin, appDataDir, passwordEntry, syncEveryMs: Number.isFinite(syncS) && syncS >= 0 ? syncS * 1000 : 300_000 };
}

async function freePort(): Promise<number> {
  const s = Bun.listen({ hostname: "127.0.0.1", port: 0, socket: { data() {} } });
  const p = s.port;
  s.stop(true);
  return p;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Is `pid` the process listening on 127.0.0.1:`port`? Guards the unlock against a port squatter. */
function ownsPort(pid: number, port: number): boolean {
  const r = Bun.spawnSync(["lsof", "-nP", "-a", "-p", String(pid), `-iTCP@127.0.0.1:${port}`, "-sTCP:LISTEN", "-Fp"], { stdin: "ignore", stdout: "pipe", stderr: "ignore" });
  return r.exitCode === 0 && r.stdout.toString().includes(`p${pid}`);
}

/**
 * Spawns `bw serve --hostname 127.0.0.1` on a free port, with a FIXED env (no
 * inherited `BW_SESSION`, never bw's default profile). Before the master
 * password is ever sent, the port must be answered AND owned by our child.
 */
export function realBwIo(cfg: BwConfig): BwIo {
  let child: ReturnType<typeof Bun.spawn> | null = null;
  let base = "";
  let port = 0;
  const kill = () => { try { child?.kill(); } catch {} child = null; base = ""; };
  // Kill the serve on every way out we can see. On a signal: kill it, then
  // re-raise so the process still ends the way it would have.
  process.once("exit", kill);
  for (const sig of ["SIGTERM", "SIGINT", "SIGHUP"] as const) {
    process.once(sig, () => { kill(); process.kill(process.pid, sig); });
  }

  const request = (prefix: string): BwRequest => async (method, path, body) => {
    try {
      const r = await fetch(prefix + path, {
        method,
        headers: body === undefined ? {} : { "content-type": "application/json" },
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: AbortSignal.timeout(30_000),
      });
      return { status: r.status, text: await r.text() };
    } catch {
      return { status: 0, text: "" };
    }
  };

  const server = async (): Promise<BwRequest | null> => {
    if (!cfg.bin) return null;
    // Ownership is re-checked on every use, not only at start: if our child died
    // and another process took its port, that process must never get the unlock.
    if (child && child.exitCode === null && base && ownsPort(child.pid, port)) return request(base);
    kill();
    port = await freePort();
    const env: Record<string, string> = {
      PATH: process.env.PATH ?? "/usr/bin:/bin",
      HOME: process.env.HOME ?? "",
      BITWARDENCLI_APPDATA_DIR: cfg.appDataDir,
      BW_NOINTERACTION: "true",
    };
    try {
      child = Bun.spawn([cfg.bin, "serve", "--hostname", "127.0.0.1", "--port", String(port)], { env, stdin: "ignore", stdout: "ignore", stderr: "ignore" });
    } catch (e) {
      if ((e as { code?: string })?.code === "ENOENT") return null;
      throw new CdpError("vault_error", "bitwarden: bw serve did not start");
    }
    const prefix = `http://127.0.0.1:${port}`;
    const req = request(prefix);
    for (let i = 0; i < 100; i++) {
      if (child.exitCode !== null) break;
      const s = await req("GET", "/status");
      if (s.status === 200) {
        if (child.exitCode === null && ownsPort(child.pid, port)) { base = prefix; return req; }
        break;
      }
      await sleep(100);
    }
    kill();
    throw new CdpError("vault_error", "bitwarden: bw serve did not come up on its own port");
  };

  return {
    server,
    kill,
    masterPassword: async () => {
      const pw = await keychainBwMasterPassword(cfg.passwordEntry);
      if (pw === null) throw new CdpError("vault_locked", "bitwarden: master password entry not found");
      return pw;
    },
  };
}

let realVault: BitwardenVault | null = null;
/** The production lookup. Constructs nothing until first called. */
export async function bitwardenLookup(domain: string, opts: { name?: string }): Promise<BitwardenCred | null> {
  if (!realVault) {
    const cfg = readBwConfig();
    realVault = new BitwardenVault(realBwIo(cfg), { syncEveryMs: cfg.syncEveryMs });
  }
  return bitwardenLookupWith(realVault, domain, opts);
}
