// Writes a freshly minted GitHub token to exactly one sink and never leaks it.
// The token is never put in argv, a `reason`, or any log. `reason` strings are fixed text.
// gh sink rule: never switch the active gh account (other lanes use gh concurrently).

import { spawnSync } from "node:child_process";
import {
  chmodSync, lstatSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync,
} from "node:fs";
import { randomBytes } from "node:crypto";
import { homedir } from "node:os";
import { basename, dirname, join } from "node:path";
import { keychainWriteGeneric } from "../vault/keychain.ts";

export type SinkSpec =
  | { kind: "gh" }
  | { kind: "keychain"; service: string; account: string }
  | { kind: "file"; path: string };
export interface SinkResult { ok: boolean; reason?: string }
export interface SinkDeps {
  ghBin?: string;
  env?: NodeJS.ProcessEnv;
  keychainWrite?: (item: { service: string; account: string; value: string; comment?: string; label?: string }, opts?: { update?: boolean }) => void;
  run?: (bin: string, args: string[], opts: { input?: string; env: NodeJS.ProcessEnv; timeoutMs: number }) => { status: number; stdout: string; stderr: string };
}

const DEFAULT_GH = "/opt/homebrew/bin/gh";
const GH_TIMEOUT_MS = 30_000;
const TOKEN_VARS = ["GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN"];

export function scrubbedEnv(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const out: NodeJS.ProcessEnv = { ...env };
  for (const k of TOKEN_VARS) delete out[k];
  return out;
}

function defaultRun(bin: string, args: string[], opts: { input?: string; env: NodeJS.ProcessEnv; timeoutMs: number }) {
  const r = spawnSync(bin, args, {
    input: opts.input, env: opts.env, timeout: opts.timeoutMs, encoding: "utf8", stdio: "pipe",
  });
  return { status: r.status ?? 1, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}

export async function writeToken(
  token: string,
  who: { host: string; login: string },
  spec: SinkSpec,
  deps: SinkDeps = {},
): Promise<SinkResult> {
  try {
    if (spec.kind === "file") return writeFileSink(token, spec.path);
    if (spec.kind === "keychain") {
      const kw = deps.keychainWrite ?? keychainWriteGeneric;
      try { kw({ service: spec.service, account: spec.account, value: token, label: spec.service }, { update: true }); }
      catch { return { ok: false, reason: "keychain write failed" }; }
      return { ok: true };
    }
    return writeGh(token, who, deps);
  } catch {
    return { ok: false, reason: "sink write failed" };
  }
}

// ── file ────────────────────────────────────────────────────────────────────

function atomicWrite0600(path: string, data: string): void {
  const tmp = join(dirname(path), `.${basename(path)}.${randomBytes(6).toString("hex")}.tmp`);
  try {
    writeFileSync(tmp, data, { flag: "wx", mode: 0o600 });
    chmodSync(tmp, 0o600);
    renameSync(tmp, path);
  } catch (e) {
    try { unlinkSync(tmp); } catch { /* tmp may not exist */ }
    throw e;
  }
}

function writeFileSink(token: string, path: string): SinkResult {
  try {
    if (lstatSync(path).isSymbolicLink()) return { ok: false, reason: "file sink refused" };
  } catch { /* does not exist: fine */ }
  try {
    if (!statSync(dirname(path)).isDirectory()) return { ok: false, reason: "file sink refused" };
  } catch { return { ok: false, reason: "file sink refused" }; }
  try { atomicWrite0600(path, token + "\n"); }
  catch { return { ok: false, reason: "file write failed" }; }
  return { ok: true };
}

// ── gh ──────────────────────────────────────────────────────────────────────

type Run = NonNullable<SinkDeps["run"]>;
type Entry = Record<string, unknown>;
const isMap = (v: unknown): v is Entry => typeof v === "object" && v !== null && !Array.isArray(v);

/** Active login for the host per `gh auth status --json hosts`; null = no active user; undefined = unreadable. */
function activeLogin(run: Run, bin: string, env: NodeJS.ProcessEnv, host: string): string | null | undefined {
  const r = run(bin, ["auth", "status", "--hostname", host, "--json", "hosts"], { env, timeoutMs: GH_TIMEOUT_MS });
  let parsed: unknown;
  try { parsed = JSON.parse(r.stdout); } catch { return undefined; }
  if (!isMap(parsed)) return undefined;
  const hosts = parsed.hosts;
  if (hosts === undefined || hosts === null) return null;
  if (!isMap(hosts)) return undefined;
  const list = hosts[host];
  if (list === undefined) return null;
  if (!Array.isArray(list)) return undefined;
  for (const u of list) if (isMap(u) && u.active === true && typeof u.login === "string") return u.login;
  return null;
}

function configDir(env: NodeJS.ProcessEnv): string {
  return env.GH_CONFIG_DIR || join(env.XDG_CONFIG_HOME || join(homedir(), ".config"), "gh");
}

const SHAPE: SinkResult = { ok: false, reason: "gh config shape unexpected; not written" };
const REFUSED: SinkResult = { ok: false, reason: "hosts.yml update refused" };
const VERIFY: SinkResult = { ok: false, reason: "gh sink verification failed" };

function writeGh(token: string, who: { host: string; login: string }, deps: SinkDeps): SinkResult {
  const bin = deps.ghBin ?? DEFAULT_GH;
  const env = scrubbedEnv(deps.env ?? process.env);
  const run: Run = deps.run ?? defaultRun;
  const { host, login } = who;

  const before = activeLogin(run, bin, env, host);
  if (before === undefined) return { ok: false, reason: "gh status unreadable" };

  if (before === login) {
    const r = run(bin, ["auth", "login", "--hostname", host, "--git-protocol", "https", "--with-token"],
      { input: token + "\n", env, timeoutMs: GH_TIMEOUT_MS });
    if (r.status !== 0) return { ok: false, reason: "gh login failed" };
  } else {
    const res = writeNonActive(token, who, env, deps);
    if (!res.ok) return res;  }

  const t = run(bin, ["auth", "token", "--hostname", host, "--user", login], { env, timeoutMs: GH_TIMEOUT_MS });
  if (t.status !== 0 || t.stdout.trim() !== token) return VERIFY;
  const after = activeLogin(run, bin, env, host);
  if (after === undefined || after !== before) return VERIFY;
  return { ok: true };
}

function writeNonActive(token: string, who: { host: string; login: string }, env: NodeJS.ProcessEnv, deps: SinkDeps): SinkResult {
  const { host, login } = who;
  const file = join(configDir(env), "hosts.yml");
  let text: string;
  let doc: unknown;
  try {
    text = readFileSync(file, "utf8");
    doc = Bun.YAML.parse(text);
  } catch { return SHAPE; }
  if (!isMap(doc) || !isMap(doc[host])) return SHAPE;
  const entry = doc[host] as Entry;
  if (entry.users !== undefined && entry.users !== null && !isMap(entry.users)) return SHAPE;
  const users: Entry = isMap(entry.users) ? entry.users : {};

  const insecure = typeof entry.oauth_token === "string"
    || Object.values(users).some((u) => isMap(u) && typeof u.oauth_token === "string");

  const listed = Object.prototype.hasOwnProperty.call(users, login);
  const prevActive = entry.user;
  const prevUsers = Object.keys(users);
  const prevHostRest = JSON.stringify(Object.fromEntries(Object.entries(entry).filter(([k]) => k !== "users")));

  if (insecure) {
    const cur = users[login];
    users[login] = { ...(isMap(cur) ? cur : {}), oauth_token: token };
  } else {
    const kw = deps.keychainWrite ?? keychainWriteGeneric;
    try {
      kw({ service: `gh:${host}`, account: login, value: "go-keyring-base64:" + Buffer.from(token, "utf8").toString("base64") }, { update: true });
    } catch { return { ok: false, reason: "keychain write failed" }; }
    if (listed) return { ok: true }; // gh already lists this user; hosts.yml stays untouched
    users[login] = null;
  }
  entry.users = users;

  let next: string;
  try {
    next = Bun.YAML.stringify(doc, null, 4);
    const re = Bun.YAML.parse(next);
    const reEntry = isMap(re) && isMap(re[host]) ? (re[host] as Entry) : null;
    if (!reEntry || !isMap(reEntry.users)) return REFUSED;
    const reUsers = Object.keys(reEntry.users);
    if (reEntry.user !== prevActive) return REFUSED;
    if (!prevUsers.every((u) => reUsers.includes(u)) || !reUsers.includes(login)) return REFUSED;
    if (JSON.stringify(Object.fromEntries(Object.entries(reEntry).filter(([k]) => k !== "users"))) !== prevHostRest) return REFUSED;
    if (Object.keys(re as Entry).length !== Object.keys(doc).length) return REFUSED;
  } catch { return REFUSED; }

  try {
    const bak = `${file}.apinj-bak`;
    writeFileSync(bak, text, { mode: 0o600 });
    chmodSync(bak, 0o600);
    atomicWrite0600(file, next);
  } catch { return REFUSED; }
  return { ok: true };
}

