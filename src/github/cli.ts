#!/usr/bin/env bun
// apinj-github: sign a GitHub account in, mint or regenerate a scoped personal
// access token, and hand it to a sink without ever printing it.
//
// Contract (fleet-kit auth step): logs go to stderr; the LAST stdout line is
// one JSON object {ok, login, expires, name, scopes, reason}; exit 0 on success.
// No token ever reaches stdout, stderr, argv, or a log.

import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { resolveTarget, withConn, type Send } from "../cdp.ts";
import { hostMatches } from "../vault/arc.ts";
import { keychainEntriesForDomain, keychainHasTotp } from "../vault/keychain.ts";
import { launchAccountBrowser, openTab, waitForFirstLoad, type AccountBrowser } from "../accounts/browser.ts";
import { clickButton } from "../accounts/drive.ts";
import { makeFillers, reportNumber } from "../accounts/login.ts";
import { apiBase, getUser, isoExpiry, revokeToken } from "./api.ts";
import { enroll, openTty } from "./enroll.ts";
import { TotpPacer, mintToken, signIn, whoami, type FlowDeps, type TokenRequest } from "./flow.ts";
import { STATE_EXPR, TOKEN_EXPR, TOKEN_RE, type GhState } from "./pages.ts";
import { writeToken, type SinkSpec } from "./sink.ts";

export const USAGE = `apinj-github: GitHub sign-in and scoped tokens, the token never printed

  enroll  --account LOGIN [--name ENTRY] [--seed-only] [--replace-password]
          one time, in your own terminal: saves the password and the authenticator
          setup key (hidden prompts) as apinj:ENTRY and apinj-totp:ENTRY
  mint    --account LOGIN [token options]
          sign in on a fresh browser profile (TOTP from the saved key, else a
          GitHub Mobile approval), then create or regenerate the token
  confirm --account LOGIN [token options]
          same, in the already signed-in browser at CDP_BASE (no sign-in)
  whoami  [--account LOGIN]
          the login the CDP_BASE browser is signed in as; mints nothing
  revoke  --sink file:PATH
          revoke the token stored in a file sink, and prove it with a 401

token options:
  --host H              github.com (default) or a GitHub Enterprise host
  --name NAME           token name/note (default apinj-<account>)
  --kind classic|fine-grained          (default classic)
  --scopes a,b,c        classic scopes (default repo,read:org,gist)
  --expires-days N      1 to 366 (default 30)
  --repo-access public|all             fine-grained repository access (default public, read-only)
  --sink gh|keychain:SERVICE|file:PATH (default gh)
  --credential ENTRY    keychain entry to sign in with (default: the one entry
                        bound to the host whose username is LOGIN)
  --headed              show the mint browser

Never deletes or revokes an older token or grant. A token it just minted is
revoked if the signed-in identity, the expiry, the scopes or the sink check fails.
`;

type Out = { ok: boolean; login?: string; expires?: string; name?: string; scopes?: string; reason?: string; regenerated?: boolean };

const log = (s: string) => { process.stderr.write(`apinj-github: ${s.replace(new RegExp(TOKEN_RE.source, "g"), "[token]")}\n`); };

/** Prints the result line. A line shaped like a token is never printed. */
export function emit(o: Out): string {
  let line = JSON.stringify(o);
  if (new RegExp(TOKEN_RE.source).test(line)) line = JSON.stringify({ ok: false, reason: "internal: refused to print a token-shaped value" });
  process.stdout.write(line + "\n");
  return line;
}

export interface Args {
  action: string; host: string; account: string; name: string; kind: "classic" | "fine-grained";
  scopes: string[]; expiresDays: number; repoAccess: "none" | "all"; sink: SinkSpec; credential?: string;
  headed: boolean; seedOnly: boolean; replacePassword: boolean;
}

export function parseArgs(argv: string[]): Args | string {
  const [action, ...rest] = argv;
  if (!action || action === "-h" || action === "--help") return USAGE;
  const flags: Record<string, string | true> = {};
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i]!;
    if (!a.startsWith("--")) return `unexpected argument: ${a.slice(0, 40)}`;
    const k = a.slice(2);
    if (["headed", "seed-only", "replace-password"].includes(k)) { flags[k] = true; continue; }
    const v = rest[++i];
    if (v === undefined) return `--${k} needs a value`;
    flags[k] = v;
  }
  const known = ["host", "account", "name", "kind", "scopes", "expires-days", "repo-access", "sink", "credential", "headed", "seed-only", "replace-password"];
  for (const k of Object.keys(flags)) if (!known.includes(k)) return `unknown option --${k}`;
  const s = (k: string) => (typeof flags[k] === "string" ? (flags[k] as string) : undefined);
  const host = (s("host") ?? "github.com").toLowerCase();
  if (!/^[a-z0-9.-]+$/.test(host)) return "bad --host";
  const account = (s("account") ?? "").trim();
  if (account && !/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/.test(account)) return "bad --account (a GitHub login)";
  const kind = s("kind") ?? "classic";
  if (kind !== "classic" && kind !== "fine-grained") return "--kind is classic or fine-grained";
  const scopes = (s("scopes") ?? "repo,read:org,gist").split(",").map((x) => x.trim()).filter(Boolean);
  if (scopes.some((x) => !/^[a-z_:]+$/.test(x))) return "bad --scopes";
  if (kind === "fine-grained" && s("scopes")) return "--scopes is for classic tokens; fine-grained tokens take --repo-access (public, read-only, by default)";
  const days = Number(s("expires-days") ?? "30");
  if (!Number.isInteger(days) || days < 1 || days > 366) return "--expires-days is a whole number from 1 to 366";
  const ra = s("repo-access") ?? "public";
  if (ra !== "public" && ra !== "all") return "--repo-access is public or all";
  const sinkArg = s("sink") ?? "gh";
  let sink: SinkSpec;
  if (sinkArg === "gh") sink = { kind: "gh" };
  else if (sinkArg.startsWith("keychain:") && sinkArg.length > 9) sink = { kind: "keychain", service: sinkArg.slice(9), account: account || "token" };
  else if (sinkArg.startsWith("file:") && sinkArg.length > 5) sink = { kind: "file", path: sinkArg.slice(5) };
  else return "--sink is gh, keychain:SERVICE or file:PATH";
  const name = s("name") ?? `apinj-${account.toLowerCase()}`;
  if (!/^[\x20-\x7e]{1,40}$/.test(name)) return "--name: printable ASCII, at most 40 characters";
  return {
    action, host, account, name, kind, scopes, expiresDays: days, repoAccess: ra === "all" ? "all" : "none", sink,
    credential: s("credential"), headed: flags.headed === true, seedOnly: flags["seed-only"] === true, replacePassword: flags["replace-password"] === true,
  };
}

/** The keychain entry to sign in with: --credential, else exactly one entry bound to the host with that username. */
export function pickCredential(host: string, account: string, explicit: string | undefined,
  list: (domain: string) => { name: string; username: string }[] = (d) => keychainEntriesForDomain(d, hostMatches)): string | { error: string } {
  if (explicit) return explicit;
  const hits = list(host).filter((e) => e.username.toLowerCase() === account.toLowerCase());
  if (hits.length === 1) return hits[0]!.name;
  if (hits.length === 0) return { error: `no keychain entry for ${account} on ${host}; run: apinj-github enroll --account ${account}` };
  return { error: `several keychain entries for ${account} on ${host}; pass --credential` };
}

export function webOrigin(host: string, env = process.env): string {
  return env.APINJ_GITHUB_ORIGIN || `https://${host}`;
}
export function apiOrigin(host: string, env = process.env): string {
  return env.APINJ_GITHUB_API || apiBase(host);
}

/** Deadline from the auth step's budget, less a margin to print the result. */
export function deadlineMs(env = process.env, now = Date.now()): number {
  const secs = Number(env.FLEET_AUTH_STEP_SECS);
  const budget = Number.isFinite(secs) && secs > 0 ? secs * 1000 : 600_000;
  return now + Math.max(30_000, budget - 20_000);
}

function numberEnv(env = process.env): Record<string, string | undefined> {
  // Inside a fleet auth step, a number to match goes to `fleet auth number NN` unless the caller chose otherwise.
  if (env.FLEET_AUTH_STEP_ACTION && !env.APINJ_ON_NUMBER) return { ...env, APINJ_ON_NUMBER: "fleet auth number" };
  return env;
}

interface Session { tabRef: string; close: () => Promise<void> }

async function freshSession(origin: string, headed: boolean): Promise<Session & { browser: AccountBrowser }> {
  const profile = mkdtempSync(join(tmpdir(), "apinj-gh-"));
  const browser = await launchAccountBrowser(profile, { headed });
  process.env.CDP_ENDPOINTS = `apinj_github=${browser.base}`;
  const id = await openTab(browser.base, `${origin}/login`);
  await waitForFirstLoad(browser.base, id, origin.startsWith("https://") ? 20_000 : 3_000);
  return {
    browser, tabRef: `endpoint:apinj_github/${id}`,
    close: async () => { browser.stop(); await Bun.sleep(300); rmSync(profile, { recursive: true, force: true }); },
  };
}

async function signedInSession(origin: string): Promise<Session> {
  const base = (process.env.CDP_BASE || "http://127.0.0.1:9222").replace(/\/$/, "");
  const id = await openTab(base, `${origin}/settings/profile`);
  await Bun.sleep(1500);
  return { tabRef: id, close: async () => { await fetch(`${base}/json/close/${id}`).catch(() => {}); } };
}

export function flowDeps(tabRef: string, origin: string, credential: string | null, hasSeed: boolean, env = process.env): FlowDeps {
  const onTab = <T>(fn: (send: Send) => Promise<T>) => resolveTarget(tabRef).then((t) => withConn(t.wsUrl, fn));
  const ev = <T>(expression: string) => onTab(async (s) => {
    const r = await s<{ result: { value?: unknown }; exceptionDetails?: unknown }>("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
    if (r.exceptionDetails) throw new Error("page expression failed"); // never the details: they can quote page text
    return r.result.value as T;
  });
  const domain = new URL(origin).hostname;
  const fillers = credential ? makeFillers(tabRef, domain, credential) : null;
  const noFill = async () => ({ filled: false, reason: "no_credential_for_this_action" });
  return {
    origin,
    state: () => ev<GhState | null>(STATE_EXPR),
    navigate: async (url) => {
      await onTab((s) => s("Page.navigate", { url }));
      await Bun.sleep(1500);
    },
    fill: fillers ? fillers.fill : noFill,
    totp: fillers ? fillers.totp : noFill,
    click: (t) => onTab((s) => clickButton(s, t)).catch(() => false),
    evaluate: ev,
    readToken: () => ev<string | null>(TOKEN_EXPR).catch(() => null),
    onNumber: (n) => reportNumber(n, log, numberEnv(env)),
    hasSeed,
    sleep: (ms) => Bun.sleep(ms),
    now: () => Date.now(),
    log,
  };
}

/** Checks a token it just minted; anything wrong revokes it (only it) before returning. */
export async function acceptToken(token: string, a: Args, expect: string, env = process.env,
  io: { getUser: typeof getUser; revoke: typeof revokeToken; sink: typeof writeToken; now: () => number } = { getUser, revoke: revokeToken, sink: writeToken, now: Date.now }): Promise<Out> {
  const api = apiOrigin(a.host, env);
  const getU = (t: string) => io.getUser(t, a.host, undefined, undefined, api);
  const drop = async (reason: string): Promise<Out> => {
    const revoked = await io.revoke(token, a.host, undefined, undefined, api);
    log(revoked ? "the new token was revoked" : "WARNING: could not revoke the new token; delete it on the tokens page");
    return { ok: false, login: expect, name: a.name, reason: revoked ? reason : `${reason}; revoke_failed` };
  };
  const u = await getU(token);
  if (u.status !== 200 || !u.login) return drop(`token_check_failed_http_${u.status}`);
  if (u.login.toLowerCase() !== expect) return drop("wrong_identity_after_mint");
  const expires = isoExpiry(u.expires);
  const want = io.now() + a.expiresDays * 86_400_000;
  const got = expires ? Date.parse(expires) : NaN;
  if (!Number.isFinite(got) || Math.abs(got - want) > 36 * 3_600_000) return drop("expiry_not_as_requested");
  let scopes = a.kind === "classic" ? (u.scopes ?? "") : `fine-grained:${a.repoAccess === "none" ? "public-read" : "all-repositories"}`;
  if (a.kind === "classic") {
    const have = new Set(scopes.split(",").filter(Boolean));
    const lacking = a.scopes.filter((s) => !have.has(s));
    if (lacking.length) return drop(`scopes_missing:${lacking.join(",")}`);
  }
  const sunk = await io.sink(token, { host: a.host, login: u.login }, a.sink, { env });
  if (!sunk.ok) return drop(`sink_failed: ${sunk.reason ?? "unknown"}`);
  return { ok: true, login: u.login, expires, name: a.name, scopes };
}

export async function main(argv = process.argv.slice(2), env = process.env): Promise<number> {
  const a = parseArgs(argv);
  if (typeof a === "string") {
    if (a === USAGE) { process.stderr.write(USAGE); emit({ ok: false, reason: "usage" }); return 2; }
    emit({ ok: false, reason: a }); return 2;
  }
  const origin = webOrigin(a.host, env);
  const expect = a.account.toLowerCase();

  if (a.action === "enroll") {
    if (!a.account) { emit({ ok: false, reason: "--account is required" }); return 2; }
    const name = argv.includes("--name") ? a.name : `github-${expect}`;
    let tty;
    try { tty = openTty(); } catch (e) { emit({ ok: false, reason: (e as Error).message }); return 1; }
    try {
      const summary = enroll({ account: a.account, name, origin, seedOnly: a.seedOnly, replacePassword: a.replacePassword }, tty);
      tty.say(`${summary}\n`);
      emit({ ok: true, login: a.account, name });
      return 0;
    } catch (e) {
      const m = (e as Error).message;
      emit({ ok: false, login: a.account, reason: /vault_|keychain|security/.test(m) ? "keychain write failed" : m });
      return 1;
    } finally { tty.close(); }
  }

  if (a.action === "revoke") {
    if (a.sink.kind !== "file") { emit({ ok: false, reason: "revoke takes --sink file:PATH" }); return 2; }
    let token = "";
    try { token = readFileSync(a.sink.path, "utf8").trim(); } catch { emit({ ok: false, reason: "token file unreadable" }); return 1; }
    if (!new RegExp(`^${TOKEN_RE.source}$`).test(token)) { emit({ ok: false, reason: "file does not hold a token" }); return 1; }
    const api = apiOrigin(a.host, env);
    const before = await getUser(token, a.host, undefined, undefined, api);
    const revoked = await revokeToken(token, a.host, undefined, undefined, api);
    let after = await getUser(token, a.host, undefined, undefined, api);
    for (let i = 0; i < 10 && after.status !== 401; i++) { await Bun.sleep(3000); after = await getUser(token, a.host, undefined, undefined, api); }
    token = "";
    const ok = revoked && after.status === 401;
    emit({ ok, login: before.login, reason: ok ? `revoked; GET /user now ${after.status}` : `revoke ${revoked ? "accepted" : "refused"}; GET /user ${after.status}` });
    return ok ? 0 : 1;
  }

  if (!["mint", "confirm", "whoami"].includes(a.action)) { emit({ ok: false, reason: `unknown action ${a.action.slice(0, 20)}` }); return 2; }
  if (a.action !== "whoami" && !a.account) { emit({ ok: false, reason: "--account is required" }); return 2; }

  const deadline = deadlineMs(env);
  let session: Session | null = null;
  let pending: string | null = null;
  const onSignal = (sig: string) => {
    log(`stopping on ${sig}`);
    const t = pending; pending = null;
    const finish = () => { void session?.close(); emit({ ok: false, login: expect || undefined, reason: "interrupted" }); process.exit(130); };
    if (t) revokeToken(t, a.host, undefined, 5000, apiOrigin(a.host, env)).finally(finish); else finish();
  };
  process.once("SIGTERM", () => onSignal("SIGTERM"));
  process.once("SIGINT", () => onSignal("SIGINT"));

  try {
    if (a.action === "whoami") {
      session = await signedInSession(origin);
      const r = await whoami(flowDeps(session.tabRef, origin, null, false, env), deadline);
      if (!r.ok) { emit({ ok: false, reason: r.reason }); return 1; }
      const ok = !expect || r.value === expect;
      emit({ ok, login: r.value, reason: ok ? undefined : (r.value ? "signed in as a different login" : "signed out") });
      return ok ? 0 : 1;
    }

    const cred = pickCredential(a.host, a.account, a.credential);
    if (typeof cred !== "string") { emit({ ok: false, login: a.account, reason: cred.error }); return 1; }
    const hasSeed = keychainHasTotp(cred);
    const req: TokenRequest = { kind: a.kind, name: a.name, scopes: a.scopes, expiresDays: a.expiresDays, repoAccess: a.repoAccess };
    const pacer = new TotpPacer({ now: Date.now, sleep: (ms) => Bun.sleep(ms) });

    if (a.action === "mint") {
      log(`signing in as ${a.account} on a fresh browser profile (${hasSeed ? "authenticator code from the saved key" : "GitHub Mobile approval"})`);
      session = await freshSession(origin, a.headed);
      const d = flowDeps(session.tabRef, origin, cred, hasSeed, env);
      const s = await signIn(d, expect, deadline, pacer);
      if (!s.ok) { emit({ ok: false, login: a.account, name: a.name, reason: s.reason }); return 1; }
      log("signed in");
      const m = await mintToken(d, expect, req, deadline, pacer);
      if (!m.ok) { emit({ ok: false, login: a.account, name: a.name, reason: m.reason }); return 1; }
      pending = m.value.token;
    } else {
      session = await signedInSession(origin);
      const d = flowDeps(session.tabRef, origin, cred, hasSeed, env);
      const w = await whoami(d, deadline);
      if (!w.ok || w.value !== expect) { emit({ ok: false, login: w.ok ? w.value : undefined, reason: "the browser is not signed in as the expected login" }); return 1; }
      const m = await mintToken(d, expect, req, deadline, pacer);
      if (!m.ok) { emit({ ok: false, login: a.account, name: a.name, reason: m.reason }); return 1; }
      pending = m.value.token;
    }
    await session.close(); session = null;
    const out = await acceptToken(pending!, a, expect, env);
    pending = null;
    emit(out);
    return out.ok ? 0 : 1;
  } catch (e) {
    const t = pending; pending = null;
    if (t) await revokeToken(t, a.host, undefined, 5000, apiOrigin(a.host, env));
    log(`failed: ${String((e as Error)?.message ?? e).slice(0, 160)}`);
    emit({ ok: false, login: a.account || undefined, reason: "internal_error" });
    return 1;
  } finally {
    await session?.close();
  }
}

if (import.meta.main) process.exit(await main());
