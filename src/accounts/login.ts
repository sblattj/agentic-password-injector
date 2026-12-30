import { homedir } from "node:os";
import { resolve } from "node:path";
import { withConn, resolveTarget, type Send } from "../cdp.ts";
import { fillCredential, fillTotp, REAL_DEPS, type Deps } from "../tools.ts";
import { keychainHasTotp, keychainLookup } from "../vault/keychain.ts";
import { GateAbort, type FillResult } from "../gated.ts";
import { codeBoxSelector, isAt, isKnownCodeBox, isOnlyCodeBox, markOnlyCodeBox, readChoice, shownOnly } from "./codepage.ts";
import { homeOf, linkKeychains, type Account, type Registry } from "./config.ts";
import { APPROVE_BUTTONS, PUSH_WAIT_MS, SIGNIN_BUTTONS, clickBack, clickButton, describePage, findButton, pickAccount, drive, readState, redact, type DriveResult, type PageState } from "./drive.ts";
import { declinePasskey, passkeyRefusal, realClock, type DeclineClock, type OnTab } from "./passkey.ts";
import { launchAccountBrowser, openTab, waitForFirstLoad } from "./browser.ts";
import { startDeviceLogin, whoami, type Runner, realRunner } from "./kiro.ts";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";

export const ENDPOINT_NAME = "apinj_account";

/**
 * The two fills the driver may ask for, routed through the injector's own
 * gated tools: origin bound by the Keychain entry, loaderId guard before every
 * keystroke, secret zeroed in a finally. Only {filled, reason?} comes back.
 */
export function makeFillers(tabRef: string, domain: string, credential: string, deps: Deps = REAL_DEPS, signinOrigin?: string) {
  /** The gated fill's typing with one more look at the page right before each keystroke; the fill's own guard still comes last. */
  const typeAfter = (look: (send: Send) => Promise<void>): Deps["typeIntoField"] => (send, sel, value, guard, opts) =>
    deps.typeIntoField(send, sel, value, async () => { await look(send); await guard?.(); }, opts);
  return {
    fill: (field: "username" | "password"): Promise<FillResult> =>
      fillCredential({ tabId: tabRef, domain, name: credential, field }, deps),
    /** `signinOrigin`: codes go there only, also when the entry is stored for more places. */
    totp: (): Promise<FillResult> => fillTotp({ tabId: tabRef, domain, name: credential }, {
      ...deps,
      // With a known code box in sight, one that only the page's code can see is no candidate.
      probeFields: async (send, ...rest) => {
        const all = await deps.probeFields(send, ...rest);
        if (!all.some(isKnownCodeBox)) return all;
        const shown = await shownOnly(send, all.map((f) => f.sel)).then((s) => all.filter((f) => s.includes(f.sel)), () => all);
        return shown.some(isKnownCodeBox) ? shown : all;
      },
      typeIntoField: typeAfter(async (send) => {
        if (signinOrigin && !(await isAt(send, signinOrigin).catch(() => false))) throw new GateAbort("origin_mismatch");
      }),
    }),
    /** The same gated fill, held to the one box of a code page: looked at once more right before the keystroke. */
    totpInto: async (): Promise<FillResult> => {
      const changed: FillResult = { filled: false, reason: "code_box_changed" };
      const token = crypto.randomUUID();
      const marked = await deps.resolveTarget(tabRef).then((t) => deps.withConn(t.wsUrl, (s) => markOnlyCodeBox(s, token, signinOrigin))).catch(() => false);
      if (!marked) return changed;
      let tried = false; // from the first keystroke on, the code may have reached the page
      const typeIntoField = typeAfter(async (send) => {
        if (tried) throw new GateAbort("input_dropped"); // no second go on this page, also when the box looks empty
        if (!(await isOnlyCodeBox(send, token, signinOrigin).catch(() => false))) throw new GateAbort("code_box_changed");
        tried = true;
      });
      const r = await fillTotp({ tabId: tabRef, domain, name: credential, selector: codeBoxSelector(token) }, { ...deps, typeIntoField });
      if (r.filled) return r;
      // "Look again" only while nothing can have been typed.
      if (tried) return r.reason === "code_box_changed" ? { filled: false, reason: "input_dropped" } : r;
      return r.reason === "tab_unavailable" ? changed : r; // the marked box was drawn anew
    },
  };
}

/** What the driver does in the page, for one run. `at`: the IdP's own origins, the only ones where a passkey request is refused. */
export function pageDeps(onTab: OnTab, at: { signinOrigin: string; signinAltOrigins: string[] }, clock: DeclineClock = realClock, log?: (s: string) => void, tabGone?: () => Promise<boolean>) {
  const origins = [at.signinOrigin, ...at.signinAltOrigins];
  const refusal = passkeyRefusal(onTab, origins, clock, tabGone);
  return {
    state: () => onTab<PageState | null>((s) => readState(s, [...new Set([...SIGNIN_BUTTONS, ...APPROVE_BUTTONS])])),
    click: (t: string) => onTab((s) => clickButton(s, t)).catch(() => false),
    back: () => onTab((s) => clickBack(s)).catch(() => false),
    pick: (u: string) => onTab((s) => pickAccount(s, u)).catch(() => false as const),
    describe: () => onTab(describePage),
    choice: (t: string) => onTab((s) => readChoice(s, t)),
    find: (texts: string[]) => onTab((s) => findButton(s, texts)),
    decline: (ms: number, ways: string[]) => declinePasskey(onTab, origins, ms, ways, clock,
      { held: refusal.used(), onReload: () => log?.("its passkey request was waiting before it could be refused: loading the page again") }),
    refuse: refusal.on,
    declineOff: refusal.off,
    sleep: clock.sleep,
    now: clock.now,
  };
}

/** True only when the browser answers with its list of tabs and this one is not in it. */
export async function tabIsGone(base: string, tabId: string): Promise<boolean> {
  const r = await fetch(`${base}/json/list`, { signal: AbortSignal.timeout(2_000) }).catch(() => null);
  const tabs = r?.ok ? await r.json().catch(() => null) : null;
  return Array.isArray(tabs) && !tabs.some((t) => t?.id === tabId);
}

/** Between the driver's end and closing the browser: say what a failed run stopped on, let the CLI finish. */
export async function afterDrive<T>(res: DriveResult, describe: () => Promise<string>, exit: () => Promise<T>, log: (s: string) => void): Promise<T | undefined> {
  // The page may still refuse passkeys: close the browser now, look at nothing more.
  if (!res.ok && res.reason === "passkey_decline_not_undone") return undefined;
  if (!res.ok && /^(stuck_on_|passkey_|code_|push_|mfa_code_refused$|timeout$)/.test(res.reason)) {
    const seen = await describe().catch(() => "");
    if (seen) log(`page it stopped on: ${seen}`);
  }
  return exit();
}

/** A non-pinned account may not share a HOME with a pinned one, or with the real HOME. */
export function homeConflict(r: Registry, name: string): string | null {
  const a = r.accounts[name]!;
  const h = homeOf(a);
  if (a.pinned) return null;
  if (h === resolve(homedir())) return "its home is your real HOME; register that account as --pinned instead";
  for (const [n, b] of Object.entries(r.accounts)) {
    if (n !== name && b.pinned && homeOf(b) === h) return `its home is the home of pinned account '${n}'`;
  }
  return null;
}

export interface LoginOptions { headed?: boolean; timeoutS?: number; log: (s: string) => void; run?: Runner }

export type LoginOutcome =
  | { ok: true; already?: boolean; email?: string }
  | { ok: false; reason: string; origin?: string };

export async function loginAccount(r: Registry, name: string, o: LoginOptions): Promise<LoginOutcome> {
  const a: Account = r.accounts[name]!;
  const run = o.run ?? realRunner;
  if (a.pinned) return { ok: false, reason: "pinned_account (log it in yourself; this tool never logs a pinned account in or out)" };
  const conflict = homeConflict(r, name);
  if (conflict) return { ok: false, reason: `home_conflict: ${conflict}` };
  const l = a.login;
  if (!l?.credential || !l.signinOrigin) return { ok: false, reason: "login.credential and login.signinOrigin are required for auto-login" };
  const home = homeOf(a);
  linkKeychains(a);

  // Identity the account must end up as: the Keychain entry's username (attributes only, no secret).
  const cred = await keychainLookup(l.credential).catch(() => null);
  if (!cred) return { ok: false, reason: `no Keychain entry apinj:${l.credential} (run the save-credentials step first)` };
  const expect = cred.username.toLowerCase();

  const before = whoami(home, run);
  if (before.loggedIn && before.email?.toLowerCase() === expect) return { ok: true, already: true, email: before.email };

  const timeoutS = o.timeoutS ?? 300;
  const proc = startDeviceLogin(home, l, timeoutS);
  let unconfirmed: LoginOutcome | null = null;
  let browser: Awaited<ReturnType<typeof launchAccountBrowser>> | null = null;
  try {
    const flow = await Promise.race([proc.flow, Bun.sleep(30_000).then(() => null)]);
    if (!flow) return { ok: false, reason: "kiro-cli login printed no device URL in 30s" };
    const approveOrigins = [new URL(flow.url).origin, ...(l.region ? [`https://${l.region}.signin.aws`] : [])];
    o.log(`device flow started (approval on ${approveOrigins.join(" or ")})`);
    const profile = a.browserProfile ? homeOfPath(a.browserProfile) : resolve(home, "..", "browser");
    browser = await launchAccountBrowser(profile, { headed: o.headed });
    process.env.CDP_ENDPOINTS = `${ENDPOINT_NAME}=${browser.base}`;
    const base = browser.base;
    const tabId = await openTab(base, flow.url);
    await waitForFirstLoad(browser.base, tabId);
    const tabRef = `endpoint:${ENDPOINT_NAME}/${tabId}`;
    const domain = new URL(l.signinOrigin).hostname;
    const fillers = makeFillers(tabRef, domain, l.credential, REAL_DEPS, new URL(l.signinOrigin).origin);
    let exited: number | null | undefined;
    proc.done.then((c) => { exited = c; });

    const onTab = <T>(fn: (send: Send) => Promise<T>) => resolveTarget(tabRef).then((t) => withConn(t.wsUrl, fn));
    const at = { signinOrigin: new URL(l.signinOrigin).origin, signinAltOrigins: (l.signinAltOrigins ?? []).map((u) => new URL(u).origin) };
    const res: DriveResult = await drive({
      ...pageDeps(onTab, at, realClock, o.log, () => tabIsGone(base, tabId)),
      fill: fillers.fill,
      totp: fillers.totp,
      totpInto: fillers.totpInto,
      reopenDevice: () => onTab((s) => s("Page.navigate", { url: flow.url })).then(() => undefined, () => undefined),
      finished: () => exited !== undefined,
      log: o.log,
      onPush: (n) => { if (n) reportNumber(n, o.log); },
    }, { ...at, approveOrigins, timeoutMs: timeoutS * 1000, pushWaitMs: pushWaitMs(), hasTotp: await keychainHasTotp(l.credential), expectUser: expect });

    const code = await afterDrive(res, () => onTab(describePage).then((x) => redact(x, expect)), () => Promise.race([proc.done, Bun.sleep(15_000).then(() => "pending" as const)]), o.log);
    // The CLI may have finished all the same: then who it signed in is still checked below.
    if (!res.ok && !cliFinished(res, exited)) return res;
    if (!res.ok) {
      unconfirmed = res;
      o.log("not confirmed that passkey requests are allowed again in the browser: closing it now");
    }
    else if (code !== 0) return { ok: false, reason: `kiro-cli login exited ${code ?? `on ${proc.signal() ?? "a signal"}`}` };
  } finally {
    proc.kill();
    browser?.stop();
  }

  // Wrong identity in this HOME: undo it here (never a pinned HOME, checked above).
  return signedInAs(whoami(home, run), expect, unconfirmed,
    () => { spawnSync(process.env.APINJ_KIRO_CLI || "kiro-cli", ["logout"], { cwd: tmpdir(), env: { ...process.env, HOME: home } }); });
}

/** Must the identity be checked? Yes unless the run failed, or failed only in confirming its clean-up after the CLI had finished. */
export const cliFinished = (res: DriveResult, exited: number | null | undefined) => res.ok || (res.reason === "passkey_decline_not_undone" && exited === 0);

/** The last word on a login the CLI finished. `unconfirmed`: a failure to report unless the identity is wrong, which is worse. */
export function signedInAs(after: { loggedIn: boolean; email?: string }, expect: string, unconfirmed: LoginOutcome | null, logout: () => void): LoginOutcome {
  if (!after.loggedIn) return unconfirmed ?? { ok: false, reason: "login finished but whoami says not logged in" };
  if (after.email?.toLowerCase() !== expect) {
    logout();
    return { ok: false, reason: "wrong_identity (logged this HOME back out)" };
  }
  return unconfirmed ?? { ok: true, email: after.email };
}

/** APINJ_PUSH_WAIT_S: seconds a push page is waited on before a stored TOTP seed is used (default 90, 0 to 3600). */
export function pushWaitMs(env: Record<string, string | undefined> = process.env): number {
  const v = Number(env.APINJ_PUSH_WAIT_S);
  return env.APINJ_PUSH_WAIT_S !== undefined && env.APINJ_PUSH_WAIT_S !== "" && Number.isInteger(v) && v >= 0 && v <= 3600 ? v * 1000 : PUSH_WAIT_MS;
}

/**
 * The number to match is not a secret: the person must read it to approve the push. It is
 * logged as a stable `number to match: NN` line, and when APINJ_ON_NUMBER names a command
 * (split on spaces, no shell) that command runs with the number appended, so a sign-in desk
 * can show it big the moment it appears.
 */
export function reportNumber(n: string, log: (s: string) => void, env: Record<string, string | undefined> = process.env,
  spawn: (cmd: string, args: string[]) => void = (cmd, args) => { try { Bun.spawn([cmd, ...args], { stdout: "ignore", stderr: "ignore" }); } catch (e) { log(`APINJ_ON_NUMBER failed: ${String((e as Error)?.message ?? e).slice(0, 120)}`); } }) {
  if (!/^\d{1,4}$/.test(n)) return;
  log(`number to match: ${n}`);
  const parts = (env.APINJ_ON_NUMBER ?? "").trim().split(/\s+/).filter(Boolean);
  if (parts.length) spawn(parts[0]!, [...parts.slice(1), n]);
}

function homeOfPath(p: string) { return homeOf({ tool: "kiro", home: p }); }
