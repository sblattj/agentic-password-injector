import type { FillResult } from "../gated.ts";
import type { Send } from "../cdp.ts";
import { VISIBLE_FN } from "../inject.ts";

/** Page-world: every element matching `sel`, light DOM plus OPEN shadow roots. Inline, never a page global. */
const ALL_FN =
  `((sel)=>{const out=[];const q=[document];for(let i=0;i<q.length;i++){const r=q[i];` +
  `try{out.push(...r.querySelectorAll(sel))}catch(_){}` +
  `try{for(const e of r.querySelectorAll('*'))if(e.shadowRoot)q.push(e.shadowRoot)}catch(_){}}return out})`;

// Drives an IdP sign-in page and the device-code approval page to the end,
// using the injector's own gated fills for every keystroke that carries an
// account fact. This module never sees the password or a one-time code: it asks
// `fill("password")` / `totp()` and gets back {filled, reason?}.
//
// What it does by itself is CLICK (and have passkey requests refused, see
// `refuse` and `decline`), and only on the origins it was given
// (the IdP's sign-in origin and the device-approval origins), only on buttons
// whose visible text is on a short allowlist. Anything else is waited out and,
// if it persists, reported by origin.

/** `passkey`: the IdP offers a passkey / security key (never used here). */
/** `push`: the IdP waits for an authenticator-app approval; `number` is the one to match, if shown. */
/** `picker`: the IdP lists several remembered accounts ("Pick an account"); one must be chosen explicitly. */
/**
 * `bridge`: Entra's /bridge/fido page after the picker ("Face, fingerprint, PIN or security key"). Its
 * usual way out is Back, to the picker; picking the same account again then lands on /fido/get (a `passkey` page).
 */
/** `credpicker`: "Choose a way to sign in" (a method list). Only "Use my password" is chosen there. */
/**
 * `nudge`: after sign-in, the IdP asks to register a passkey ("Sign in faster with your face, fingerprint, or PIN")
 * or another method ("Let's keep your account secure" on /SAS/ProcessAuth, whose Next opens mysignins /register).
 * Skipped by its "Not now"/skip link, never registered, never "Next".
 */
export type PageKind = "username" | "password" | "otp" | "push" | "passkey" | "bridge" | "credpicker" | "picker" | "nudge" | "approved" | "button" | "unknown";

/** `identity`: the account the IdP page says it is signing in (its header), lower-cased; never an input value. */
export interface PageState { origin: string; kind: PageKind; button?: string; number?: string; identity?: string }

export interface DriverDeps {
  state: () => Promise<PageState | null>;
  fill: (field: "username" | "password") => Promise<FillResult>;
  totp: () => Promise<FillResult>;
  click: (text: string) => Promise<boolean>;
  /** On the passkey bridge page only: click its icon-only Back. Falls back to click("back") when absent. */
  back?: () => Promise<boolean>;
  /**
   * On a passkey page that shows no way out: wait up to `waitMs` for one of `ways` (or the bridge page's
   * Back) with its passkey request refused. Without `refuse`, or when the request was waiting before it, the
   * page is loaded again for that, and without `refuse` the refusal is undone at the end, within UNDO_MS more. Never uses or creates a passkey. Only called before a password or code was typed.
   */
  decline?: (waitMs: number, ways: string[]) => Promise<{ ok: true } | { ok: false; reason: string }>;
  /** Read-only: the first of `texts` on the page, else "". Without it every label costs its own click try. */
  find?: (texts: string[]) => Promise<string>;
  /**
   * Refuse passkey requests on the IdP's origins from now on, in every page from its first load. Asked for
   * again before each page read until a password or code is typed; true while it is in place. Needs `declineOff`.
   * Without it a waiting passkey page is loaded again by `decline`, which a page reached by a form POST may not survive.
   */
  refuse?: () => Promise<boolean>;
  /** Ends `refuse`; true when nothing it or `decline` put in the browser still acts. Asked right before a password or code is typed, and when the run ends. */
  declineOff?: () => Promise<boolean>;
  /** On an account picker: click the tile for `user`, else "use another account". Never another tile. */
  pick?: (user: string) => Promise<"tile" | "other" | false>;
  /** Load the device-approval URL again (the IdP redirect can land on the portal home instead). */
  reopenDevice?: () => Promise<void>;
  /**
   * Optional: what the page shows (title, headings, button and link captions, never an input's value).
   * When given, the driver logs it once per IdP page kind, so a run shows which ways out each page offered.
   */
  describe?: () => Promise<string>;
  /** Called once per push-approval prompt (and again if the number changes). */
  onPush?: (number?: string) => void;
  sleep: (ms: number) => Promise<void>;
  now: () => number;
  /** Resolves true once the CLI side reports success (e.g. kiro-cli login exited 0). */
  finished: () => boolean;
  log?: (line: string) => void;
}

export interface DriveOptions {
  signinOrigin: string;
  /**
   * More origins of the same IdP, never typed into: only allowlisted links are clicked there, and
   * passkey requests are refused.
   */
  signinAltOrigins?: string[];
  /** Where the device code is approved: the start-URL origin and the IdC region's sign-in origin. */
  approveOrigins: string[];
  timeoutMs: number;
  hasTotp: boolean;
  /**
   * How long a push (or number-match) page is waited on for the person to approve it
   * before a stored TOTP seed is used instead (default PUSH_WAIT_MS). The push already
   * went to their phone when that page loaded, so walking away from it at once only
   * leaves an unanswered prompt behind. Passkey pages are not waited on.
   */
  pushWaitMs?: number;
  /**
   * Origins of post-sign-in interstitials (passkey registration nudges). Only the
   * NUDGE_SKIP_LINKS and NUDGE_MORE labels are ever clicked there. Default NUDGE_ORIGINS.
   */
  nudgeOrigins?: string[];
  /**
   * The account this run must sign in as (the credential's username). With it, an
   * account picker is answered with exactly that tile, and an IdP page that shows a
   * different identity stops the run instead of signing the wrong account in.
   */
  expectUser?: string;
}

export type DriveResult = { ok: true } | { ok: false; reason: string; origin?: string };

/** Buttons the driver may press, per page role. Matched on trimmed, case-folded visible text. */
/** Consecutive failed page reads before the driver gives up (about 20s at 500ms). */
export const MAX_STATE_ERRORS = 40;

/**
 * With a stored TOTP seed, a push or passkey prompt is swapped for a typed code by
 * clicking the first of these that is on the page (best first). At most MAX_WALK clicks.
 */
export const OTHER_WAY_LINKS = ["use a verification code", "i can't use my microsoft authenticator app right now", "sign in another way", "other ways to sign in"];
const MAX_WALK = 6;
/** Back clicks per bridge visit (the first one can land before the page listens), then the run stops. */
export const MAX_BRIDGE_BACKS = 4;
/** Bridge pages per run: Back, the picker and the same account again lead past it; a second one is retried once. */
export const MAX_BRIDGE_VISITS = 2;
/** Picker answers per run (a tile click can take two tries to navigate), so a picker loop always ends. */
export const MAX_PICKS = 6;
/** On "Choose a way to sign in", only these are clicked (best first): never a passkey, an app or a security-info option. */
export const PASSWORD_WAY_LINKS = ["use my password", "use your password"];
/** More labels that lead away from a passkey request. Never a passkey, an app or "try again". */
export const NO_PASSKEY_LINKS = ["sign in another way", "other ways to sign in", "use another way", "more ways to sign in", "try another way"];
/** The longest one decline may wait for the page's way out. */
export const DECLINE_WAIT_MS = 20_000;
/** Time kept free for undoing a decline, at most used up when the tab stops answering. */
export const UNDO_MS = 12_000;
/** With less time than this left for the reload and a way out, the run ends as `timeout` instead. */
export const MIN_DECLINE_MS = 5_000;
/** Passkey pages declined per run; one more ends it as `passkey_page_loop`. */
export const MAX_DECLINES = 2;
/** With passkey requests refused, a bridge page gets this long to go on by itself, or to show its links, before Back is pressed. */
export const BRIDGE_GRACE_MS = 5_000;
/** Reads of a passkey page with no way out before it is declined (about 3s: its links can come late). */
export const PASSKEY_GRACE_READS = 4;
/** Default wait on a push page before falling back to a stored TOTP seed. */
export const PUSH_WAIT_MS = 90_000;

/** Where Microsoft shows its post-sign-in passkey registration nudge. */
export const NUDGE_ORIGINS = ["https://mysignins.microsoft.com"];
/** Exact labels that leave a registration nudge without registering anything (best first). Never "next". */
/** Body text of Microsoft's "set up another way to verify" interstitial (/SAS/ProcessAuth). */
export const SETUP_NUDGE_TEXT = /let.s keep your account secure|we.ll help you set up another way to verify/;
export const NUDGE_SKIP_LINKS = ["skip for now", "skip setup", "skip", "not now", "ask later", "ask me later", "maybe later", "i'll do it later", "remind me later"];
/** Opens the nudge's alternatives, where the skip link usually is. Clicked at most once per nudge. */
export const NUDGE_MORE = "other options";
/** Before the password, with a stored seed: ask for another method once so a code can be picked before a push fires. */
export const PRE_PASSWORD_OTHER_WAY = ["sign in another way", "other ways to sign in"];

export const SIGNIN_BUTTONS = ["next", "sign in", "yes", "verify", "continue"];
export const APPROVE_BUTTONS = ["confirm and continue", "allow access", "allow", "continue"];

/**
 * One expression classifies the page. It reports field PRESENCE and button TEXT
 * only, never an input's value, so it is not a reveal path.
 */
export function stateExpr(buttons: string[]): string {
  return `(()=>{const vis=${VISIBLE_FN};const pierce=${ALL_FN};` +
    `const ins=pierce('input').filter(vis);` +
    `const has=(f)=>ins.some(f);` +
    `const body=(document.body&&document.body.innerText||'').slice(0,4000).toLowerCase();` +
    `let kind='unknown';` +
    `const nudge=${JSON.stringify(NUDGE_ORIGINS)}.includes(location.origin)&&/^\\/register/i.test(location.pathname)||/sign in faster with your face, fingerprint,? or pin/.test(body)||${SETUP_NUDGE_TEXT}.test(body);` +
    `if(nudge)kind='nudge';else{` +
    `if(has(i=>i.type==='password'))kind='password';` +
    `else if(has(i=>i.autocomplete==='one-time-code'||/^(otc|otp|totp|code)$/i.test(i.name||'')))kind='otp';` +
    `else if(has(i=>i.type==='email'||/^(loginfmt|username|email|login)$/i.test(i.name||'')))kind='username';}` +
    `if(kind==='unknown'&&/\\/bridge\\/fido(?:\\/|$)/i.test(location.pathname))kind='bridge';` +
    `if(kind==='unknown'&&/choose a way to sign in/.test(body))kind='credpicker';` +
    `if(kind==='unknown'&&/\\/fido\\/get(?:\\/|$)/i.test(location.pathname))kind='passkey';` +
    `if(kind==='unknown'&&/pick an account/.test(body)&&pierce('[data-test-id]').some(e=>vis(e)&&/@/.test(e.getAttribute('data-test-id'))))kind='picker';` +
    `if(kind==='unknown'&&/request approved|you can close this|access (?:allowed|granted)/.test(body))kind='approved';` +
    `if(kind==='unknown'&&/face, fingerprint, pin or security key|use your passkey|security key|signing in with your passkey|opening a security window/.test(body))kind='passkey';` +
    `let number;if(kind==='unknown'&&/approve (?:the |your )?sign.in request|open your authenticator app/.test(body)){kind='push';` +
    `const n=pierce('#idRichContext_DisplaySign,.displaySign,[data-testid=displaySign]').map(e=>(e.innerText||'').trim()).find(t=>/^\\d{2,3}$/.test(t));if(n)number=n}` +
    `const allow=${JSON.stringify(buttons)};let button;` +
    `if(kind==='unknown'){for(const b of pierce('button,input[type=submit],[role=button]')){if(!vis(b))continue;` +
    `const t=(b.innerText||b.value||'').trim().toLowerCase();if(allow.includes(t)){button=t;break}}if(button)kind='button'}` +
    `const idEl=pierce('#displayName,.identity,[data-testid=identity]').find(vis);` +
    `const identity=idEl?((idEl.innerText||'').trim().toLowerCase().match(/^[^\\s@]+@[^\\s@]+$/)||[])[0]:undefined;` +
    `return {origin:location.origin,kind,button,number,identity}})()`;
}

/** Clicks the first visible button whose text is exactly `text` (already allowlisted by the caller). */
export function clickExpr(text: string): string {
  return `(()=>{const vis=${VISIBLE_FN};const pierce=${ALL_FN};` +
    `for(const b of pierce('button,input[type=submit],input[type=button],[role=button],[role=link],a,[data-value]')){if(!vis(b))continue;` +
    `if((b.innerText||b.value||'').trim().toLowerCase().replace(/[\u2018\u2019]/g,"'")===${JSON.stringify(text)}){b.click();return true}}return false})()`;
}

/** Read-only: the first of `texts` that is on the page, by the same rule clickExpr clicks by, else "". */
export function findButtonExpr(texts: string[]): string {
  return `(()=>{const vis=${VISIBLE_FN};const pierce=${ALL_FN};` +
    `const on=new Set(pierce('button,input[type=submit],input[type=button],[role=button],[role=link],a,[data-value]').filter(vis)` +
    `.map(b=>(b.innerText||b.value||'').trim().toLowerCase().replace(/[\u2018\u2019]/g,"'")));` +
    `return ${JSON.stringify(texts)}.find(t=>on.has(t))||''})()`;
}

export async function findButton(send: Send, texts: string[]): Promise<string> {
  const r = await send<{ result: { value?: string } }>("Runtime.evaluate", { expression: findButtonExpr(texts), returnByValue: true });
  return r?.result?.value ?? "";
}

/**
 * The passkey bridge page's Back only: an icon button with no text (aria-label "Back",
 * id idBtn_Back), so clickExpr cannot see it. Refuses on any other path, and matches
 * by that id or an exact aria-label/text "back"; never any other control.
 * With `press` false it only says whether Back is there.
 */
export function backExpr(press = true): string {
  return `(()=>{if(!/\\/bridge\\/fido(?:\\/|$)/i.test(location.pathname))return false;const vis=${VISIBLE_FN};const pierce=${ALL_FN};` +
    `const lab=(e)=>((e.getAttribute&&e.getAttribute('aria-label'))||e.innerText||e.value||'').trim().toLowerCase();` +
    `const b=pierce('#idBtn_Back').find(vis)||pierce('button,input[type=button],input[type=submit],[role=button]').find(e=>vis(e)&&lab(e)==='back');` +
    `if(b){${press ? "b.click();" : ""}return true}return false})()`;
}

export async function clickBack(send: Send): Promise<boolean> {
  const r = await send<{ result: { value?: boolean } }>("Runtime.evaluate", { expression: backExpr(), returnByValue: true });
  return r?.result?.value === true;
}

/**
 * Clicks the picker tile whose data-test-id is exactly `user` (case-folded), else
 * "use another account". Returns which, or false. Never clicks any other tile.
 */
export function pickExpr(user: string): string {
  return `(()=>{const vis=${VISIBLE_FN};const pierce=${ALL_FN};const want=${JSON.stringify(user.toLowerCase())};` +
    `const tile=pierce('[data-test-id]').find(e=>vis(e)&&(e.getAttribute('data-test-id')||'').toLowerCase()===want);` +
    `if(tile){tile.click();return 'tile'}` +
    `for(const b of pierce('[role=button],button,div,a')){if(!vis(b))continue;if((b.innerText||'').trim().toLowerCase()==='use another account'){b.click();return 'other'}}` +
    `return false})()`;
}

export async function pickAccount(send: Send, user: string): Promise<"tile" | "other" | false> {
  const r = await send<{ result: { value?: "tile" | "other" | false } }>("Runtime.evaluate", { expression: pickExpr(user), returnByValue: true });
  return r?.result?.value ?? false;
}

export async function readState(send: Send, buttons: string[]): Promise<PageState | null> {
  const r = await send<{ result: { value?: PageState } }>("Runtime.evaluate", { expression: stateExpr(buttons), returnByValue: true });
  return r?.result?.value ?? null;
}

export async function clickButton(send: Send, text: string): Promise<boolean> {
  const r = await send<{ result: { value?: boolean } }>("Runtime.evaluate", { expression: clickExpr(text), returnByValue: true });
  return r?.result?.value === true;
}

/**
 * The state machine. Two hard limits protect the account: the password is typed
 * at most ONCE per run (a second password page means it was refused, and
 * retrying invites a lockout), and the same page seen too many times stops the
 * run instead of looping.
 */
export async function drive(d: DriverDeps, o: DriveOptions): Promise<DriveResult> {
  const refusal: RefusalState = { owed: false };
  let r: DriveResult;
  try { r = await drivePages(d, o, refusal); } catch (e) {
    if (!refusal.owed || await d.declineOff!().catch(() => false)) throw e;
    d.log?.(`the run broke off: ${String((e as Error)?.message ?? e).slice(0, 200)}`);
    return { ok: false, reason: "passkey_decline_not_undone", ...(refusal.origin ? { origin: refusal.origin } : {}) };
  }
  // Whatever ended the run, nothing of ours stays behind in the browser.
  const tried = !r.ok && r.reason === "passkey_decline_not_undone"; // asked for just now, in vain
  if (refusal.owed && !tried && !(await d.declineOff!().catch(() => false))) return { ok: false, reason: "passkey_decline_not_undone", ...(refusal.origin ? { origin: refusal.origin } : {}) };
  return r;
}

/** `owed`: `refuse` was asked for and its undo is not confirmed yet. `origin`: the last page read. */
interface RefusalState { owed: boolean; origin?: string }

async function drivePages(d: DriverDeps, o: DriveOptions, refusal: RefusalState): Promise<DriveResult> {
  const deadline = d.now() + o.timeoutMs;
  const seen = new Map<string, number>();
  let passwordTyped = 0, usernameTyped = 0, codeTyped = 0;
  let lastOrigin = "";
  let stateErrors = 0;
  let walking = false, codeChosen = false, walkClicks = 0, reopened = 0;
  let pushSince: number | undefined, pushFellBack = false;
  let bridgeVisits = 0, bridgeBacks = 0, picks = 0, credPicks = 0, prevKind = "";
  let nudgeSeen = false, nudgeMore = false, nudgeReopened = false, nudgeTries = 0, prePasswordAsked = false;
  const nudgeOrigins = o.nudgeOrigins ?? NUDGE_ORIGINS;
  const pushWait = o.pushWaitMs ?? PUSH_WAIT_MS;
  const errSeen = new Set<string>();
  let declines = 0;
  let refusing = false, refusalOver = !d.refuse || !d.declineOff, bridgeSince = 0;
  let leavingPasskey = false; // on the way from a passkey page to a code or the password
  // Declining loads the page again, so never once something secret was typed: it could be sent twice.
  const mayDecline = () => !!d.decline && passwordTyped === 0 && codeTyped === 0;
  // The wider list is for passkey pages and the pages a declined one leads to, never for a push page.
  const otherWays = (): string[] => {
    const own = o.hasTotp ? OTHER_WAY_LINKS : [];
    return mayDecline() && leavingPasskey && prevKind !== "push" ? [...own, ...PASSWORD_WAY_LINKS, ...NO_PASSKEY_LINKS] : own;
  };
  const clickOtherWay = async (): Promise<boolean> => {
    if (walkClicks >= MAX_WALK || codeChosen) return false;
    if (prevKind === "passkey" || prevKind === "bridge") leavingPasskey = true;
    const ways = otherWays();
    const found = d.find ? await d.find(ways).catch(() => "") : undefined;
    for (const t of found === undefined ? ways : ways.filter((w) => w === found)) {
      if (!(await d.click(t))) continue;
      walking = true;
      walkClicks++;
      if (t === "use a verification code") { codeChosen = true; walking = false; }
      if (PASSWORD_WAY_LINKS.includes(t)) prePasswordAsked = true; // the method list was just seen: do not go back to it
      d.log?.(`chose: ${t}`);
      await d.sleep(1500);
      return true;
    }
    return false;
  };
  /** Null when the page now offers a way out, else why the run ends. */
  const declinePage = async (origin: string): Promise<DriveResult | null> => {
    if (declines >= MAX_DECLINES) return { ok: false, reason: "passkey_page_loop", origin };
    const left = deadline - d.now() - UNDO_MS;
    if (left < MIN_DECLINE_MS) return { ok: false, reason: "timeout", origin };
    declines++;
    leavingPasskey = true;
    d.log?.(`passkey page on ${origin} shows no other way yet: ${refusing ? "its request is refused, waiting for one" : "declining it"}, never using a passkey`);
    const r = await d.decline!(Math.min(DECLINE_WAIT_MS, left), otherWays()).catch(() => ({ ok: false as const, reason: "passkey_decline_failed" }));
    if (!r.ok) return { ok: false, reason: r.reason, origin };
    walking = true;
    bridgeBacks = 0;
    for (const k of [...seen.keys()]) if (/\|(passkey|bridge|unknown)\|/.test(k)) seen.delete(k);
    return null;
  };
  const declineGone = async () => {
    if ((declines === 0 && !refusal.owed) || !d.declineOff) return true;
    refusalOver = true;
    refusing = false;
    const gone = await d.declineOff().catch(() => false);
    if (gone) refusal.owed = false;
    return gone;
  };
  while (d.now() < deadline) {
    if (d.finished()) return { ok: true };
    if (!refusalOver) {
      // Before the page is read or touched, so the page a click leads to is covered from its start.
      refusal.owed = true;
      const was: boolean = refusing;
      refusing = await d.refuse!().catch(() => false);
      if (refusing !== was) d.log?.(refusing ? "passkey requests on the sign-in pages are refused until a password or code is typed" : "passkey requests are not refused at the moment");
    }
    let s: PageState | null = null;
    try { s = await d.state(); } catch (e) {
      // CDP errors carry no page content; log each distinct one once so a broken
      // connection is visible instead of a silent spin until the timeout.
      const m = String((e as Error)?.message ?? e).slice(0, 200);
      if (!errSeen.has(m)) { errSeen.add(m); d.log?.(`cannot read the page: ${m}`); }
      if (++stateErrors >= MAX_STATE_ERRORS) return { ok: false, reason: "page_unreadable", origin: lastOrigin || undefined };
      await d.sleep(500);
      continue;
    }
    stateErrors = 0;
    if (!s) { await d.sleep(500); continue; }
    lastOrigin = s.origin;
    refusal.origin = s.origin;
    const onSignin = s.origin === o.signinOrigin;
    const onApprove = o.approveOrigins.includes(s.origin);
    const key = `${s.origin}|${s.kind}|${s.button ?? ""}`;
    const n = (seen.get(key) ?? 0) + 1;
    seen.set(key, n);
    const arrived = s.kind !== prevKind;
    prevKind = s.kind;
    if (s.kind === "nudge" && (nudgeOrigins.includes(s.origin) || s.origin === o.signinOrigin || (o.signinAltOrigins ?? []).includes(s.origin))) {
      // Signed in already; the IdP asks to register a passkey. Leave without registering:
      // exact skip labels, then "other options" once, then the device page once. Never "next".
      if (!nudgeSeen) { nudgeSeen = true; d.log?.(`passkey registration nudge on ${s.origin}: skipping it, never registering`); }
      if (++nudgeTries > 12) return { ok: false, reason: "passkey_nudge_no_skip", origin: s.origin };
      let skipped = "";
      for (const t of NUDGE_SKIP_LINKS) if (await d.click(t)) { skipped = t; break; }
      if (skipped) { d.log?.(`chose: ${skipped}`); await d.sleep(1500); continue; }
      if (!nudgeMore) {
        nudgeMore = true;
        if (await d.click(NUDGE_MORE)) { d.log?.(`chose: ${NUDGE_MORE}`); await d.sleep(1500); continue; }
      }
      if (!nudgeReopened && d.reopenDevice) {
        nudgeReopened = true;
        d.log?.("no skip on the nudge: back to the start page, never registering");
        await d.reopenDevice();
        await d.sleep(2000);
        continue;
      }
      return { ok: false, reason: "passkey_nudge_no_skip", origin: s.origin };
    }
    // A push approval is waited out to the overall timeout: a person approves it on their phone.
    if (n > 12 && s.kind !== "push") return { ok: false, reason: `stuck_on_${s.kind}`, origin: s.origin };
    const onFamily = onSignin || (o.signinAltOrigins ?? []).includes(s.origin);
    if (d.describe && (onFamily || nudgeOrigins.includes(s.origin)) && !errSeen.has(`page:${s.origin}|${s.kind}`)) {
      errSeen.add(`page:${s.origin}|${s.kind}`);
      d.log?.(`page ${s.kind} on ${s.origin}: ${await d.describe().catch(() => "(unreadable)")}`);
    }
    const want = o.expectUser?.toLowerCase();
    if (onFamily && want && s.identity && s.identity !== want) {
      // The IdP picked a remembered session for someone else (a shared browser). Typing
      // anything here would sign that account in; stop and say so.
      return { ok: false, reason: "wrong_account_selected", origin: s.origin };
    }
    if (s.kind === "picker" && onFamily) {
      if (!want || !d.pick) return { ok: false, reason: "account_picker_needs_expected_user", origin: s.origin };
      if (++picks > MAX_PICKS) return { ok: false, reason: "account_picker_loop", origin: s.origin };
      const r = await d.pick(want);
      if (!r) return { ok: false, reason: "account_picker_no_match", origin: s.origin };
      d.log?.(r === "tile" ? "picked the expected account" : "chose: use another account");
      await d.sleep(1500);
      continue;
    }
    if (s.kind === "bridge" && onFamily) {
      // Entra's passkey bridge: Back is its usual way out (to the picker). Bounded per visit and per run.
      if (arrived) {
        if (++bridgeVisits > MAX_BRIDGE_VISITS) return { ok: false, reason: "passkey_bridge_loop", origin: s.origin };
        bridgeBacks = 0;
        bridgeSince = d.now();
        d.log?.(`passkey bridge page on ${s.origin}: going Back to the account picker, never using a passkey`);
      }
      if (refusing && mayDecline() && bridgeBacks === 0 && d.now() - bridgeSince < BRIDGE_GRACE_MS) {
        // It can lead to the passkey page by itself, where the request is refused: no need to start over.
        seen.set(key, n - 1);
        await d.sleep(500);
        continue;
      }
      // Back first, as it leads to the picker. Another way only when Back did not do it, or cost
      // a second try of the user name (there is no third), or after a decline, when Back can lead right back here.
      if (mayDecline() && (declines > 0 || (refusing && usernameTyped >= 2) || bridgeBacks >= MAX_BRIDGE_BACKS) && await clickOtherWay()) continue;
      if (bridgeBacks >= MAX_BRIDGE_BACKS && mayDecline()) {
        const ended = await declinePage(s.origin);
        if (ended) return ended;
        continue;
      }
      if (bridgeBacks >= MAX_BRIDGE_BACKS) return { ok: false, reason: "passkey_bridge_no_back", origin: s.origin };
      bridgeBacks++;
      const wentBack = await (d.back ? d.back() : d.click("back"));
      d.log?.(wentBack ? `chose: back (${bridgeBacks}/${MAX_BRIDGE_BACKS})` : `no Back button yet (${bridgeBacks}/${MAX_BRIDGE_BACKS})`);
      await d.sleep(1500);
      continue;
    }
    if (s.kind === "credpicker" && onFamily) {
      // "Choose a way to sign in": the password only. The code comes after it, on its own page.
      if (++credPicks > 3) return { ok: false, reason: "stuck_on_credpicker", origin: s.origin };
      let chosen = "";
      for (const t of PASSWORD_WAY_LINKS) if (await d.click(t)) { chosen = t; break; }
      if (chosen) { walking = false; prePasswordAsked = true; d.log?.(`chose: ${chosen}`); await d.sleep(1500); continue; }
      await d.sleep(750);
      continue;
    }
    if (s.kind === "push" && onFamily && pushSince === undefined) pushSince = d.now();
    if (s.kind === "push" && onFamily) {
      // The IdP sent the push when this page loaded: report it whether it is waited on or walked away from.
      const said = `push:${s.number ?? ""}`;
      if (!errSeen.has(said)) {
        errSeen.add(said);
        d.log?.(`push sent to the account's authenticator app${s.number ? `: enter ${s.number}` : ""}`);
        d.onPush?.(s.number);
      }
    }
    // A push is answered on the phone first; only after pushWait does a stored seed take over.
    const pushTimedOut = s.kind === "push" && pushSince !== undefined && d.now() - pushSince >= pushWait;
    if (pushTimedOut && o.hasTotp && !pushFellBack) { pushFellBack = true; d.log?.(`no approval after ${Math.round(pushWait / 1000)}s: using the verification code instead`); }
    const wantsOtherWay = pushTimedOut || s.kind === "passkey" || (walking && (s.kind === "unknown" || s.kind === "button"));
    if (onFamily && wantsOtherWay && walkClicks < MAX_WALK && !codeChosen) {
      // Prefer a code we can type over a phone tap or a passkey: walk the "another way" links.
      if (o.hasTotp) walking = true;
      if (await clickOtherWay()) continue;
    }
    if (s.kind === "passkey" && onFamily) {
      if (mayDecline()) {
        if (n >= PASSKEY_GRACE_READS) {
          const ended = await declinePage(s.origin);
          if (ended) return ended;
          continue;
        }
      } else if (!o.hasTotp) return { ok: false, reason: "passkey_required", origin: s.origin };
      await d.sleep(750);
      continue;
    }
    if (s.kind === "push" && onFamily) {
      if (!errSeen.has("push:waiting")) { errSeen.add("push:waiting"); d.log?.("waiting for approval in the account's authenticator app"); }
      await d.sleep(1500);
      continue;
    }

    if (s.kind === "approved" && onApprove) {
      // The CLI polls the token endpoint; give it a moment to notice.
      await d.sleep(1000);
      continue;
    }
    if (onApprove && s.kind === "unknown" && n === 6 && d.reopenDevice && reopened < 2) {
      // Signed in but parked on the portal home: go back to the device page.
      reopened++;
      d.log?.("back to the device approval page");
      await d.reopenDevice();
      await d.sleep(2000);
      continue;
    }
    if (!onSignin && !onApprove) { await d.sleep(750); continue; }

    if (onSignin && s.kind === "username") {
      if (usernameTyped >= 2) return { ok: false, reason: "username_refused", origin: s.origin };
      const r = await d.fill("username");
      if (!r.filled) return { ok: false, reason: `username_${r.reason ?? "not_filled"}`, origin: s.origin };
      usernameTyped++;
      d.log?.("typed the username");
      await d.sleep(300);
      await pressFirst(d, SIGNIN_BUTTONS.slice(0, 2));
      await d.sleep(1500);
      continue;
    }
    if (onSignin && s.kind === "password" && o.hasTotp && !prePasswordAsked && passwordTyped === 0) {
      // Belt and braces: where the IdP offers another method before the password, ask for it
      // once, so a code is chosen before a default push can fire on password submit.
      prePasswordAsked = true;
      let asked = "";
      for (const t of PRE_PASSWORD_OTHER_WAY) if (await d.click(t)) { asked = t; break; }
      if (asked) {
        d.log?.(`chose before the password: ${asked}`);
        await d.sleep(1500);
        const next = await d.state().catch(() => null);
        if (next && next.kind !== "password" && await d.click("use a verification code")) { codeChosen = true; d.log?.("chose: use a verification code"); }
        else if (next && next.kind !== "password" && await d.click("use your password")) d.log?.("no code offered before the password: chose: use your password");
        await d.sleep(1500);
        continue;
      }
    }
    if (onSignin && s.kind === "password") {
      if (passwordTyped >= 1) {
        // A second password page right after a skipped nudge is the nudge's doing, not a refusal.
        if (nudgeSeen) return { ok: false, reason: "passkey_nudge_no_skip", origin: s.origin };
        return { ok: false, reason: "password_refused", origin: s.origin };
      }
      if (!(await declineGone())) return { ok: false, reason: "passkey_decline_not_undone", origin: s.origin };
      const r = await d.fill("password");
      if (!r.filled) return { ok: false, reason: `password_${r.reason ?? "not_filled"}`, origin: s.origin };
      passwordTyped++;
      d.log?.("typed the password");
      await d.sleep(300);
      await pressFirst(d, ["sign in", "next", "verify"]);
      await d.sleep(2000);
      continue;
    }
    if (onSignin && s.kind === "otp") {
      if (!o.hasTotp) return { ok: false, reason: "mfa_code_required", origin: s.origin };
      if (codeTyped >= 2) return { ok: false, reason: "mfa_code_refused", origin: s.origin };
      if (!(await declineGone())) return { ok: false, reason: "passkey_decline_not_undone", origin: s.origin };
      const r = await d.totp();
      if (!r.filled) return { ok: false, reason: `totp_${r.reason ?? "not_filled"}`, origin: s.origin };
      codeTyped++;
      d.log?.("typed the one-time code");
      await d.sleep(300);
      await pressFirst(d, ["verify", "sign in", "next"]);
      await d.sleep(2000);
      continue;
    }
    // Past a passkey page and the password or code, or already approving: "Stay signed in?" and the like are pressed again.
    const pastPasskey = leavingPasskey && (passwordTyped > 0 || codeTyped > 0 || onApprove);
    if (s.kind === "button" && s.button && (!walking || pastPasskey)) {
      const allowed = onSignin ? SIGNIN_BUTTONS : APPROVE_BUTTONS;
      if (allowed.includes(s.button)) {
        await d.click(s.button);
        d.log?.(`pressed "${s.button}" on ${s.origin}`);
        await d.sleep(1500);
        continue;
      }
    }
    await d.sleep(750);
  }
  return d.finished() ? { ok: true } : { ok: false, reason: "timeout", origin: lastOrigin || undefined };
}

async function pressFirst(d: DriverDeps, texts: string[]): Promise<void> {
  for (const t of texts) if (await d.click(t)) return;
}

/**
 * What an unrecognized page shows, for the log: title, headings, button and
 * visible link captions only. Never an input's value.
 */
export const DESCRIBE_EXPR = `(()=>{const all=${ALL_FN};const t=(e)=>(e.innerText||'').trim().replace(/\\s+/g,' ').slice(0,80);` +
  `return JSON.stringify({title:document.title,path:location.pathname.slice(0,40),` +
  `heads:all('h1,h2,[role=heading],#loginHeader,.text-title,[data-testid=title]').map(t).filter(Boolean).slice(0,4),` +
  `text:all('#idDiv_SAOTCAS_Description,#idRichContext_DisplaySign,.text-body,[role=alert]').map(t).filter(Boolean).slice(0,3),` +
  `buttons:all('button,input[type=submit],input[type=button],[role=button]').map(b=>(b.innerText||(b.type!=='text'&&b.type!=='password'?b.value:'')||'').trim().slice(0,40)).filter(Boolean).slice(0,10),` +
  `links:all('a,[role=link]').filter(e=>e.offsetWidth||e.offsetHeight).map(t).filter(Boolean).slice(0,12)})})()`;

export async function describePage(send: Send): Promise<string> {
  const r = await send<{ result: { value?: string } }>("Runtime.evaluate", { expression: DESCRIBE_EXPR, returnByValue: true });
  return r.result.value ?? "";
}
