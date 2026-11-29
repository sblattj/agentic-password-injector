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
// What it does by itself is CLICK, and only on the two origins it was given
// (the IdP's sign-in origin and the device-approval origins), only on buttons
// whose visible text is on a short allowlist. Anything else is waited out and,
// if it persists, reported by origin.

/** `passkey`: the IdP offers a passkey / security key (never used here). */
/** `push`: the IdP waits for an authenticator-app approval; `number` is the one to match, if shown. */
/** `picker`: the IdP lists several remembered accounts ("Pick an account"); one must be chosen explicitly. */
/** `nudge`: after sign-in, the IdP asks to register a passkey ("Sign in faster with your face, fingerprint, or PIN"). Skipped, never registered. */
export type PageKind = "username" | "password" | "otp" | "push" | "passkey" | "picker" | "nudge" | "approved" | "button" | "unknown";

/** `identity`: the account the IdP page says it is signing in (its header), lower-cased; never an input value. */
export interface PageState { origin: string; kind: PageKind; button?: string; number?: string; identity?: string }

export interface DriverDeps {
  state: () => Promise<PageState | null>;
  fill: (field: "username" | "password") => Promise<FillResult>;
  totp: () => Promise<FillResult>;
  click: (text: string) => Promise<boolean>;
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
  /** More origins of the same IdP where only allowlisted links are clicked, never typed into. */
  signinAltOrigins?: string[];
  /** Where the device code is approved: the start-URL origin and the IdC region's sign-in origin. */
  approveOrigins: string[];
  timeoutMs: number;
  hasTotp: boolean;
  /**
   * How long a push (or number-match) page is waited on for the person to approve it
   * before a stored TOTP seed is used instead (default PUSH_WAIT_MS). The push already
   * went to their phone when that page loaded, so walking away from it at once only
   * leaves an unanswered prompt behind. Passkey pages are still walked at once.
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
/** Default wait on a push page before falling back to a stored TOTP seed. */
export const PUSH_WAIT_MS = 90_000;

/** Where Microsoft shows its post-sign-in passkey registration nudge. */
export const NUDGE_ORIGINS = ["https://mysignins.microsoft.com"];
/** Exact labels that leave a registration nudge without registering anything (best first). Never "next". */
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
    `const nudge=${JSON.stringify(NUDGE_ORIGINS)}.includes(location.origin)&&/^\\/register/i.test(location.pathname)||/sign in faster with your face, fingerprint,? or pin/.test(body);` +
    `if(nudge)kind='nudge';else{` +
    `if(has(i=>i.type==='password'))kind='password';` +
    `else if(has(i=>i.autocomplete==='one-time-code'||/^(otc|otp|totp|code)$/i.test(i.name||'')))kind='otp';` +
    `else if(has(i=>i.type==='email'||/^(loginfmt|username|email|login)$/i.test(i.name||'')))kind='username';}` +
    `if(kind==='unknown'&&/pick an account/.test(body)&&pierce('[data-test-id]').some(e=>vis(e)&&/@/.test(e.getAttribute('data-test-id'))))kind='picker';` +
    `if(kind==='unknown'&&/request approved|you can close this|access (?:allowed|granted)/.test(body))kind='approved';` +
    `if(kind==='unknown'&&/face, fingerprint, pin or security key|use your passkey|security key/.test(body))kind='passkey';` +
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
    `for(const b of pierce('button,input[type=submit],[role=button],[role=link],a,[data-value]')){if(!vis(b))continue;` +
    `if((b.innerText||b.value||'').trim().toLowerCase().replace(/[\u2018\u2019]/g,"'")===${JSON.stringify(text)}){b.click();return true}}return false})()`;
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

/** Where the button `text` is, and whether it is enabled. Never clicks. */
export interface ButtonSpot { x: number; y: number; disabled: boolean; hit: boolean }

/**
 * Page-world: finds the first visible control whose text is exactly `text`,
 * scrolls it into view, and reports its centre, whether it is disabled, and
 * whether a click at that centre would land on it (no overlay in the way).
 */
export function locateExpr(text: string): string {
  return `(()=>{const vis=${VISIBLE_FN};const pierce=${ALL_FN};` +
    `for(const b of pierce('button,input[type=submit],[role=button],[role=link],a,[data-value]')){if(!vis(b))continue;` +
    `if((b.innerText||b.value||'').trim().toLowerCase().replace(/[\u2018\u2019]/g,"'")!==${JSON.stringify(text)})continue;` +
    `b.scrollIntoView({block:'center',inline:'center'});const r=b.getBoundingClientRect();const x=r.left+r.width/2,y=r.top+r.height/2;` +
    `let h=document.elementFromPoint(x,y);while(h&&h.shadowRoot){const i=h.shadowRoot.elementFromPoint(x,y);if(!i||i===h)break;h=i}` +
    `const disabled=!!(b.disabled||b.getAttribute('aria-disabled')==='true');` +
    `return {x,y,disabled,hit:!!h&&(h===b||b.contains(h))}}return null})()`;
}

/** How long a disabled button may take to enable once the tab has focus and a pointer. */
export const ENABLE_WAIT_MS = 5000;

/**
 * Clicks the control `text` the way a person does. Some pages keep a button
 * disabled until the tab has focus and the pointer has moved over it (a
 * device-authorization page does this to stop scripted approvals), and a
 * JavaScript `.click()` on a disabled button does nothing while reporting
 * success. So: emulate focus, move the pointer onto the button, wait for it to
 * enable, then send a real (trusted) press and release at its centre. Returns
 * false when there is no such button or it never enables; never claims a click
 * that did not happen. An overlay over the centre falls back to `.click()` on
 * the element itself, which is still only sent once the button is enabled.
 */
export async function clickButton(
  send: Send,
  text: string,
  opts: { sleep?: (ms: number) => Promise<void>; enableWaitMs?: number } = {},
): Promise<boolean> {
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const waitMs = opts.enableWaitMs ?? ENABLE_WAIT_MS;
  const locate = async () =>
    (await send<{ result: { value?: ButtonSpot | null } }>("Runtime.evaluate", { expression: locateExpr(text), returnByValue: true }))?.result?.value ?? null;
  const mouse = (type: string, x: number, y: number) =>
    send("Input.dispatchMouseEvent", { type, x, y, button: type === "mouseMoved" ? "none" : "left", clickCount: type === "mouseMoved" ? 0 : 1 });

  let spot = await locate();
  if (!spot) return false;
  await send("Page.bringToFront").catch(() => {});
  await send("Emulation.setFocusEmulationEnabled", { enabled: true }).catch(() => {});
  await mouse("mouseMoved", spot.x - 3, spot.y - 2);
  await mouse("mouseMoved", spot.x, spot.y);
  for (let waited = 0; spot.disabled && waited < waitMs; waited += 250) {
    await sleep(250);
    spot = await locate();
    if (!spot) return false;
    if (spot.disabled) await mouse("mouseMoved", spot.x + (waited % 500 ? 1 : -1), spot.y);
  }
  if (spot.disabled) return false;
  if (spot.hit) {
    await mouse("mouseMoved", spot.x, spot.y);
    await mouse("mousePressed", spot.x, spot.y);
    await mouse("mouseReleased", spot.x, spot.y);
    return true;
  }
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
  const deadline = d.now() + o.timeoutMs;
  const seen = new Map<string, number>();
  let passwordTyped = 0, usernameTyped = 0, codeTyped = 0;
  let lastOrigin = "";
  let stateErrors = 0;
  let walking = false, codeChosen = false, walkClicks = 0, reopened = 0;
  let pushSince: number | undefined, pushFellBack = false;
  let nudgeSeen = false, nudgeMore = false, nudgeReopened = false, nudgeTries = 0, prePasswordAsked = false;
  const nudgeOrigins = o.nudgeOrigins ?? NUDGE_ORIGINS;
  const pushWait = o.pushWaitMs ?? PUSH_WAIT_MS;
  const errSeen = new Set<string>();
  while (d.now() < deadline) {
    if (d.finished()) return { ok: true };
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
    const onSignin = s.origin === o.signinOrigin;
    const onApprove = o.approveOrigins.includes(s.origin);
    const key = `${s.origin}|${s.kind}|${s.button ?? ""}`;
    const n = (seen.get(key) ?? 0) + 1;
    seen.set(key, n);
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
        d.log?.("no skip on the nudge: back to the device approval page");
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
      const r = await d.pick(want);
      if (!r) return { ok: false, reason: "account_picker_no_match", origin: s.origin };
      d.log?.(r === "tile" ? "picked the expected account" : "chose: use another account");
      await d.sleep(1500);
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
    if (onFamily && o.hasTotp && wantsOtherWay && walkClicks < MAX_WALK && !codeChosen) {
      // Prefer a code we can type over a phone tap or a passkey: walk the "another way" links.
      walking = true;
      let clicked = "";
      for (const t of OTHER_WAY_LINKS) if (await d.click(t)) { clicked = t; break; }
      if (clicked) {
        walkClicks++;
        if (clicked === "use a verification code") { codeChosen = true; walking = false; }
        d.log?.(`chose: ${clicked}`);
        await d.sleep(1500);
        continue;
      }
    }
    if (s.kind === "passkey" && onFamily) {
      if (!o.hasTotp) return { ok: false, reason: "passkey_required", origin: s.origin };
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
      const r = await d.totp();
      if (!r.filled) return { ok: false, reason: `totp_${r.reason ?? "not_filled"}`, origin: s.origin };
      codeTyped++;
      d.log?.("typed the one-time code");
      await d.sleep(300);
      await pressFirst(d, ["verify", "sign in", "next"]);
      await d.sleep(2000);
      continue;
    }
    if (s.kind === "button" && s.button && !walking) {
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
