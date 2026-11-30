// Submitting a filled login form: a trusted click, then form.requestSubmit() when
// the click visibly did nothing.
//
// Some sign-in pages (seen on an Okta tenant) ignore a scripted `.click()` on
// their submit/verify button: the field stays filled, no error shows, nothing
// navigates. `form.requestSubmit(button)` runs the same validation and submit
// event a real click would, and those pages accept it. So: click, then watch the
// page for up to `waitMs`; if it is still the same URL with the password field
// present and filled, fall back once to requestSubmit.

import type { Send } from "./cdp.ts";
import { GateAbort, type Guard } from "./gated.ts";

/** Default wait before the requestSubmit fallback (ms). `APINJ_SUBMIT_FALLBACK_MS` overrides; 0 disables. */
export const SUBMIT_FALLBACK_DEFAULT_MS = 3_000;
const SUBMIT_POLL_MS = 500;

/**
 * The password field this run typed into carries PW_ATTR (set by `markPasswordExpr`
 * before the keystroke). It is found by that stamp first, so a page that flipped
 * the field to type=text is still recognised as the same field.
 */
export const PW_ATTR = "data-apinj-pw";
const PW = `(document.querySelector('[${PW_ATTR}]')||document.querySelector('input[type=password]'))`;
const FORM = `${PW}?.form`;
/**
 * The form's real submit control: the first of its elements (form-associated ones
 * included) whose type is submit or image. NOT `querySelector('...,button')`: a
 * selector list matches in DOM order, so a show-password `<button type=button>`
 * placed before Sign in was "the submit button", and clicking it revealed the
 * password and submitted nothing. A control labelled show/hide/reveal is skipped.
 */
const BUTTON = `[...f.elements].find(b=>(b.type==='submit'||b.type==='image')&&!/\\b(show|hide|reveal)\\b/i.test((b.getAttribute('aria-label')||'')+' '+(b.innerText||b.value||'')))`;

/** Clicks the password form's submit button; returns the page URL at click time, or null when there is no form/button. */
export const SUBMIT_CLICK_EXPR =
  `(()=>{const f=${FORM};if(!f)return null;const b=${BUTTON};if(!b)return null;const h=location.href;b.click();return h})()`;

/** True while the click has visibly changed nothing: same URL, password field still there and still filled. */
export function submitStuckExpr(href: string): string {
  return `(()=>{if(location.href!==${JSON.stringify(href)})return false;` +
    `const p=${PW};return !!(p&&p.form&&p.isConnected&&p.value)})()`;
}

/**
 * Page-world: stamps the field `sel` resolves to (light DOM; the selector comes
 * from detectLoginFields) as this run's password field. Any stamp left by an
 * earlier run is cleared first, so `PW` can never pick a stale form.
 */
export function markPasswordExpr(sel: string): string {
  return `(()=>{for(const o of document.querySelectorAll('[${PW_ATTR}]'))o.removeAttribute('${PW_ATTR}');` +
    `const e=document.querySelector(${JSON.stringify(sel)});if(!e)return false;e.setAttribute('${PW_ATTR}','1');return true})()`;
}

/**
 * Page-world: every field this run stamped goes back to type=password, whatever
 * the page (or a mis-click) did to it. Returns how many were flipped back. Never
 * reads a value.
 */
export const RESTORE_PASSWORD_EXPR =
  `(()=>{let n=0;for(const e of document.querySelectorAll('[${PW_ATTR}]')){if(e.type!=='password'){e.type='password';n++}}return n})()`;

/**
 * Runs `body` with the field `sel` stamped as the password field, and on EVERY
 * exit (success, a refusal, a throw, a submit that went nowhere) puts any stamped
 * field back to type=password. A page whose own script reveals the field after a
 * failed submit, or a show-password toggle hit by mistake, must never leave the
 * secret readable on screen or in the next snapshot.
 */
export async function withPasswordField<T>(send: Send, sel: string, body: () => Promise<T>): Promise<T> {
  await send("Runtime.evaluate", { expression: markPasswordExpr(sel), returnByValue: true }).catch(() => {});
  try {
    return await body();
  } finally {
    await send("Runtime.evaluate", { expression: RESTORE_PASSWORD_EXPR, returnByValue: true }).catch(() => {});
  }
}

/** form.requestSubmit(button) when the button is the form's own submit button, else form.requestSubmit(). */
export const REQUEST_SUBMIT_EXPR =
  `(()=>{const f=${FORM};if(!f||typeof f.requestSubmit!=='function')return false;const b=${BUTTON};` +
  `try{if(b&&b.type==='submit'&&b.form===f)f.requestSubmit(b);else f.requestSubmit()}catch(e){return false}return true})()`;

export function submitFallbackMs(env: Record<string, string | undefined> = process.env): number {
  const raw = env.APINJ_SUBMIT_FALLBACK_MS;
  if (raw === undefined || raw === "") return SUBMIT_FALLBACK_DEFAULT_MS;
  const n = Number(raw);
  return Number.isFinite(n) && n >= 0 ? Math.min(Math.floor(n), 15_000) : SUBMIT_FALLBACK_DEFAULT_MS;
}

export type SubmitResult = { submitted: boolean; submitVia?: "click" | "requestSubmit" };

const evalValue = async <T>(send: Send, expression: string): Promise<T | undefined> => {
  const r = await send<{ result: { value?: T } }>("Runtime.evaluate", { expression, returnByValue: true });
  return r?.result?.value;
};

/**
 * The caller has already run `guard()` for the click. The fallback re-asserts it
 * before requestSubmit, so it can never fire on a document that replaced the one
 * the human approved; a guard failure there means the page moved, i.e. the click
 * worked.
 */
export async function submitWithFallback(
  send: Send,
  guard: Guard,
  sleep: (ms: number) => Promise<void>,
  waitMs: number,
): Promise<SubmitResult> {
  const href = await evalValue<string | null>(send, SUBMIT_CLICK_EXPR);
  if (typeof href !== "string") return { submitted: false };
  if (waitMs <= 0) return { submitted: true, submitVia: "click" };

  const stuck = submitStuckExpr(href);
  let waited = 0;
  for (;;) {
    const step = Math.min(SUBMIT_POLL_MS, waitMs - waited);
    await sleep(step);
    waited += step;
    let still: boolean | undefined;
    try { still = await evalValue<boolean>(send, stuck); } catch { return { submitted: true, submitVia: "click" }; }
    if (still !== true) return { submitted: true, submitVia: "click" };
    if (waited >= waitMs) break;
  }

  try { await guard(); }
  catch (e) { if (e instanceof GateAbort) return { submitted: true, submitVia: "click" }; throw e; }
  const ok = await evalValue<boolean>(send, REQUEST_SUBMIT_EXPR);
  return ok === true ? { submitted: true, submitVia: "requestSubmit" } : { submitted: true, submitVia: "click" };
}
