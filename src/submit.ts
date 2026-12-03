// Submitting a filled login form: a scripted click, then a trusted mouse click,
// then form.requestSubmit(), each only when the step before visibly did nothing.
//
// Some sign-in pages (seen on an Okta tenant) ignore a scripted `.click()` on
// their submit/verify button: the field stays filled, no error shows, nothing
// navigates. `form.requestSubmit(button)` runs the same validation and submit
// event a real click would, and those pages accept it. So: click, then watch the
// page for up to `waitMs`; if it is still the same URL with the password field
// present and filled, fall back.
//
// Other pages (issue #11) act only on a click whose event.isTrusted is true, or
// wire sign-in to a button that is not a form submit button, so neither a
// scripted click nor requestSubmit signs in. A CDP Input.dispatchMouseEvent
// click is trusted. It is sent at the button's centre, and only when the
// element at that point IS the button (or inside it): a covering overlay is
// never clicked. Then, if the page is still stuck, requestSubmit as before.

import type { Send } from "./cdp.ts";
import { GateAbort, type Guard } from "./gated.ts";

/** Default wait before the requestSubmit fallback (ms). `APINJ_SUBMIT_FALLBACK_MS` overrides; 0 disables. */
export const SUBMIT_FALLBACK_DEFAULT_MS = 3_000;
const SUBMIT_POLL_MS = 500;

const FORM = `document.querySelector('input[type=password]')?.form`;
const BUTTON = `f.querySelector('[type=submit],button[type=submit],button')`;

/** Clicks the password form's submit button; returns the page URL at click time, or null when there is no form/button. */
export const SUBMIT_CLICK_EXPR =
  `(()=>{const f=${FORM};if(!f)return null;const b=${BUTTON};if(!b)return null;const h=location.href;b.click();return h})()`;

/**
 * Scrolls the password form's submit button into view and returns its centre in
 * viewport CSS pixels, or null when there is no button, it has no size, or the
 * element at that point is not the button or one of its children.
 */
export const SUBMIT_POINT_EXPR =
  `(()=>{const f=${FORM};if(!f)return null;const b=${BUTTON};if(!b)return null;` +
  `b.scrollIntoView({block:'center',inline:'center'});const r=b.getBoundingClientRect();` +
  `if(!(r.width>0&&r.height>0))return null;const x=r.left+r.width/2,y=r.top+r.height/2;` +
  `const t=document.elementFromPoint(x,y);if(!t||!(t===b||b.contains(t)))return null;return {x,y}})()`;

/** True while the click has visibly changed nothing: same URL, password field still there and still filled. */
export function submitStuckExpr(href: string): string {
  return `(()=>{if(location.href!==${JSON.stringify(href)})return false;` +
    `const p=document.querySelector('input[type=password]');return !!(p&&p.form&&p.isConnected&&p.value)})()`;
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

export type SubmitVia = "click" | "trustedClick" | "requestSubmit";
export type SubmitResult = { submitted: boolean; submitVia?: SubmitVia };

const evalValue = async <T>(send: Send, expression: string): Promise<T | undefined> => {
  const r = await send<{ result: { value?: T } }>("Runtime.evaluate", { expression, returnByValue: true });
  return r?.result?.value;
};

/**
 * Polls the stuck check for up to `waitMs`. True = still stuck when the wait ran
 * out; false = the page reacted (or could not be read, which means it moved).
 */
async function stillStuck(send: Send, stuck: string, sleep: (ms: number) => Promise<void>, waitMs: number): Promise<boolean> {
  let waited = 0;
  for (;;) {
    const step = Math.min(SUBMIT_POLL_MS, waitMs - waited);
    await sleep(step);
    waited += step;
    let still: boolean | undefined;
    try { still = await evalValue<boolean>(send, stuck); } catch { return false; }
    if (still !== true) return false;
    if (waited >= waitMs) return true;
  }
}

/** Runs the guard; false when the page moved under it (a GateAbort), so the earlier click worked. */
async function guardHolds(guard: Guard): Promise<boolean> {
  try { await guard(); return true; }
  catch (e) { if (e instanceof GateAbort) return false; throw e; }
}

/**
 * The caller has already run `guard()` for the click. Each fallback re-asserts it
 * first, so nothing can fire on a document that replaced the one the human
 * approved; a guard failure there means the page moved, i.e. the step before
 * worked. Worst case: two waits of `waitMs` (scripted click, trusted click).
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
  if (!(await stillStuck(send, stuck, sleep, waitMs))) return { submitted: true, submitVia: "click" };

  // 2. A trusted mouse click at the button's centre (issue #11).
  if (!(await guardHolds(guard))) return { submitted: true, submitVia: "click" };
  let last: SubmitVia = "click";
  const pt = await evalValue<{ x: number; y: number } | null>(send, SUBMIT_POINT_EXPR);
  if (pt && Number.isFinite(pt.x) && Number.isFinite(pt.y)) {
    const at = { x: pt.x, y: pt.y, button: "left" as const, clickCount: 1 };
    // A background tab (or a hidden window) drops CDP mouse input unless the
    // page is told it has focus: measured in Helium, the same click on the same
    // hidden tab is ignored without this and signs in with it. Turned off again
    // right after, so the tab's focus state is the page's own for the rest.
    await send("Emulation.setFocusEmulationEnabled", { enabled: true });
    try {
      await send("Input.dispatchMouseEvent", { type: "mouseMoved", x: pt.x, y: pt.y });
      await send("Input.dispatchMouseEvent", { type: "mousePressed", ...at });
      await send("Input.dispatchMouseEvent", { type: "mouseReleased", ...at });
    } finally {
      await send("Emulation.setFocusEmulationEnabled", { enabled: false }).catch(() => {});
    }
    last = "trustedClick";
    if (!(await stillStuck(send, stuck, sleep, waitMs))) return { submitted: true, submitVia: "trustedClick" };
    if (!(await guardHolds(guard))) return { submitted: true, submitVia: "trustedClick" };
  }

  // 3. form.requestSubmit(button), once.
  const ok = await evalValue<boolean>(send, REQUEST_SUBMIT_EXPR);
  return ok === true ? { submitted: true, submitVia: "requestSubmit" } : { submitted: true, submitVia: last };
}
