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

// Issue #13: the password box may live inside an OPEN shadow root, where
// `document.querySelector` cannot see it and `input.form` is null (form
// association does not cross a shadow boundary). So:
//  - PW: the light-DOM password box as before; only when there is none, the
//    first password box found walking open shadow roots.
//  - FORM: `p.form` as before; for a shadow-root box, the nearest <form> among
//    its composed ancestors (parentNode, then a shadow root's host).
//  - BUTTON: the form's button as before (and, failing that, a submit button
//    inside the form's own components, a sign-in-labelled one first so a
//    show-password toggle that is itself a submit button never wins); for a
//    shadow-root box with no form, the nearest root outward from the box that
//    holds a labelled submit button, then any submit button, then a plain button
//    in the box's own component roots, then a labelled button (never a bare first
//    button on the page). A light-DOM box with no form still finds nothing.
// Every step that holds a name is a `const` inside one inline IIFE, never a
// page global, so the page cannot redefine the lookup (same rule as PIERCE_FN).
const DEEP_FIND =
  `const dqa=(r,s,ok)=>{const q=[r];for(let i=0;i<q.length;i++){let all=[];try{all=[...q[i].querySelectorAll('*')]}catch(_){}` +
  `let hs=[];try{hs=[...q[i].querySelectorAll(s)]}catch(_){}for(const h of hs)if(!ok||ok(h))return h;` +
  `for(const e of all)if(e.shadowRoot)q.push(e.shadowRoot)}return null};` +
  `const dq=(r,s)=>dqa(r,s,null);` +
  `const lbl=(e)=>/^\\s*(sign\\s*in|log\\s*in|login|continue|next|submit|verify)\\b/i.test(String(e.getAttribute&&e.getAttribute('aria-label')||e.textContent||e.value||''));`;
const PW =
  `const p=document.querySelector('input[type=password]')||dq(document,'input[type=password]');` +
  `const sh=!!(p&&p.getRootNode&&p.getRootNode()!==document);`;
const FORM_OF =
  `let f=p?p.form:null;if(p&&!f&&sh){let n=p;while(n){if(n.tagName==='FORM'){f=n;break}n=n.parentNode||n.host||null}}`;
const SUBMIT_SEL = `'[type=submit],button[type=submit],button'`;
const BUTTON_OF =
  `let b=null;if(f){b=f.querySelector(${SUBMIT_SEL});if(!b&&sh)b=dqa(f,'button[type=submit],input[type=submit]',lbl)||dq(f,'button[type=submit],input[type=submit]')||dqa(f,'button,[role=button]',lbl)}` +
  `else if(sh){let r=p.getRootNode();const rs=[];while(r){rs.push(r);r=r.host?r.host.getRootNode():null}` +
  `for(const x of rs){b=dqa(x,'button[type=submit],input[type=submit]',lbl);if(b)break}`+
  `if(!b)for(const x of rs){b=dq(x,'button[type=submit],input[type=submit]');if(b)break}` +
  `if(!b)for(const x of rs){if(x===document)break;b=dq(x,'button');if(b)break}` +
  `if(!b)for(const x of rs){b=dqa(x,'button,[role=button]',lbl);if(b)break}}`;
const LOOKUP = DEEP_FIND + PW + FORM_OF + BUTTON_OF;

/**
 * Before the click, take focus off the field that was just typed into, as a
 * human's click on the button does. `Input.insertText` fires `input` but not
 * `change`; the UA fires `change` (trusted) only when an edited field loses
 * focus, and a scripted `.click()` moves no focus. Components that commit their
 * value on `change`/`blur` (common for shadow-DOM form fields) otherwise submit
 * an empty model and the page spins with no request.
 */
const BLUR_ACTIVE =
  `try{let a=document.activeElement;while(a&&a.shadowRoot&&a.shadowRoot.activeElement)a=a.shadowRoot.activeElement;` +
  `if(a&&a!==document.body&&typeof a.blur==='function'&&(a.tagName==='INPUT'||a.tagName==='TEXTAREA'))a.blur()}catch(_){}`;

/** Clicks the password form's submit button; returns the page URL at click time, or null when there is no form/button. */
export const SUBMIT_CLICK_EXPR =
  `(()=>{${LOOKUP}if(!b)return null;const h=location.href;${BLUR_ACTIVE}b.click();return h})()`;

/**
 * Scrolls the password form's submit button into view and returns its centre in
 * viewport CSS pixels, or null when there is no button, it has no size, or the
 * element at that point is not the button or one of its children. The hit test
 * descends through open shadow roots (`document.elementFromPoint` reports only
 * the outermost host), and accepts a hit anywhere on that chain.
 */
export const SUBMIT_POINT_EXPR =
  `(()=>{${LOOKUP}if(!b)return null;` +
  `b.scrollIntoView({block:'center',inline:'center'});const r=b.getBoundingClientRect();` +
  `if(!(r.width>0&&r.height>0))return null;const x=r.left+r.width/2,y=r.top+r.height/2;` +
  `let t=document.elementFromPoint(x,y);const hit=(e)=>!!e&&(e===b||b.contains(e));let ok=hit(t);` +
  `while(!ok&&t&&t.shadowRoot){const u=t.shadowRoot.elementFromPoint(x,y);if(!u||u===t)break;t=u;ok=hit(t)}` +
  `if(!ok)return null;return {x,y}})()`;

/** True while the click has visibly changed nothing: same URL, password field still there and still filled. */
export function submitStuckExpr(href: string): string {
  return `(()=>{if(location.href!==${JSON.stringify(href)})return false;${DEEP_FIND}${PW}` +
    `return !!(p&&(p.form||sh)&&p.isConnected&&p.value)})()`;
}

/** form.requestSubmit(button) when the button is the form's own submit button, else form.requestSubmit(). */
export const REQUEST_SUBMIT_EXPR =
  `(()=>{${LOOKUP}if(!f||typeof f.requestSubmit!=='function')return false;` +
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
