// Submitting a filled login form, and saying honestly what happened.
//
// 1. PICK the sign-in button. The page reports the candidates (facts only) and
//    `chooseSubmit` picks in Node. A show/hide-password toggle is never picked;
//    when nothing is clearly the sign-in button, nothing is clicked (issue #16).
// 2. CLICK it, then WATCH the page for up to `waitMs`. "Moved on" = another URL,
//    or the password box is gone, hidden or empty (a single-page app signs in
//    without a navigation). The box is followed by the stamp it was filled
//    through, never by `type=password`: a toggle changes the type.
// 3. Only when the click visibly did NOTHING, try a trusted mouse click, then
//    `form.requestSubmit()`. Some pages act only on `event.isTrusted` (issue
//    #11); some ignore a scripted click on the button but accept the submit.
//    "Same URL, box still filled" is also what a slow or rejected sign-in looks
//    like, and a repeat can lock the account. So the network is watched from
//    before the click, and once a request has gone out, or the button went busy,
//    no further step runs.
// 4. If the password box ends up readable, set it back to type=password.

import type { CdpError, Send } from "./cdp.ts";
import { GateAbort, type FillResult, type Guard } from "./gated.ts";
import { PIERCE_FN, VISIBLE_FN } from "./inject.ts";

/** Default wait after each step (ms). `APINJ_SUBMIT_FALLBACK_MS` overrides; 0 disables the second steps, not the check. */
export const SUBMIT_FALLBACK_DEFAULT_MS = 3_000;
const SUBMIT_POLL_MS = 250;
const SUBMIT_ATTR = "data-apinj-submit";

// ── Picking the button ───────────────────────────────────────────────────────

/** One button the page reports. Facts only; the choice is `chooseSubmit`'s. */
export interface SubmitCandidate {
  /** Search scope, nearest first. With a form: 0 = its light DOM, 1 = its components' open roots. Without: 0.. = roots outward from the box. */
  scope: number;
  /** A <button> or <input type=submit|image>, not a [role=button] element. */
  native: boolean;
  /** Its effective type is submit. A <button> with no type attribute is one too, and toggles are often exactly that. */
  submits: boolean;
  /** Accessible name candidates, best first: aria-label, labelledby text, text, value, alt, title. */
  names: string[];
  /** id, class and data-testid, for names like "password-toggle". */
  hints: string;
  /** aria-controls points at the password box. */
  controlsPassword: boolean;
  /** Has aria-pressed or aria-checked, or is a switch: a two-state control. */
  twoState: boolean;
  /** Sits in the password box's own wrapper (the widest ancestor with no other field in it). */
  inField: boolean;
  /** Sits in the top-level document, not inside a component. */
  inDocument: boolean;
}

const SIGN_IN_RE = /^\s*(sign\W?\s*(in|on)|log\W?\s*(in|on)|continue|next|submit|verify)\b/i;
/** "Sign in with <another provider>" is a different way in, not this form's button. */
const OTHER_WAY_RE = /\b(with|using|via)\s+(?!(your\s+|an?\s+)?(e-?mail|password)\b)/i;
/** Buttons that sit on sign-in forms and are never the sign-in. */
const NOT_SIGN_IN_RE = /\b(forgot|forgotten|reset|recover|cancel|back|clear|close|help|register|sign\W?\s*up|create|resend|guest)\b/i;
const TOGGLE_NAME_RE = new RegExp(
  "^\\s*(show|hide|reveal|view|unmask|mask)\\s*$" +
  "|\\b(show|hide|reveal|view|see|display|unmask|mask|toggle)\\b.*\\b(pass\\w*|pwd|pin|characters|visibility)\\b" +
  "|\\b(password|passcode)\\b.*\\b(visib\\w*|hidden|shown|toggle)\\b" +
  "|^\\s*visibility(_off)?\\s*$", "i");
const TOGGLE_HINT_RE = /(toggle|show|hide|reveal|unmask|visib|eye)[\w-]*(pass|pwd)|(pass|pwd)[\w-]*(toggle|show|hide|reveal|unmask|visib|eye)/i;

const nameOf = (c: SubmitCandidate) => c.names[0] ?? "";
const isSomethingElse = (c: SubmitCandidate) => OTHER_WAY_RE.test(nameOf(c)) || NOT_SIGN_IN_RE.test(nameOf(c));
const saysSignIn = (c: SubmitCandidate) => SIGN_IN_RE.test(nameOf(c));

/** A control that shows or hides the password, or one that cannot be told apart from it. */
export function isPasswordToggle(c: SubmitCandidate): boolean {
  if (SIGN_IN_RE.test(c.names[0] ?? "")) return false;
  if (c.names.some((n) => TOGGLE_NAME_RE.test(n)) || TOGGLE_HINT_RE.test(c.hints)) return true;
  if (c.controlsPassword || c.twoState) return true;
  // No words to go by. In the field's wrapper, position decides: a nameless or a
  // type=button control there is a toggle. A NAMED submit button there may be the
  // real one (a password-only step), so it stays, ranked last.
  if (c.inField) return !c.names.length || !c.submits;
  return !c.names.length && !c.submits;
}

/** Index of the sign-in button, or null when none is clearly it. */
export function chooseSubmit(all: SubmitCandidate[], hasForm: boolean): number | null {
  const ok = all.map((c, i) => ({ c, i })).filter(({ c }) => !isPasswordToggle(c) && !isSomethingElse(c));
  const pick = (cs: typeof ok): number | null => {
    const submits = cs.filter(({ c }) => c.native && c.submits);
    const hit = submits.find(({ c }) => saysSignIn(c))
      ?? cs.find(({ c }) => saysSignIn(c))
      ?? submits.find(({ c }) => !c.inField)
      ?? submits[0];
    if (hit) return hit.i;
    // A plain button with some other name: only when it is the sole one left, and
    // never a bare button out on the page.
    const plain = cs.filter(({ c }) => c.native && (hasForm ? c.scope === 0 : !c.inDocument));
    return plain.length === 1 ? plain[0].i : null;
  };
  // With a form, its own light DOM settles it when it can.
  return hasForm ? pick(ok.filter(({ c }) => c.scope === 0)) ?? pick(ok.filter(({ c }) => c.scope > 0)) : pick(ok);
}

// ── Page-world expressions ───────────────────────────────────────────────────
// Every helper is a `const` inside one inline IIFE, never a page global, so the
// page cannot redefine the lookup (same rule as PIERCE_FN).

const DEEP_FIND =
  `const dqa=(r,s)=>{const q=[r],out=[];for(let i=0;i<q.length;i++){let all=[];try{out.push(...q[i].querySelectorAll(s));all=[...q[i].querySelectorAll('*')]}catch(_){}` +
  `for(const e of all)if(e.shadowRoot)q.push(e.shadowRoot)}return out};`;
const up = `const up=(n)=>n.parentNode||n.host||null;`;
/** The filled password box: by its stamp; if the page re-rendered it away, a visible password box. */
const boxOf = (passSel: string) =>
  `${DEEP_FIND}${up}const vis=${VISIBLE_FN};` +
  `const p=${PIERCE_FN}(${JSON.stringify(passSel)})||dqa(document,'input[type=password]').find(vis)||null;`;
/** Its form. `input.form` does not cross a shadow boundary, so a box in an open root climbs its composed ancestors (issue #13). */
const FORM_OF =
  `const sh=!!(p&&p.getRootNode()!==document);let f=p?p.form:null;` +
  `if(p&&!f&&sh)for(let n=p;n;n=up(n))if(n.tagName==='FORM'){f=n;break}`;
const BUTTON_SEL = `'button,input[type=submit],input[type=image],[role=button]'`;
const buttonOf = (token: string) => `const b=dqa(document,'[${SUBMIT_ATTR}="${token}"]')[0]||null;`;

/** Stamps and describes every button that could submit the password box's form. A light-DOM box with no form has none. */
export function submitProbeExpr(passSel: string, token: string): string {
  return `(()=>{${boxOf(passSel)}if(!p)return null;${FORM_OF}` +
    `const groups=[];if(f){const own=[...f.querySelectorAll(${BUTTON_SEL})];` +
    `try{for(const e of f.elements)if(!f.contains(e)&&e.matches(${BUTTON_SEL}))own.push(e)}catch(_){}` +
    `groups.push(own,dqa(f,${BUTTON_SEL}))}` +
    `else if(sh){for(let r=p.getRootNode();r;r=r.host?r.host.getRootNode():null)groups.push(dqa(r,${BUTTON_SEL}))}` +
    // The box's own wrapper: climb while no other field is inside, never past the form or the component.
    `let w=p;for(let n=p.parentNode;n&&n!==f&&n!==document&&n!==document.body;n=n.parentNode){` +
    `if([...n.querySelectorAll('input:not([type=hidden]):not([type=submit]):not([type=image]),select,textarea')].some(e=>e!==p))break;w=n}` +
    `const inW=(e)=>{if(w===p)return false;for(let n=e;n;n=up(n))if(n===w)return true;return false};` +
    `const t=(s)=>String(s||'').replace(/\\s+/g,' ').trim().slice(0,80);` +
    `const seen=new Set(),out=[];groups.forEach((g,scope)=>{for(const e of g){if(seen.has(e))continue;seen.add(e);` +
    `const a=(k)=>e.getAttribute(k)||'';const by=(k)=>a(k).split(/\\s+/).filter(Boolean);const root=e.getRootNode();` +
    `const native=e.tagName==='BUTTON'||e.tagName==='INPUT';const img=e.querySelector('img[alt]');` +
    `e.setAttribute('${SUBMIT_ATTR}',${JSON.stringify(token)}+'-'+out.length);` +
    `out.push({scope,native,submits:native&&(e.type==='submit'||e.type==='image'),` +
    `names:[a('aria-label'),by('aria-labelledby').map(i=>{const x=root.getElementById&&root.getElementById(i);return x?x.textContent:''}).join(' '),` +
    `e.textContent,e.tagName==='INPUT'?e.value:'',e.alt,img&&img.getAttribute('alt'),a('title')].map(t).filter(Boolean),` +
    `hints:t(a('id')+' '+a('class')+' '+a('data-testid')),controlsPassword:!!p.id&&by('aria-controls').includes(p.id),` +
    `twoState:e.hasAttribute('aria-pressed')||e.hasAttribute('aria-checked')||a('role')==='switch',` +
    `inField:inW(e),inDocument:root===document})}});return {href:location.href,hasForm:!!f,buttons:out}})()`;
}

/**
 * Before the click, take focus off the field that was just typed into, as a
 * human's click on the button does. The insert fires `input` but not
 * `change`; the UA fires `change` (trusted) only when an edited field loses
 * focus, and a scripted `.click()` moves no focus. Components that commit their
 * value on `change`/`blur` (common for shadow-DOM form fields) otherwise submit
 * an empty model and the page spins with no request.
 */
const BLUR_ACTIVE =
  `try{let a=document.activeElement;while(a&&a.shadowRoot&&a.shadowRoot.activeElement)a=a.shadowRoot.activeElement;` +
  `if(a&&a!==document.body&&typeof a.blur==='function'&&(a.tagName==='INPUT'||a.tagName==='TEXTAREA'))a.blur()}catch(_){}`;
const LABEL_OF_B = `String(b.textContent||b.value||'').trim().slice(0,80)`;

/** Clicks the picked button; returns its text just before, or null when it is gone or the page is at another URL. */
export function submitClickExpr(token: string, href: string): string {
  return `(()=>{${DEEP_FIND}${buttonOf(token)}if(!b||location.href!==${JSON.stringify(href)})return null;` +
    `${BLUR_ACTIVE}const l=${LABEL_OF_B};b.click();return l})()`;
}

/** Elements that show another document: a mouse click on one lands in that document. */
const SHOWS_DOCUMENT = /^(IFRAME|FRAME|OBJECT|EMBED|FENCEDFRAME)$/;

/**
 * Scrolls the picked button into view and returns its centre in viewport CSS
 * pixels, or null when it is gone, has no size, or the element at that point is
 * not the button or one of its children, or shows another document. The hit test
 * descends through open shadow roots (`document.elementFromPoint` reports only
 * the outermost host). Run it with `topPoint`, never in the page's own world.
 */
export function submitPointExpr(token: string): string {
  return `(()=>{${DEEP_FIND}${buttonOf(token)}if(!b)return null;` +
    `b.scrollIntoView({block:'center',inline:'center'});const r=b.getBoundingClientRect();` +
    `if(!(r.width>0&&r.height>0))return null;const x=r.left+r.width/2,y=r.top+r.height/2;` +
    `let t=document.elementFromPoint(x,y);const hit=(e)=>!!e&&(e===b||b.contains(e));let ok=hit(t);` +
    `while(!ok&&t&&t.shadowRoot){const u=t.shadowRoot.elementFromPoint(x,y);if(!u||u===t)break;t=u;ok=hit(t)}` +
    `if(!ok)return null;` +
    // Down to what is really there: a click on an element that shows another document goes to that document.
    `while(t.shadowRoot){const u=t.shadowRoot.elementFromPoint(x,y);if(!u||u===t)break;t=u}` +
    `if(${SHOWS_DOCUMENT}.test(String(t.tagName).toUpperCase()))return null;` +
    `return {x,y}})()`;
}

/**
 * `submitPointExpr` for the top document, in a world of its own: there the
 * browser's own hit test and measurements answer, whatever the page's scripts
 * did to theirs. Null, so no mouse click, when that world cannot be made.
 */
async function topPoint(send: Send, token: string): Promise<{ x: number; y: number } | null> {
  try {
    const frameId = (await send<{ frameTree?: { frame?: { id?: string } } }>("Page.getFrameTree"))?.frameTree?.frame?.id;
    if (!frameId) return null;
    const contextId = (await send<{ executionContextId?: number }>("Page.createIsolatedWorld", { frameId, worldName: "apinj" }))?.executionContextId;
    if (typeof contextId !== "number") return null;
    const r = await send<{ result?: { value?: { x: number; y: number } | null } }>("Runtime.evaluate", { expression: submitPointExpr(token), returnByValue: true, contextId });
    return r?.result?.value ?? null;
  } catch { return null; }
}

/**
 * The same for a button inside a frame. The mouse works in the tab's viewport,
 * so the browser is asked where the button is drawn (every frame's place and
 * transform included) and then what is drawn there. Null unless that is the
 * button or something in it: covered, scrolled out of reach, or not provable.
 */
interface DrawnNode { backendNodeId: number; nodeName?: string; children?: DrawnNode[]; shadowRoots?: DrawnNode[]; pseudoElements?: DrawnNode[] }

async function framePoint(send: Send, token: string): Promise<{ x: number; y: number } | null> {
  try {
    const o = await send<{ result?: { objectId?: string } }>("Runtime.evaluate", {
      expression: `(()=>{${DEEP_FIND}${buttonOf(token)}if(!b)return null;b.scrollIntoView({block:'center',inline:'center'});return b})()`,
    });
    const objectId = o?.result?.objectId;
    if (!objectId) return null;
    const q = (await send<{ quads?: number[][] }>("DOM.getContentQuads", { objectId }))?.quads?.[0];
    const v = (await send<{ cssVisualViewport?: { pageX: number; pageY: number } }>("Page.getLayoutMetrics"))?.cssVisualViewport;
    if (!q || q.length !== 8 || !v) return null;
    const x = Math.round((q[0] + q[2] + q[4] + q[6]) / 4), y = Math.round((q[1] + q[3] + q[5] + q[7]) / 4);
    await send("DOM.getDocument", { depth: 0 });
    // This one takes page coordinates, not viewport ones.
    const hit = await send<{ backendNodeId?: number }>("DOM.getNodeForLocation", { x: Math.round(x + v.pageX), y: Math.round(y + v.pageY) });
    const own = await send<{ node?: DrawnNode }>("DOM.describeNode", { objectId, depth: -1, pierce: true });
    const holds = (n: DrawnNode | undefined): boolean =>
      !!n && (n.backendNodeId === hit?.backendNodeId ? !SHOWS_DOCUMENT.test(String(n.nodeName).toUpperCase()) : [...(n.children ?? []), ...(n.shadowRoots ?? []), ...(n.pseudoElements ?? [])].some(holds));
    return hit?.backendNodeId !== undefined && holds(own?.node) ? { x, y } : null;
  } catch { return null; }
}

/**
 * What the page looks like after a step: "moved" = another URL, or the password
 * box is gone, hidden or empty. "busy" = still there, but the button is gone,
 * disabled, marked busy or renamed ("Signing in..."), so the step was taken.
 * "idle" = nothing visible happened. Reads whether the box is filled, never the value.
 */
export function submitStateExpr(passSel: string, token: string, href: string, label: string): string {
  return `(()=>{if(location.href!==${JSON.stringify(href)})return 'moved';${boxOf(passSel)}` +
    `if(!p||!p.isConnected||!p.value||!vis(p))return 'moved';${buttonOf(token)}` +
    `if(!b||b.disabled||b.getAttribute('aria-disabled')==='true'||b.getAttribute('aria-busy')==='true'||${LABEL_OF_B}!==${JSON.stringify(label)})return 'busy';` +
    `return 'idle'})()`;
}

/**
 * form.requestSubmit(button) when the button is the form's own submit button,
 * else form.requestSubmit(). A form that signs in from its button's click may
 * have no submit handler, and the browser's own GET would then put the password
 * in the URL: a GET no handler took over is cancelled, and the answer is false.
 */
export function requestSubmitExpr(passSel: string, token: string): string {
  return `(()=>{${boxOf(passSel)}${FORM_OF}${buttonOf(token)}if(!b||!f||typeof f.requestSubmit!=='function')return false;` +
    `const own=b.type==='submit'&&b.form===f;const m=String((own&&b.getAttribute('formmethod'))||f.getAttribute('method')||'get').toLowerCase();` +
    // Last in line (window, or the form's own root: submit events do not leave a shadow root).
    `const root=f.getRootNode();const last=root===document?window:root;let ok=true;` +
    `const stop=(e)=>{if(!e.defaultPrevented&&m!=='post'&&m!=='dialog'){e.preventDefault();ok=false}};last.addEventListener('submit',stop);` +
    `try{if(own)f.requestSubmit(b);else f.requestSubmit()}catch(e){ok=false}finally{last.removeEventListener('submit',stop)}return ok})()`;
}

/** Sets the stamped box back to type=password if it is readable. True when it had to; false when it was masked, empty or gone. */
export function remaskExpr(passSel: string): string {
  return `(()=>{const p=${PIERCE_FN}(${JSON.stringify(passSel)});if(!p||p.tagName!=='INPUT'||!p.value||p.type==='password')return false;` +
    `p.type='password';return true})()`;
}

// ── Has a sign-in gone out? ──────────────────────────────────────────────────

const QUIET_TYPES = new Set(["Ping", "CSPViolationReport", "Preflight"]);
const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

/**
 * Watches this tab's requests from before the click. `sent()` is true once
 * something that could be the sign-in has gone out: a page load, a request that
 * is not a GET, a GET the page is still waiting on, or a WebSocket frame. It
 * leans towards true: a false "sent" only costs the second step, a false
 * "nothing sent" can lock an account. Beacons are ignored.
 *
 * `maxPostDataSize: 0` keeps request bodies (they hold the password) out of the
 * events, and only the method, type and id are read. With no event stream
 * nothing can be ruled out, so `sent()` is always true.
 */
async function watchRequests(send: Send): Promise<{ sent: () => boolean; stop: () => Promise<void> }> {
  if (!send.on) return { sent: () => true, stop: async () => {} };
  let sent = false;
  const waiting = new Set<string>();
  const off = send.on((method, p) => {
    if (method === "Network.webSocketFrameSent") sent = true;
    else if (method === "Network.loadingFinished" || method === "Network.loadingFailed") waiting.delete(p.requestId);
    else if (method === "Network.requestWillBeSent" && !QUIET_TYPES.has(p.type)) {
      if (p.type === "Document" || !SAFE_METHODS.has(String(p.request?.method).toUpperCase())) sent = true;
      else if (p.type === "XHR" || p.type === "Fetch") waiting.add(p.requestId);
    }
  });
  try { await send("Network.enable", { maxPostDataSize: 0 }); }
  catch { off(); return { sent: () => true, stop: async () => {} }; }
  return {
    sent: () => sent || waiting.size > 0,
    stop: async () => { off(); await send("Network.disable").catch(() => {}); },
  };
}

// ── The steps ────────────────────────────────────────────────────────────────

export function submitFallbackMs(env: Record<string, string | undefined> = process.env): number {
  const raw = env.APINJ_SUBMIT_FALLBACK_MS;
  if (raw === undefined || raw === "") return SUBMIT_FALLBACK_DEFAULT_MS;
  const n = Number(raw);
  return Number.isFinite(n) && n >= 0 ? Math.min(Math.floor(n), 15_000) : SUBMIT_FALLBACK_DEFAULT_MS;
}

export type SubmitVia = "click" | "trustedClick" | "requestSubmit";
export type SubmitResult = Pick<FillResult, "submitted" | "submitVia" | "reason" | "hint" | "passwordRemasked" | "passwordVisible"> & { submitted: boolean };

export const SUBMIT_HINTS = {
  no_submit_button: "Nothing was clicked: no button on the form is clearly the sign-in button. Click it yourself.",
  submit_no_effect: "The sign-in button was clicked but the page sent nothing and did not change. Click it yourself.",
  submit_unconfirmed: "A sign-in may already have gone out, but the form is still there. Look at the page before trying again: a repeat can lock the account.",
} as const;

const evalValue = async <T>(send: Send, expression: string): Promise<T | undefined> => {
  const r = await send<{ result: { value?: T } }>("Runtime.evaluate", { expression, returnByValue: true });
  return r?.result?.value;
};

type PageState = "moved" | "busy" | "idle" | "unknown";

/**
 * Polls until the page moves on or `waitMs` runs out. A destroyed page context
 * means it moved; a page that stopped answering (an open alert) is "unknown",
 * never a success.
 */
async function watchPage(send: Send, stateExpr: string, sleep: (ms: number) => Promise<void>, waitMs: number): Promise<PageState> {
  let busy = false;
  for (let waited = 0; ;) {
    const step = Math.min(SUBMIT_POLL_MS, waitMs - waited);
    await sleep(step);
    waited += step;
    let s: PageState | undefined;
    try { s = await evalValue<PageState>(send, stateExpr); }
    catch (e) { return (e as CdpError)?.code === "cdp_error" ? "moved" : "unknown"; }
    if (s === "moved") return "moved";
    if (s !== "idle") busy = true;
    if (waited >= waitMs) return busy ? "busy" : "idle";
  }
}

/**
 * The caller has already run `guard()` for the click. The stamp token is random
 * per call, so a document that replaced the approved one cannot hold a button
 * carrying it. Each later step re-asserts the guard first; a guard that fails
 * because the page navigated means the step before worked.
 *
 * Worst case is four waits of `waitMs`: one per step, plus one for an answer once something went out.
 */
export async function submitLogin(
  send: Send, guard: Guard, sleep: (ms: number) => Promise<void>, waitMs: number, passSel: string,
): Promise<SubmitResult> {
  const token = `s${crypto.randomUUID()}`;
  const probe = await evalValue<{ href: string; hasForm: boolean; buttons: SubmitCandidate[] } | null>(send, submitProbeExpr(passSel, token));
  const i = probe ? chooseSubmit(probe.buttons, probe.hasForm) : null;
  if (!probe || i === null) return { submitted: false, reason: "no_submit_button", hint: SUBMIT_HINTS.no_submit_button };

  const stamp = `${token}-${i}`;
  const net = await watchRequests(send);
  let remasked = false;
  /** Never leave the box readable while waiting or on return. */
  const remask = async () => {
    try { if (await evalValue<boolean>(send, remaskExpr(passSel)) === true) { remasked = true; return true; } } catch { /* the page is gone */ }
    return false;
  };
  const finish = async (r: SubmitResult): Promise<SubmitResult> => {
    // The second pass proves the first one held: a page may set it straight back.
    const visible = (await remask()) && (await remask());
    return { ...r, ...(visible ? { passwordVisible: true } : remasked ? { passwordRemasked: true } : {}) };
  };
  const not = (reason: "submit_no_effect" | "submit_unconfirmed", submitVia: SubmitVia) =>
    finish({ submitted: false, submitVia, reason, hint: SUBMIT_HINTS[reason] });

  try {
    const label = await evalValue<string | null>(send, submitClickExpr(stamp, probe.href));
    if (typeof label !== "string") return await finish({ submitted: false, reason: "no_submit_button", hint: SUBMIT_HINTS.no_submit_button });
    const stateExpr = submitStateExpr(passSel, stamp, probe.href, label);
    const wait = waitMs > 0 ? waitMs : SUBMIT_FALLBACK_DEFAULT_MS;

    /** Watch after a step. Returns the final answer, or null when the step did nothing and another may run. */
    const settle = async (via: SubmitVia, last: boolean): Promise<SubmitResult | null> => {
      let s = await watchPage(send, stateExpr, sleep, wait);
      if (s !== "moved") await remask();
      // Sent, or the button went busy: give the answer one more wait, and nothing else.
      if (s === "busy" || (s === "idle" && net.sent())) {
        s = await watchPage(send, stateExpr, sleep, wait);
        if (s !== "moved") return not("submit_unconfirmed", via);
      }
      if (s === "moved") return finish({ submitted: true, submitVia: via });
      if (s === "unknown") return not("submit_unconfirmed", via);
      if (last) return not("submit_no_effect", via);
      try { await guard(); }
      catch (e) {
        if (!(e instanceof GateAbort)) throw e;
        return e.reason === "navigated_during_consent" || e.reason === "frame_changed" ? finish({ submitted: true, submitVia: via }) : not("submit_unconfirmed", via);
      }
      // The guard was a round-trip: a request may have gone out during it.
      return net.sent() ? not("submit_unconfirmed", via) : null;
    };

    let done = await settle("click", waitMs <= 0);
    if (done) return done;
    let via: SubmitVia = "click";

    // 2. A trusted mouse click at the button's centre (issue #11).
    const pt = send.frameOrigin !== undefined
      ? await framePoint(send, stamp)
      : await topPoint(send, stamp);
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
      via = "trustedClick";
      done = await settle(via, false);
      if (done) return done;
    }

    // 3. form.requestSubmit(button), once.
    if (await evalValue<boolean>(send, requestSubmitExpr(passSel, stamp)) !== true) return await not("submit_no_effect", via);
    return (await settle("requestSubmit", true))!;
  } finally { await net.stop(); }
}
