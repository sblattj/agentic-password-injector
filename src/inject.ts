import type { Send } from "./cdp.ts";
import { CdpError } from "./cdp.ts";
import { openSaveOfferQuieter } from "./saveOffer.ts";
import { buildFillRow, logFill, type FillKind } from "./fillLog.ts";

export interface InputInfo { sel: string; type: string; visible: boolean; idx: number; }

/**
 * A page-world expression fragment that decides whether `e` is a field a HUMAN
 * could actually be looking at and typing into.
 *
 * `offsetParent` is NOT a visibility test (I5). It is truthy for an `opacity:0`
 * input, a `clip-path`-ed input, a 0x0 input and an off-screen input, and it is
 * *falsy* for any `position:fixed` element. A decoy password input hidden with
 * `opacity:0` earlier in DOM order therefore counted as visible and won — a
 * credential-capture primitive for anyone with script on the matched origin.
 *
 * Real test: non-zero rendered box, not `visibility:hidden`/`display:none`, and
 * non-transparent. Guarded with `typeof` so the same string also evaluates under
 * a minimal test shim.
 */
const VISIBLE_FN =
  `(e=>{try{` +
  `const r=e.getBoundingClientRect?e.getBoundingClientRect():null;` +
  `if(r&&(r.width<=0||r.height<=0))return false;` +
  `if(!r&&!e.offsetParent)return false;` +
  `if(typeof getComputedStyle==='function'){const s=getComputedStyle(e);` +
  `if(s.visibility==='hidden'||s.visibility==='collapse'||s.display==='none')return false;` +
  `if(Number(s.opacity)<=0)return false;}` +
  `return true}catch(_){return false}})`;

export { VISIBLE_FN };

/**
 * A page-world expression fragment: `PIERCE_FN(sel)` resolves `sel` the way a
 * human's click does, crossing OPEN shadow roots.
 *
 * `document.querySelector` stops at a shadow boundary, so for a field inside an
 * open shadow root it finds only the HOST — a custom element such as
 * `<atlas-input>`, Angular Material, Salesforce Lightning Web Components. Focus
 * then lands on the host and the tool can only refuse. So: try the light DOM,
 * then walk open shadow roots breadth-first; and if what we land on is a host
 * rather than a field, descend to the first `input`/`textarea` inside it.
 *
 * SECURITY: this is an INLINE expression, never a `window.__pierce` global.
 * Installing the resolver on the page hands the page the ability to redefine it
 * — a script on the matched origin that pre-defines `window.__pierce` chooses
 * which element every subsequent injection targets, which is exactly the field
 * control the caller is refused. The reference script did install a global; that
 * part is deliberately not ported.
 *
 * Closed shadow roots are not reachable and are not meant to be: `shadowRoot` is
 * null for them, the BFS skips them, and the caller gets a clean refusal rather
 * than a guess.
 */
const PIERCE_FN =
  `((sel)=>{` +
  `const deepen=(el)=>{if(!el)return null;` +
  `try{if(el.matches&&el.matches('input,textarea'))return el}catch(_){}` +
  `try{if(el.shadowRoot){const i=el.shadowRoot.querySelector('input,textarea');if(i)return i}}catch(_){}` +
  `return el};` +
  `try{const d=document.querySelector(sel);if(d)return deepen(d)}catch(_){return null}` +
  `const q=[document];` +
  `for(let i=0;i<q.length;i++){const r=q[i];` +
  `try{const h=r.querySelector&&r.querySelector(sel);if(h)return deepen(h)}catch(_){}` +
  `let all=[];try{all=r.querySelectorAll?[...r.querySelectorAll('*')]:[]}catch(_){}` +
  `for(const e of all)if(e.shadowRoot)q.push(e.shadowRoot)}` +
  `return null})`;

export { PIERCE_FN };

/**
 * Choose the login fields, refusing on ambiguity rather than guessing.
 *
 * Taking `vis.find(type === "password")` — the FIRST visible password input in
 * DOM order — is only safe if "visible" is honest and if there is exactly one
 * candidate. Both halves matter: the honest visibility test (above) removes the
 * hidden decoy, and this ambiguity refusal removes the case where two genuinely
 * visible password boxes exist and the tool would otherwise pick one at random
 * and report `filled:true`. Mirrors `chooseUsernameField`'s discipline.
 */
export function chooseFields(inputs: InputInfo[]): { user?: string; pass?: string; ambiguous?: boolean } {
  const vis = inputs.filter((i) => i.visible);
  const passes = vis.filter((i) => i.type === "password");
  if (passes.length > 1) return { ambiguous: true };
  const pass = passes[0];
  if (!pass) return {};
  const user = [...vis].reverse().find((i) => i.idx < pass.idx && (i.type === "email" || i.type === "text"));
  return user ? { user: user.sel, pass: pass.sel } : { pass: pass.sel };
}

async function resolveObjectId(send: Send, selector: string): Promise<string> {
  const r = await send<{ result: { objectId?: string } }>("Runtime.evaluate", {
    expression: `${PIERCE_FN}(${JSON.stringify(selector)})`,
    returnByValue: false,
  });
  if (!r.result.objectId) throw new CdpError("tab_unavailable", `no element for ${selector}`);
  return r.result.objectId;
}

/**
 * Returns TRUE only when the resolved element is the one that will receive the
 * next insert, i.e. it IS the deep active element and it can accept
 * the text. Boolean-only — it never reads `value`, so it is not a reveal path.
 *
 * DEEP `activeElement` (gotcha 3): with an open shadow root,
 * `document.activeElement` reports the HOST, not the focused inner input, so a
 * flat identity check against the pierced element is false whenever piercing
 * actually did something. Left flat, piercing and focus-verification are
 * mutually exclusive — every shadow-DOM field refuses with `focus_lost`, and the
 * tempting "fix" is to drop the check that makes injection safe at all. So walk
 * down through `shadowRoot.activeElement` and compare at the bottom.
 */
/** After the insert: did anything land? Returns a boolean only, never the value. */
const LANDED_CHECK = "function(){return typeof this.value==='string'&&this.value.length>0}";

const FOCUS_CHECK =
  "function(){let a=document.activeElement;" +
  "while(a&&a.shadowRoot&&a.shadowRoot.activeElement)a=a.shadowRoot.activeElement;" +
  "return a===this&&!this.readOnly&&!this.disabled}";

/**
 * Page-side half of the check, run in our own isolated world of the frame:
 * "ok", "frame" (not a frame we may type in) or "focus" (focus is elsewhere).
 * `el` null skips the focus part. Every read of a foreign parent throws, and a
 * throw is "frame".
 */
export const FRAME_STATE_FN =
  `((el,origin)=>{try{const vis=${VISIBLE_FN};` +
  `if(self.origin!==origin||location.origin!==origin||window===window.top)return 'frame';` +
  `let focus=true;if(el){if(!el.isConnected||el.ownerDocument!==document||!vis(el))return 'frame';` +
  `focus=el.getRootNode().activeElement===el&&!el.readOnly&&!el.disabled}` +
  `for(let w=window;w!==w.top;w=w.parent){const f=w.frameElement;` +
  `if(!f||!f.isConnected||f.hasAttribute('sandbox')||!vis(f))return 'frame';` +
  `if(w.parent.location.origin!==origin||w.parent.origin!==origin)return 'frame';` +
  // Focus inside a frame counts only while every parent's focus is on that frame.
  `if(el){for(let n=f;n;n=n.getRootNode().host)if(n.getRootNode().activeElement!==n)focus=false}}` +
  `return focus?'ok':'focus'}catch(_){return 'frame'}})`;

/**
 * Checks and types in one synchronous step, on the resolved element. `origin` is
 * the frame's bound origin, or null for the top document. Returns a status word,
 * never the value: "ok", "empty" (nothing landed), "frame", "focus",
 * the last two with " late" when the page had already been told the value.
 *
 * This can only reach the element it runs on. The browser sends no `beforeinput`
 * for it, so the step sends one first: a page that filters, or takes the text
 * over itself, still gets its say. That handler is page code, so the checks run
 * again after it.
 */
export const CHECKED_INSERT =
  `function(value,origin){const state=()=>origin===null?((${FOCUS_CHECK}).call(this)?'ok':'focus'):${FRAME_STATE_FN}(this,origin);` +
  `let s=state();if(s!=='ok')return s;` +
  `const go=this.dispatchEvent(new InputEvent('beforeinput',{bubbles:true,cancelable:true,composed:true,inputType:'insertText',data:value}));` +
  `if(go){s=state();if(s!=='ok')return s+' late';this.ownerDocument.execCommand('insertText',false,value)}` +
  `return value.length>0&&!(typeof this.value==='string'&&this.value.length>0)?'empty':'ok'}`;

/**
 * Scroll into view, focus, and EMPTY the field, in one round-trip.
 *
 * Clearing matters because the insert goes in at the caret rather than
 * replacing: a box that already holds text gets the secret CONCATENATED onto it,
 * and the tool reports `filled:true` over a value the site will reject — or, on
 * a segmented input being re-filled, over a value that is silently wrong. It is
 * done through the native `value` setter rather than `el.value = ''` so React's
 * tracked value is invalidated, then an `input` event lets the framework observe
 * the empty state; without that, a controlled component re-renders the old text
 * straight back over the caret.
 *
 * One round-trip, not two, so the guard→insert window (M3) does not grow: the
 * verification below must stay the LAST thing before the keystroke.
 */
const FOCUS_AND_CLEAR =
  // Only a real text control: an iframe's focus belongs to another document, and an editable element shows its text on the page.
  "function(){if(!/^(INPUT|TEXTAREA)$/.test(String(this.tagName||'').toUpperCase()))return 'not_text';this.scrollIntoView({block:'center'});this.focus&&this.focus();" +
  "try{const p=(typeof HTMLTextAreaElement!=='undefined'&&this instanceof HTMLTextAreaElement)" +
  "?HTMLTextAreaElement:HTMLInputElement;" +
  "const s=Object.getOwnPropertyDescriptor(p.prototype,'value').set;s.call(this,'');" +
  "this.dispatchEvent(new Event('input',{bubbles:true,composed:true}))}catch(_){}}";

/**
 * Post-insert synthetic events, dispatched only when the caller asks for them.
 *
 * The insert fires `beforeinput` and a native `input` but NO keyboard
 * events. A validation widget wired to `keyup` — plain jQuery/vanilla, still
 * everywhere — therefore never re-evaluates, and sits at "criteria not met"
 * against a DOM value that is perfectly correct. Observed on a server-rendered
 * password form: all four strength criteria read invalid against a valid
 * 24-character value that would have submitted fine.
 *
 * Opt-in, because synthesising key events is a capability rather than a
 * courtesy: it makes the page believe a human typed. The events carry NO key
 * data (`key:'Unidentified'`, no `code`, no `charCode`), so a handler reading
 * `event.key` learns nothing about the secret — only that something was typed,
 * which the `input` event already told it.
 *
 * `composed` MATCHES what the UA does, verified against real `Input.dispatchKeyEvent`
 * traffic in Chrome 151: key events and `input` are `composed:true` and cross an
 * open shadow boundary; `change` is not, and stops at the shadow root. `bubbles`
 * alone is NOT enough — a synthetic `bubbles:true` event dispatched on an input
 * two shadow roots deep reached no document-level listener at all, so the burst
 * silently did nothing on exactly the pages that motivated the piercing work.
 * Synthesising an event that propagates differently from the real one is its own
 * lie, so `change` is deliberately left un-composed rather than "fixed".
 */
const POST_INSERT_EVENTS =
  "function(){try{for(const t of ['keydown','keypress','keyup'])" +
  "this.dispatchEvent(new KeyboardEvent(t,{bubbles:true,composed:true,key:'Unidentified'}))}catch(_){}" +
  "try{this.dispatchEvent(new Event('change',{bubbles:true}))}catch(_){}}";

/**
 * What a field IS, without reading what it holds: its `type` and whether a human
 * could see it. Both are needed BEFORE a named secret is typed — `type` because
 * a secret may only land in a non-password box when its vault entry says so, and
 * `visible` because an `opacity:0` input can still take focus, so the focus
 * verification alone does not rule out an invisible capture box.
 *
 * Never reads `value`. Same honest visibility test as the detection path (I5).
 */
export async function inspectField(
  send: Send,
  selector: string,
): Promise<{ type: string; visible: boolean; textBox?: boolean } | null> {
  const expr =
    `(()=>{const e=${PIERCE_FN}(${JSON.stringify(selector)});if(!e)return null;` +
    `return{type:String(e.type||'text').toLowerCase(),visible:${VISIBLE_FN}(e),` +
    `textBox:/^(INPUT|TEXTAREA)$/.test(String(e.tagName||'').toUpperCase())}})()`;
  const r = await send<{ result: { value?: { type: string; visible: boolean; textBox?: boolean } | null } }>(
    "Runtime.evaluate",
    { expression: expr, returnByValue: true },
  );
  return r?.result?.value ?? null;
}

/**
 * A pre-keystroke re-assertion: resolves if the tab is still the document the
 * human authorised, throws otherwise. Structurally identical to `tools.ts`'s
 * `Guard`; declared here so `inject.ts` stays free of any import from `tools.ts`
 * (which imports this module).
 */
export type PreInsertGuard = () => Promise<void>;

/** Callers with no gate to assert (tests, non-gated paths) get a no-op. */
const NO_GUARD: PreInsertGuard = async () => {};

/**
 * Type `value` into the element `selector` resolves to.
 *
 * SECURITY (I4): the value may only go into this element. `.focus()` can silently
 * fail (readonly/disabled/unfocusable) or be undone by a page handler, so focus,
 * then VERIFY in a separate round-trip, then check once more in the step that
 * types (`CHECKED_INSERT`), which runs on the element itself. Failure throws
 * `focus_lost` and NOTHING is typed.
 *
 * SECURITY (M3): the caller's origin/loaderId guard runs *before* this function,
 * and there are three CDP round-trips between that call and the keystroke. Two of
 * them are self-protecting — a document commit destroys the resolved objectId's
 * execution context, so `callFunctionOn` errors and nothing is typed — but the
 * guard→`resolveObjectId` sub-window is a real gap: a commit landing there leaves
 * a *valid* objectId on the NEW document (the selector stamp is deterministic and
 * pre-placeable by an attacker page), and the insert would land on it. So the
 * guard is re-asserted HERE, as the last thing before the insert:
 * resolve → focus+clear → verify → **guard** → insert. Any navigation anywhere
 * in the window now aborts with `navigated_during_consent`, having typed nothing.
 */
export interface TypeOptions {
  /** Fire a synthetic keydown/keypress/keyup/change burst after the insert. */
  events?: boolean;
  /**
   * What the caller is typing. When set, the field is marked autocomplete="off"
   * before focus (not for codes), and one fill-log row is written (src/fillLog.ts).
   */
  kind?: "username" | "password" | "code" | "secret";
}

/**
 * Runs on the resolved field, before focus. Marks it autocomplete="off" (a hint
 * to password managers that this box is not one to remember) unless the page
 * already said off, new-password or one-time-code, or the value is a code.
 * Never "new-password" here: a focused new-password box can open the browser's
 * own "suggest a strong password" bubble, a prompt of its own. Returns the
 * page host, whether it is a password box, and the attribute before and after.
 */
export const MARK_FIELD = `function(kind){var r={host:'',pw:false,before:'',after:''};` +
  `try{var d=this.ownerDocument;r.host=String((d&&d.location&&d.location.host)||'')}catch(_){}` +
  `try{r.pw=String(this.type||'').toLowerCase()==='password';var a=this.getAttribute('autocomplete')||'';r.before=a;r.after=a;` +
  `if(kind==='code')return r;var l=a.trim().toLowerCase();if(l==='off'||l==='new-password'||l==='one-time-code')return r;` +
  `this.setAttribute('autocomplete','off');r.after='off'}catch(_){}return r}`;

/** On an error from `typeIntoField`: the value had already been sent, so it may be in the page. */
export type MaybeTyped = Error & { maybeTyped?: boolean };

interface FillTrace { host: string; pw: boolean; before: string; after: string; inserted: boolean; landed: boolean }

export async function typeIntoField(
  send: Send,
  selector: string,
  value: string,
  guard: PreInsertGuard = NO_GUARD,
  opts: TypeOptions = {},
): Promise<void> {
  // Issue #23: a browser password manager (Apple's iCloud Passwords) would offer
  // to SAVE what we type once the page navigates. Quiet it in its own world before
  // focus, and again after the insert. Never on the guard→insert path; never throws.
  const quieter = await openSaveOfferQuieter(send);
  const trace: FillTrace = { host: "", pw: false, before: "", after: "", inserted: false, landed: false };
  let quieted = 0;
  try {
    quieted = await quieter.apply();
    await typeIntoFieldInner(send, selector, value, guard, opts, trace);
    quieted = Math.max(quieted, await quieter.apply());
  } catch (e) {
    if (trace.inserted && e instanceof Error) (e as MaybeTyped).maybeTyped = true;
    throw e;
  } finally {
    quieter.close();
    // One row per dispatched insert, landed or not; nothing typed = no row.
    if (opts.kind && trace.inserted) {
      const kind: FillKind = trace.pw
        ? (trace.before.trim().toLowerCase() === "new-password" ? "new-password" : "password")
        : opts.kind;
      logFill(buildFillRow({
        host: trace.host,
        kind,
        landed: trace.landed,
        autocomplete: { before: trace.before, after: trace.after },
        saveOffersQuieted: quieted,
      }));
    }
  }
}

async function typeIntoFieldInner(
  send: Send,
  selector: string,
  value: string,
  guard: PreInsertGuard,
  opts: TypeOptions,
  trace: FillTrace,
): Promise<void> {
  const objectId = await resolveObjectId(send, selector);
  if (opts.kind) {
    try {
      const m = await send<{ result: { value?: Partial<FillTrace> } }>("Runtime.callFunctionOn", {
        objectId,
        functionDeclaration: MARK_FIELD,
        arguments: [{ value: opts.kind }],
        returnByValue: true,
      });
      const v = m?.result?.value ?? {};
      trace.host = typeof v.host === "string" ? v.host : "";
      trace.pw = v.pw === true;
      trace.before = typeof v.before === "string" ? v.before : "";
      trace.after = typeof v.after === "string" ? v.after : "";
    } catch { /* a hint and a log field; never a reason not to fill */ }
  }
  const cleared = await send<{ result?: { value?: unknown } }>("Runtime.callFunctionOn", {
    objectId,
    functionDeclaration: FOCUS_AND_CLEAR,
    returnByValue: true,
  });
  if (cleared?.result?.value === "not_text") throw new CdpError("not_a_text_field", `${selector} is not a text box`);
  const ok = await send<{ result: { value?: boolean } }>("Runtime.callFunctionOn", {
    objectId,
    functionDeclaration: FOCUS_CHECK,
    returnByValue: true,
  });
  if (ok?.result?.value !== true) {
    throw new CdpError("focus_lost", `focus did not land on ${selector}`);
  }
  // Last possible moment. Throws (GateAbort) rather than returning, so there is
  // no branch in which the insert below runs on an unverified document.
  await guard();
  trace.inserted = true;
  // Check and type in one step, tied to the element.
  const r = await send<{ result: { value?: string } }>("Runtime.callFunctionOn", {
    objectId,
    functionDeclaration: CHECKED_INSERT,
    arguments: [{ value }, { value: send.frameOrigin ?? null }],
    returnByValue: true,
  });
  // A throw above leaves `inserted` set: the document went away around the
  // insert, and nobody can say on which side of it.
  const s = r?.result?.value;
  if (s !== "ok" && s !== "empty") {
    // Late: refused by the second check, after the page's own `beforeinput` saw the value.
    if (s === "focus" || s === "frame") trace.inserted = false;
    if (s === "focus" || s === "focus late") throw new CdpError("focus_lost", `focus did not stay on ${selector}`);
    throw new CdpError(send.frameOrigin !== undefined ? "frame_changed" : "tab_unavailable", "the document is not the one that was checked");
  }
  // An insert can be dropped without a word (a page that cancels it, a browser that
  // ignores a background tab): the checks pass and the field stays empty. Report
  // that instead of {filled:true}.
  const landed = await send<{ result: { value?: boolean } }>("Runtime.callFunctionOn", {
    objectId,
    functionDeclaration: LANDED_CHECK,
    returnByValue: true,
  }).catch(() => null);
  trace.landed = !(value.length > 0 && landed?.result?.value === false);
  if (value.length > 0 && landed?.result?.value === false) {
    throw new CdpError("input_dropped", `nothing landed in ${selector} (is the tab hidden?)`);
  }
  // After the secret is out. Carries no secret itself, so no guard is needed —
  // and a failure here must not be reported as "nothing was typed", because the
  // keystroke above already landed.
  if (opts.events) {
    try {
      await send("Runtime.callFunctionOn", {
        objectId,
        functionDeclaration: POST_INSERT_EVENTS,
        returnByValue: true,
      });
    } catch { /* the value is in the field; a missed validator nudge is cosmetic */ }
  }
}

export const DETECT_EXPR =
  `(()=>{const vis=${VISIBLE_FN};const els=[...document.querySelectorAll('input')];` +
  `return els.map((e,idx)=>{e.setAttribute('data-apinj','i'+idx);` +
  `return {sel:'[data-apinj="i'+idx+'"]',type:(e.type||'text'),visible:vis(e),idx};});})()`;

/**
 * The same detection, crossing OPEN shadow roots (issue #13).
 *
 * A sign-in page that renders its password box inside a custom element
 * (`<x-password-field>` with its own `<input type="password">` in an open shadow
 * root) has NO password input in the light DOM, so the shallow pass returns
 * nothing and `login`/`fill_credential` refused with `no_password_field`.
 *
 * Order is composed-tree order: a depth-first walk that descends into a host's
 * shadow root at the host's position. `chooseFields` picks the username as the
 * last text/email box BEFORE the password, so a breadth-first order (every root
 * after all of the light DOM) would pick the wrong box.
 *
 * Stamps use a `d` prefix, never the shallow pass's `i`: `PIERCE_FN` tries
 * `document.querySelector` first, so a light-DOM input still carrying `i2` from
 * the shallow pass would win over a shadow input also stamped `i2`, and the
 * password would land in the wrong box. Every connected input is re-stamped on
 * each call, so no stale `d` stamp can point at a live input.
 *
 * Closed shadow roots have a null `shadowRoot` and are never entered.
 */
export const DEEP_DETECT_EXPR =
  `(()=>{const vis=${VISIBLE_FN};const els=[];` +
  `const walk=(r)=>{let all=[];try{all=[...r.querySelectorAll('*')]}catch(_){}` +
  `for(const e of all){if(String(e.tagName||'').toUpperCase()==='INPUT')els.push(e);` +
  `if(e.shadowRoot)walk(e.shadowRoot)}};walk(document);` +
  `return els.map((e,idx)=>{e.setAttribute('data-apinj','d'+idx);` +
  `return {sel:'[data-apinj="d'+idx+'"]',type:(e.type||'text'),visible:vis(e),idx};});})()`;

/**
 * Light DOM first, exactly as before. Only when it holds no visible password box
 * (and no ambiguity) does detection cross open shadow roots, so every page that
 * worked before keeps the same candidate set and the same ambiguity refusals.
 */
export async function detectLoginFields(send: Send): Promise<{ user?: string; pass?: string; ambiguous?: boolean }> {
  const r = await send<{ result: { value: InputInfo[] } }>("Runtime.evaluate", {
    expression: DETECT_EXPR,
    returnByValue: true,
  });
  const shallow = chooseFields(r?.result?.value ?? []);
  if (shallow.pass || shallow.ambiguous) return shallow;
  const deep = await send<{ result: { value: InputInfo[] } }>("Runtime.evaluate", {
    expression: DEEP_DETECT_EXPR,
    returnByValue: true,
  });
  const found = chooseFields(deep?.result?.value ?? []);
  // No password anywhere: keep the shallow answer (a light-DOM username box,
  // if any) so identifier-first pages behave exactly as before.
  return found.pass || found.ambiguous ? found : shallow;
}
