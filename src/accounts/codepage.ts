import type { Send } from "../cdp.ts";
import { VISIBLE_FN } from "../inject.ts";

// Telling the IdP's page for typing an app's code from its push page, and finding the one box on it.
// Both can carry the heading "Approve sign in request", so the words a person can see decide.

/** Page-world: every element matching `sel`, light DOM plus OPEN shadow roots. Inline, never a page global. */
export const ALL_FN =
  `((sel)=>{const out=[];const q=[document];for(let i=0;i<q.length;i++){const r=q[i];` +
  `try{out.push(...r.querySelectorAll(sel))}catch(_){}` +
  `try{for(const e of r.querySelectorAll('*'))if(e.shadowRoot)q.push(e.shadowRoot)}catch(_){}}return out})`;

/** Page-world: stricter than VISIBLE_FN. Also hidden: see-through or clipped away, by itself or by a parent, letters of no size, or off the page's top or left edge. */
export const SHOWN_FN =
  `(e=>{try{const vis=${VISIBLE_FN};if(!vis(e))return false;const r=e.getBoundingClientRect();` +
  `if(r.right+scrollX<=0||r.bottom+scrollY<=0||parseFloat(getComputedStyle(e).fontSize)===0)return false;` +
  `for(let p=e;p;p=p.parentElement||(p.getRootNode()||{}).host){const s=getComputedStyle(p);` +
  `if(Number(s.opacity)<=0)return false;const b=p.getBoundingClientRect();` +
  `if((b.width<=1||b.height<=1)&&s.overflow!=='visible'&&s.display!=='contents')return false;` +
  `if(/^(inset\\((50|100)%|circle\\(0)/.test(s.clipPath||'')||(s.position==='absolute'||s.position==='fixed')&&/^rect\\(([01]px,? ?){4}\\)$/.test(s.clip||''))return false}return true}catch(_){return false}})`;

/** Page-world: is `re` in words the page shows? The innermost element holding them must be shown. Invisible characters are ignored. */
const SHOWS_FN =
  `((re)=>{const norm=(t)=>(t||'').replace(/[\\u00ad\\u200b-\\u200f\\u202a-\\u202e\\u2060-\\u2064\\ufeff]/g,'').replace(/\\s+/g,' ').toLowerCase();` +
  `const hits=(${ALL_FN})('*').filter(e=>!/^(HTML|HEAD|TITLE|SCRIPT|STYLE|TEMPLATE|NOSCRIPT)$/.test(e.tagName)&&re.test(norm(e.textContent))&&re.test(norm(e.innerText)));` +
  `return hits.some(e=>!hits.some(x=>x!==e&&e.contains(x))&&(${SHOWN_FN})(e))})`;

/**
 * Page-world: the page asks for the code an app shows. Its words win over a push page's heading, which it can
 * share, but not over a push page's own words or number: with both showing, it is left a push page.
 */
export const CODE_PAGE_FN =
  // Most pages end at the first line: the words are nowhere in it, so nothing is measured.
  `(()=>{const roots=[document.body];for(const e of (${ALL_FN})('*'))if(e.shadowRoot)roots.push(e.shadowRoot);` +
  `if(!roots.some(r=>r&&/authenticator/i.test(r.textContent||r.innerText||'')))return false;const shows=${SHOWS_FN};return shows(/enter the code (?:displayed|shown) in (?:the|your) (?:microsoft )?authenticator app/)` +
  `&&!shows(/open your (?:microsoft )?authenticator app|approve the request/)` +
  `&&!(${ALL_FN})('#idRichContext_DisplaySign,.displaySign,[data-testid=displaySign]').some(e=>(${SHOWN_FN})(e)&&/^\\d{2,3}$/.test((e.innerText||'').trim()))})`;

/** Page-world: the boxes a code could go into when none has a known name. */
export const CODE_BOXES_FN =
  `(()=>(${ALL_FN})('input').filter(e=>/^(text|tel|number)$/.test(e.type)&&!e.disabled&&!e.readOnly&&(${SHOWN_FN})(e)))`;

export const CODE_BOX_ATTR = "data-apinj-code";

/** Page-world: on the one origin the caller named, when it named one. */
const onOrigin = (at?: string) => (at ? `location.origin===${JSON.stringify(at)}` : "true");

/** On a code page with exactly one box, marks that box and answers true. Marks nothing otherwise. */
const markExpr = (token: string, at?: string) =>
  `(()=>{if(!(${onOrigin(at)})||!(${CODE_PAGE_FN})())return false;const b=(${CODE_BOXES_FN})();if(b.length!==1)return false;` +
  `b[0].setAttribute(${JSON.stringify(CODE_BOX_ATTR)},${JSON.stringify(token)});return true})()`;

/** Still a code page, still one box, still the marked one, and nothing else carries the mark. */
const onlyExpr = (token: string, at?: string) =>
  `(()=>{if(!(${onOrigin(at)})||!(${CODE_PAGE_FN})())return false;const b=(${CODE_BOXES_FN})();` +
  `const m=(${ALL_FN})('['+${JSON.stringify(CODE_BOX_ATTR)}+'=${JSON.stringify(token)}]');` +
  `return b.length===1&&m.length===1&&m[0]===b[0]})()`;

const yes = async (send: Send, expression: string) =>
  (await send<{ result: { value?: boolean } }>("Runtime.evaluate", { expression, returnByValue: true }))?.result?.value === true;

export const markOnlyCodeBox = (send: Send, token: string, at?: string) => yes(send, markExpr(token, at));
export const isOnlyCodeBox = (send: Send, token: string, at?: string) => yes(send, onlyExpr(token, at));
export const isAt = (send: Send, at?: string) => yes(send, onOrigin(at));
export const codeBoxSelector = (token: string) => `[${CODE_BOX_ATTR}="${token}"]`;

/** The names a code box is known by. */
export const isKnownCodeBox = (f: { name?: string; autocomplete?: string }) => f.autocomplete === "one-time-code" || /^(otc|otp|totp|code)$/i.test(f.name ?? "");

/** Which of these selectors lead to a box a person can see. */
export async function shownOnly(send: Send, sels: string[]): Promise<string[]> {
  const r = await send<{ result: { value?: string[] } }>("Runtime.evaluate", { expression: `${JSON.stringify(sels)}.filter(q=>(${ALL_FN})(q).some(${SHOWN_FN}))`, returnByValue: true });
  return r?.result?.value ?? [];
}

export interface ChoiceState { visible: boolean; enabled: boolean; onTop: boolean }

/** Read-only: can the choice with this caption be clicked by a person? Null when it is not on the page. */
export function choiceExpr(text: string): string {
  return `(()=>{const shown=${SHOWN_FN};const c=(${ALL_FN})('button,input[type=submit],input[type=button],[role=button],[role=link],a,[data-value]')` +
    `.filter(b=>(b.innerText||b.value||'').trim().toLowerCase().replace(/[\\u2018\\u2019]/g,"'")===${JSON.stringify(text)});` +
    `const e=c.find(shown)||c[0];if(!e)return null;const r=e.getBoundingClientRect();const root=e.getRootNode();` +
    `const top=(root&&root.elementFromPoint?root:document).elementFromPoint((r.left+r.right)/2,(r.top+r.bottom)/2);` +
    `return {visible:shown(e),enabled:!e.disabled&&e.getAttribute('aria-disabled')!=='true',onTop:!!top&&(top===e||e.contains(top))}})()`;
}

export async function readChoice(send: Send, text: string): Promise<ChoiceState | null> {
  const r = await send<{ result: { value?: ChoiceState | null } }>("Runtime.evaluate", { expression: choiceExpr(text), returnByValue: true });
  return r?.result?.value ?? null;
}
