// Page-world expressions for github.com sign-in and token pages. Each one
// reports STRUCTURE only (path, the signed-in login from <meta name=user-login>,
// field presence, button captions) and never an input's value. The one
// exception is TOKEN_EXPR, which reads the freshly shown token and nothing else;
// its result goes straight to the sink and is never logged.
//
// Structure source: signed-out /login and signed-in /settings/tokens/new,
// /settings/personal-access-tokens/new and the two token lists, captured on
// 2026-11-29 (no values). The two-factor and sudo pages were not captured (a
// capture would push or text the account owner), so those are recognised by
// their path and by generic field shapes (a one-time-code box, a password box).

import { VISIBLE_FN } from "../inject.ts";

export type GhKind =
  | "login"            // /login: username + password
  | "otp"              // a two-factor one-time-code box (authenticator app)
  | "mobile"           // GitHub Mobile: waits for an approval, shows a number to match
  | "twofa_other"      // any other two-factor page (passkey, SMS, recovery)
  | "sudo_password"    // "Confirm access" with a password box
  | "sudo_otp"         // "Confirm access" with a one-time-code box
  | "sudo_mobile"      // "Confirm access" waiting on GitHub Mobile
  | "sudo_other"       // "Confirm access" with neither (passkey first)
  | "token_new_classic"
  | "token_new_fine"
  | "regenerate"
  | "token_shown"      // a freshly generated token is on the page
  | "other";

export interface GhState {
  origin: string;
  path: string;
  /** Signed-in login from <meta name="user-login">, "" when signed out, lower-cased. */
  login: string;
  kind: GhKind;
  /** GitHub Mobile number to match, when shown. Not a secret: the owner must read it. */
  number?: string;
  /** A flash error's text (e.g. "Note has already been taken"), capped, never a value. */
  error?: string;
}

/** A GitHub token of any kind. Used to detect, never to print. */
export const TOKEN_RE = /\b(gh[pousr]_[A-Za-z0-9]{30,255}|github_pat_[A-Za-z0-9_]{40,255})\b/;

const OTP_SEL = `input[autocomplete="one-time-code"],input#app_totp,input[name="app_otp"],input[name="otp"],input#otp,input#sms_totp`;

export const STATE_EXPR = `(()=>{const vis=${VISIBLE_FN};` +
  `const q=(s)=>[...document.querySelectorAll(s)].filter(vis);` +
  `const meta=document.querySelector('meta[name="user-login"]');` +
  `const login=((meta&&meta.getAttribute('content'))||'').trim().toLowerCase();` +
  `const p=location.pathname;` +
  `const body=(document.body&&document.body.innerText||'').slice(0,6000);` +
  `const low=body.toLowerCase();` +
  `const pw=q('input[type=password]').length>0;` +
  `const otp=q(${JSON.stringify(OTP_SEL)}).length>0;` +
  `const tokRe=${TOKEN_RE.toString()};` +
  `let number;` +
  `for(const e of q('h1,h2,h3,strong,span,div,p')){if(e.children.length===0){const t=(e.innerText||'').trim();if(/^\\d{2,3}$/.test(t)){number=t;break;}}}` +
  `const fl=q('.flash-error,.flash-full.flash-error,[role=alert]').map(e=>(e.innerText||'').trim()).filter(Boolean)[0];` +
  `const sudo=!!document.querySelector('form[action*="/sessions/sudo"]')||/confirm access/.test(low)&&!/^\\/login/.test(p);` +
  `const mobileText=/github mobile/.test(low);` +
  `let kind='other';` +
  `if(tokRe.test(body))kind='token_shown';` +
  `else if(/^\\/(login|session)\\/?$/.test(p)&&document.querySelector('#login_field')&&pw)kind='login';` +
  `else if(/^\\/sessions\\/two-factor/.test(p)){if(otp)kind='otp';else if(/\\/mobile/.test(p)||mobileText&&number)kind='mobile';else kind='twofa_other';}` +
  `else if(sudo){if(pw)kind='sudo_password';else if(otp)kind='sudo_otp';else if(mobileText&&number)kind='sudo_mobile';else kind='sudo_other';}` +
  `else if(/^\\/settings\\/(tokens|personal-access-tokens)\\/\\d+\\/regenerate/.test(p))kind='regenerate';` +
  `else if(/^\\/settings\\/tokens\\/new/.test(p)&&document.querySelector('#oauth_access_description'))kind='token_new_classic';` +
  `else if(/^\\/settings\\/personal-access-tokens\\/new/.test(p)&&document.querySelector('#user_programmatic_access_name'))kind='token_new_fine';` +
  `const r={origin:location.origin,path:p,login,kind};` +
  `if(number&&(kind==='mobile'||kind==='sudo_mobile'))r.number=number;` +
  `if(fl)r.error=fl.replace(/\\s+/g,' ').slice(0,160).replace(tokRe,'[token]');` +
  `return r;})()`;

/** Reads ONLY the freshly shown token: the first TOKEN_RE match in a code-ish element, else in the body. */
export const TOKEN_EXPR = `(()=>{const re=${TOKEN_RE.toString()};` +
  `for(const e of document.querySelectorAll('#new-oauth-token,#new-access-token,code,clipboard-copy,input[readonly]')){` +
  `const t=(e.value||e.getAttribute('value')||e.textContent||'');const m=t.match(re);if(m)return m[1];}` +
  `const m=(document.body&&document.body.innerText||'').match(re);return m?m[1]:null;})()`;

/** Sets a NON-secret text field (token name/note) the way a framework sees typing. */
export function setTextExpr(sel: string, value: string): string {
  return `(()=>{const e=document.querySelector(${JSON.stringify(sel)});if(!e)return false;` +
    `const proto=e.tagName==='TEXTAREA'?HTMLTextAreaElement.prototype:HTMLInputElement.prototype;` +
    `Object.getOwnPropertyDescriptor(proto,'value').set.call(e,${JSON.stringify(value)});` +
    `e.dispatchEvent(new Event('input',{bubbles:true}));e.dispatchEvent(new Event('change',{bubbles:true}));return e.value===${JSON.stringify(value)};})()`;
}

/** Today + days as YYYY-MM-DD in local time (what a date input takes). */
export function dateIn(days: number, now = new Date()): string {
  const d = new Date(now.getFullYear(), now.getMonth(), now.getDate() + days);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
}

/**
 * Chooses the expiry: a preset menu item ("7 days (Dec 06, 2026)") when one says
 * exactly `days`, else "Custom" plus the date input. A <select> naming expiry is
 * handled too (the regenerate page's control was not captured). Returns
 * "preset" | "custom" | "select" | false.
 */
export function setExpiryExpr(days: number, customDate: string): string {
  return `(()=>{const days=${days};const date=${JSON.stringify(customDate)};` +
    `const items=[...document.querySelectorAll('.js-new-default-token-expiration-item')];` +
    `const click=(li)=>{const b=li.querySelector('button,[role^=menuitem]')||li;b.click();};` +
    `const pre=items.find(li=>new RegExp('^'+days+' days\\\\b').test((li.textContent||'').trim()));` +
    `if(pre){click(pre);return 'preset';}` +
    `const cus=items.find(li=>/^custom/i.test((li.textContent||'').trim()));` +
    `const di=document.querySelector('input[type=date][name*="expires_at"],input[type=date][id*="expires_at"]');` +
    `if(cus&&di){click(cus);Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(di,date);` +
    `di.dispatchEvent(new Event('input',{bubbles:true}));di.dispatchEvent(new Event('change',{bubbles:true}));return di.value===date?'custom':false;}` +
    `const sel=[...document.querySelectorAll('select')].find(s=>/expir/i.test(s.name+' '+s.id));` +
    `if(sel){const o=[...sel.options].find(o=>o.value===String(days)||new RegExp('^'+days+' days').test(o.text.trim()));` +
    `if(o){sel.value=o.value;sel.dispatchEvent(new Event('change',{bubbles:true}));return 'select';}}` +
    `return false;})()`;
}

/** Checks exactly the named classic scopes. Returns the scope names it could NOT find. */
export function setScopesExpr(scopes: string[]): string {
  return `(()=>{const want=${JSON.stringify(scopes)};const missing=[];` +
    `for(const s of want){const cb=[...document.querySelectorAll('input[type=checkbox][name="oauth_access[scopes][]"]')].find(c=>c.value===s);` +
    `if(!cb){missing.push(s);continue;}if(!cb.checked)cb.click();if(!cb.checked)missing.push(s);}return missing;})()`;
}

/** Fine-grained repository access: "none" = public repositories (read-only), "all" = all repositories. */
export function setRepoAccessExpr(v: "none" | "all"): string {
  return `(()=>{const r=document.querySelector('input[type=radio][name="install_target"][value=${JSON.stringify(v)}]');` +
    `if(!r)return false;if(!r.checked)r.click();return r.checked;})()`;
}

/** Existing tokens on a list page: [{name, href}] from links to /settings/<kind>/<id>. Names only. */
export const LIST_TOKENS_EXPR = `(()=>[...document.querySelectorAll('a[href]')].map(a=>({name:(a.textContent||'').trim(),href:a.getAttribute('href')||''}))` +
  `.filter(x=>/^\\/settings\\/(tokens|personal-access-tokens)\\/\\d+$/.test(x.href)&&x.name))()`;
