import { getLoaderId, getOrigin, resolveTarget, withConn, type CdpError, type Send } from "./cdp.ts";
import { type ConsentOutcome, confirmKind, consentTimeoutS, dialogRequired, type PromptKind } from "./consent.ts";
import { fail, gatedOnOrigin, type FillResult, type GateDeps, type Guard } from "./gated.ts";
import { ENDPOINT_REASONS, tabRefReason } from "./endpoints.ts";
import { normalizeSaveOrigin, isValidSecretName } from "./validate.ts";
import { passkeyLookup, passkeyStore, type PasskeyEntry, type PasskeyRecord } from "./vault/passkey.ts";

// ── Agent passkeys over the CDP WebAuthn domain ──────────────────────────────
//
// The agent gets its OWN passkey per site. It lives in a virtual authenticator
// that exists on ONE tab target for the duration of ONE tool call: created after
// the origin gate and consent, removed in `finally`. The human's platform
// authenticators (Touch ID, iCloud Keychain, security keys) are never touched,
// in this tab or any other.
//
// Why one call does the whole ceremony: the authenticator belongs to the CDP
// session that created it, and `withConn` closes that session when the tool
// returns. So the tool arms the authenticator, optionally clicks the page's
// trigger itself, waits (bounded) for the credential to appear or be used, and
// tears down. CDP events are not awaited (the dispatcher drops id-less frames);
// `WebAuthn.getCredentials` is polled instead.
//
// Chromium refuses a WebAuthn ceremony unless the tab is VISIBLE (the active tab
// of an unminimised window): `ChromeWebAuthenticationDelegate::IsFocused` checks
// `GetVisibility() == VISIBLE`, and focus emulation does not satisfy it. The tool
// never raises a window itself; a hidden tab is refused with `tab_not_visible`.

export interface PasskeyDeps extends GateDeps {
  lookup: (name: string) => PasskeyEntry | null | Promise<PasskeyEntry | null>;
  store: (name: string, origin: string, rec: PasskeyRecord, opts: { replace?: { rpId: string } }) => void | Promise<void>;
  /** `startOrigin`: set when the ceremony starts on another origin than the one it binds to (a hand-off). */
  confirm: (kind: PromptKind, origin: string, name: string, startOrigin?: string) => Promise<boolean | ConsentOutcome>;
  sleep: (ms: number) => Promise<void>;
  now: () => number;
}

export const REAL_PASSKEY_DEPS: PasskeyDeps = {
  resolveTarget, withConn, getOrigin, getLoaderId,
  lookup: (name) => passkeyLookup(name),
  store: (name, origin, rec, opts) => passkeyStore(name, origin, rec, opts),
  confirm: async (kind, origin, name, startOrigin) => !dialogRequired() || confirmKind(kind, origin, name, undefined, startOrigin),
  sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
  now: () => Date.now(),
};

/** Default and ceiling for a ceremony wait. Below the ~30 s many MCP gateways allow (issue #1). */
export const PASSKEY_WAIT_DEFAULT_MS = 20_000;
export const PASSKEY_WAIT_MAX_MS = 25_000;
const POLL_MS = 250;

export function clampWait(raw: unknown, def = PASSKEY_WAIT_DEFAULT_MS, max = PASSKEY_WAIT_MAX_MS): number {
  const n = typeof raw === "number" && Number.isFinite(raw) ? raw : def;
  return Math.min(max, Math.max(1000, Math.floor(n)));
}

export const AUTHENTICATOR_OPTIONS = {
  protocol: "ctap2",
  transport: "internal",
  hasResidentKey: true,
  hasUserVerification: true,
  isUserVerified: true,
  automaticPresenceSimulation: true,
} as const;

/** True when `rpId` is the host itself or a parent domain of it (WebAuthn's own rule, minus the PSL). */
export function rpIdFits(origin: string, rpId: string): boolean {
  let host: string;
  try { host = new URL(origin).hostname.toLowerCase(); } catch { return false; }
  const rp = rpId.toLowerCase();
  return !!rp && (host === rp || host.endsWith("." + rp));
}

/** A WebAuthn rpId: a lowercase DNS name with a dot or `localhost`, never an IP or a URL. */
export function normalizeRpId(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const r = raw.trim().toLowerCase();
  if (!r || r.length > 253 || !/^[a-z0-9.-]+$/.test(r) || r.startsWith(".") || r.endsWith(".") || r.includes("..")) return null;
  if (/^[0-9.]+$/.test(r)) return null;
  return r.includes(".") || r === "localhost" ? r : null;
}

class Refuse extends Error { constructor(public reason: string) { super(reason); } }

async function tabVisible(send: Send): Promise<boolean> {
  const r = await send<{ result: { value?: string } }>("Runtime.evaluate", { expression: "document.visibilityState", returnByValue: true });
  return r?.result?.value === "visible";
}

/** Clicks the trigger with a user gesture, since `create()`/`get()` may require transient activation. */
async function clickTrigger(send: Send, selector: string): Promise<boolean> {
  const r = await send<{ result: { value?: boolean } }>("Runtime.evaluate", {
    expression: `(()=>{const e=document.querySelector(${JSON.stringify(selector)});if(!e)return false;e.click();return true})()`,
    returnByValue: true,
    userGesture: true,
  });
  return r?.result?.value === true;
}

/**
 * Arms a virtual authenticator on this session, runs `body`, and ALWAYS removes
 * it again. A teardown fault is swallowed: the session closing removes it anyway,
 * and a teardown error must not mask the real result.
 */
async function withAuthenticator<T>(send: Send, body: (authenticatorId: string) => Promise<T>): Promise<T> {
  await send("WebAuthn.enable", { enableUI: false });
  let id = "";
  try {
    const r = await send<{ authenticatorId: string }>("WebAuthn.addVirtualAuthenticator", { options: AUTHENTICATOR_OPTIONS });
    id = r?.authenticatorId ?? "";
    if (!id) throw new Refuse("tab_unavailable");
    return await body(id);
  } finally {
    if (id) { try { await send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: id }); } catch { /* see above */ } }
    try { await send("WebAuthn.disable", {}); } catch { /* see above */ }
  }
}

interface CdpCredential {
  credentialId: string; rpId?: string; privateKey: string; userHandle?: string; signCount: number;
  isResidentCredential?: boolean; backupEligibility?: boolean; backupState?: boolean;
}

async function credentials(send: Send, authenticatorId: string): Promise<CdpCredential[]> {
  const r = await send<{ credentials?: CdpCredential[] }>("WebAuthn.getCredentials", { authenticatorId });
  return Array.isArray(r?.credentials) ? r.credentials : [];
}

function toRecord(c: CdpCredential): PasskeyRecord {
  return {
    credentialId: c.credentialId,
    rpId: c.rpId ?? "",
    privateKey: c.privateKey,
    userHandle: c.userHandle ?? "",
    signCount: c.signCount,
    ...(typeof c.backupEligibility === "boolean" ? { backupEligibility: c.backupEligibility } : {}),
    ...(typeof c.backupState === "boolean" ? { backupState: c.backupState } : {}),
  };
}

const refuseOr = (e: unknown, fallback: string): string => {
  if (e instanceof Refuse) return e.reason;
  const code = (e as CdpError)?.code;
  return code === "vault_locked" || code === "vault_error" ? code : fallback;
};

async function trigger(send: Send, guard: Guard, selector: string | null, reload = false) {
  if (selector) {
    await guard();
    if (!(await clickTrigger(send, selector))) throw new Refuse("no_trigger");
    return;
  }
  // A page that already started its ceremony (a native passkey sheet open) cannot be
  // moved onto the virtual authenticator; reloading it re-runs the ceremony there.
  if (reload) { await guard(); await send("Page.reload", {}); }
}

/**
 * Every main-frame origin the tab commits while `body` runs, plus the one it starts
 * on. A hand-off ceremony (an account page that sends the tab to the IdP for the
 * `create()`) runs on an origin the call did not start on, and may leave it again
 * before the next poll; the frameNavigated events still name it.
 */
async function trackOrigins<T>(send: Send, start: string, body: (seen: () => string[]) => Promise<T>): Promise<T> {
  const seen = new Set<string>(start ? [start] : []);
  let off = () => {};
  if (send.on) {
    try { await send("Page.enable", {}); } catch { /* best effort: polling still reads the live origin */ }
    off = send.on((method, params) => {
      const f = params?.frame;
      if (method === "Page.frameNavigated" && f && !f.parentId && typeof f.url === "string") {
        try { const o = new URL(f.url).origin; if (o && o !== "null") seen.add(o); } catch { /* not a URL */ }
      }
    });
  }
  try { return await body(() => [...seen]); } finally { off(); }
}

// ── passkey_register ─────────────────────────────────────────────────────────

export type RegisterResult =
  | { saved: true; name: string; origin: string; rpId: string }
  /** `rpId` only with `rp_id_mismatch`: the site made a passkey for this rpId, which was NOT saved. */
  | { saved: false; reason: string; rpId?: string };

export async function passkeyRegister(args: unknown, d: PasskeyDeps = REAL_PASSKEY_DEPS): Promise<RegisterResult> {
  const a = (args ?? {}) as { tabId?: unknown; name?: unknown; origin?: unknown; selector?: unknown; timeoutMs?: unknown; replace?: unknown; rpId?: unknown };
  const no = (reason: string): RegisterResult => ({ saved: false, reason });
  const tabId = typeof a.tabId === "string" ? a.tabId : "";
  const tabRefused = tabRefReason(tabId);
  if (tabRefused) return no(tabRefused);
  const name = typeof a.name === "string" ? a.name : "";
  if (!isValidSecretName(name)) return no("invalid_name");
  const origin = normalizeSaveOrigin(a.origin);
  if (!origin) return no("invalid_origin");
  const selector = typeof a.selector === "string" && a.selector ? a.selector : null;
  // A hand-off: the site runs `create()` on another origin than `origin` (a Microsoft
  // account page sends the tab to login.microsoft.com). The caller names the rpId it
  // expects; only a credential for exactly that rpId is kept.
  let wantRp: string | null = null;
  if (a.rpId !== undefined) { wantRp = normalizeRpId(a.rpId); if (!wantRp) return no("invalid_rp_id"); }
  const wait = clampWait(a.timeoutMs);
  // Shared with the consent dialog (issue #1): see `callDeadline` in tools.ts:fillCode.
  const callDeadline = d.now() + Math.max(wait, consentTimeoutS() * 1000);

  let existing: PasskeyEntry | null;
  try { existing = await d.lookup(name); } catch (e) { return no(refuseOr(e, "vault_error")); }
  if (existing && a.replace !== true) return no("exists");

  let saved: PasskeyRecord | null = null;
  let boundTo = origin;
  let strayRp: string | undefined;
  // The dialog names where the passkey will work (the rpId's host on a hand-off) and where it started.
  const consentOrigin = wantRp && !rpIdFits(origin, wantRp) ? `https://${wantRp}` : origin;
  const r: FillResult = await gatedOnOrigin(d, tabId, origin, () => d.confirm("passkey_register", consentOrigin, name, origin), async (send, guard) => {
    try {
      if (!(await tabVisible(send))) return fail("tab_not_visible");
      return await trackOrigins(send, origin, (seen) => withAuthenticator(send, async (authId) => {
        await trigger(send, guard, selector);
        const deadline = Math.min(d.now() + wait, callDeadline);
        for (;;) {
          const all = await credentials(send, authId);
          const c = all.find((x) => x.rpId && (wantRp ? x.rpId.toLowerCase() === wantRp : rpIdFits(origin, x.rpId)));
          if (c) {
            // Bind to an origin the passkey can actually be used on, so passkey_login's
            // rpId check passes: the start origin when it fits, else the origin the
            // ceremony ran on (the browser only lets an origin that fits make it).
            let live = "";
            try { live = await d.getOrigin(send); } catch { /* tab mid-navigation */ }
            const fits = [origin, ...seen(), live].find((o) => o && normalizeSaveOrigin(o) && rpIdFits(o, c.rpId!));
            boundTo = fits ? normalizeSaveOrigin(fits)! : `https://${c.rpId!.toLowerCase()}`;
            const rec = toRecord(c);
            await d.store(name, boundTo, rec, existing ? { replace: { rpId: existing.rpId } } : {});
            saved = rec;
            return { filled: true };
          }
          // The site made a passkey for another rpId (a hand-off the caller did not name):
          // say so now, with the rpId, instead of waiting out the clock.
          const stray = all.find((x) => x.rpId);
          if (stray) { strayRp = stray.rpId!.toLowerCase(); return fail("rp_id_mismatch"); }
          if (d.now() >= deadline) return fail("timeout");
          await d.sleep(Math.max(0, Math.min(POLL_MS, deadline - d.now())));
        }
      }));
    } catch (e) {
      if (e instanceof Refuse) return fail(e.reason);
      const code = (e as CdpError)?.code;
      if (code === "vault_locked" || code === "vault_error") return fail(code);
      throw e; // let the gate map it (navigation aborts keep their reason)
    }
  });
  if (!r.filled || !saved) {
    const reason = r.reason ?? "tab_unavailable";
    return reason === "rp_id_mismatch" && strayRp ? { saved: false, reason, rpId: strayRp } : no(reason);
  }
  const rpId = (saved as PasskeyRecord).rpId;
  saved = null;
  return { saved: true, name, origin: boundTo, rpId };
}

// ── passkey_login ────────────────────────────────────────────────────────────

export type LoginResult = { used: boolean; reason?: string };

export async function passkeyLogin(args: unknown, d: PasskeyDeps = REAL_PASSKEY_DEPS): Promise<LoginResult> {
  const a = (args ?? {}) as { tabId?: unknown; name?: unknown; selector?: unknown; timeoutMs?: unknown; startOrigin?: unknown; reload?: unknown };
  const no = (reason: string): LoginResult => ({ used: false, reason });
  const tabId = typeof a.tabId === "string" ? a.tabId : "";
  const tabRefused = tabRefReason(tabId);
  if (tabRefused) return no(tabRefused);
  const name = typeof a.name === "string" ? a.name : "";
  if (!name) return no("name_required");
  if (!isValidSecretName(name)) return no("bad_name");
  const selector = typeof a.selector === "string" && a.selector ? a.selector : null;
  const reload = a.reload === true;
  if (selector && reload) return no("selector_or_reload");
  // A hand-off: the tab starts on another origin (login.live.com) and the selector
  // (its Next) sends it to the passkey's own origin, which runs get() on load. The
  // authenticator must be armed before that click, so the gate checks the START
  // origin. The browser still lets only an origin that fits the rpId use the key.
  let startOrigin: string | null = null;
  if (a.startOrigin !== undefined) {
    startOrigin = normalizeSaveOrigin(a.startOrigin);
    if (!startOrigin) return no("invalid_start_origin");
    if (!selector) return no("start_origin_needs_selector");
  }
  const wait = clampWait(a.timeoutMs);
  // Shared with the consent dialog (issue #1): see `callDeadline` in tools.ts:fillCode.
  const callDeadline = d.now() + Math.max(wait, consentTimeoutS() * 1000);

  let entry: PasskeyEntry | null;
  try { entry = await d.lookup(name); } catch (e) { return no(refuseOr(e, "vault_error")); }
  if (!entry) return no("not_found");
  const origin = entry.origin;
  if (!origin) return no("no_origin_binding");
  const found = entry;

  let warning: string | undefined;
  const gateOrigin = startOrigin ?? origin;
  const r = await gatedOnOrigin(d, tabId, gateOrigin, () => d.confirm("passkey_login", origin, name, gateOrigin), async (send, guard) => {
    try {
      if (!(await tabVisible(send))) return fail("tab_not_visible");
      // The private key is decrypted only here: past the origin gate, past consent.
      let rec: PasskeyRecord | null = await found.getRecord();
      if (!rpIdFits(origin, rec.rpId)) return fail("origin_mismatch");
      const { credentialId, rpId, signCount: before } = rec;
      return await withAuthenticator(send, async (authId) => {
        await guard();
        await send("WebAuthn.addCredential", {
          authenticatorId: authId,
          credential: {
            credentialId: rec!.credentialId, isResidentCredential: true, rpId: rec!.rpId,
            privateKey: rec!.privateKey, userHandle: rec!.userHandle || undefined, signCount: rec!.signCount,
            ...(rec!.backupEligibility === undefined ? {} : { backupEligibility: rec!.backupEligibility }),
            ...(rec!.backupState === undefined ? {} : { backupState: rec!.backupState }),
          },
        });
        const keep = { ...rec! };
        rec = null;
        await trigger(send, guard, selector, reload);
        const deadline = Math.min(d.now() + wait, callDeadline);
        for (;;) {
          const c = (await credentials(send, authId)).find((x) => x.credentialId === credentialId);
          if (c && c.signCount > before) {
            // Persist the counter: a relying party may reject a count that goes backwards.
            try { await d.store(name, origin, { ...keep, rpId, signCount: c.signCount }, { replace: { rpId } }); }
            catch { warning = "sign_count_not_saved"; }
            return { filled: true };
          }
          if (d.now() >= deadline) return fail("timeout");
          await d.sleep(Math.max(0, Math.min(POLL_MS, deadline - d.now())));
        }
      });
    } catch (e) {
      if (e instanceof Refuse) return fail(e.reason);
      const code = (e as CdpError)?.code;
      if (code === "vault_locked" || code === "vault_error") return fail(code);
      throw e;
    }
  });
  if (!r.filled) return no(r.reason ?? "tab_unavailable");
  return warning ? { used: true, reason: warning } : { used: true };
}

// ── passkey_decline ──────────────────────────────────────────────────────────
//
// A passkey-first sign-in page (Microsoft's "Signing in with your passkey... your
// device is opening a security window") calls navigator.credentials.get() on load.
// In a real browser that opens the OS passkey sheet, which waits for a person; the
// page shows no password box and no other-ways link until the request fails. This
// tool arms an EMPTY virtual authenticator on the one tab, so the request goes to
// it instead of the OS sheet and fails at once with NotAllowedError, as if declined.
// The page then offers its fallback, which the tool walks to the password box. No
// secret is involved: nothing is typed, and only fixed fallback labels are clicked.

export type DeclineResult = {
  ok: boolean;
  /** The password box is on the page at the end. */
  passwordShown: boolean;
  /** What the page's last navigator.credentials.get() did while the tool ran. */
  passkeyRequest: "none" | "pending" | "rejected" | "resolved";
  /** Fallback labels clicked, from the fixed lists below, in order. */
  clicked: string[];
  reason?: string;
};

/** "Other ways" links, best first. Same family as accounts/drive.ts OTHER_WAY_LINKS. */
export const DECLINE_OTHER_WAY_LINKS = ["other ways to sign in", "sign in another way", "use another way", "more ways to sign in", "try another way"];
/** On the method list, only these are clicked: never a passkey, an app or a code to a phone. */
export const DECLINE_PASSWORD_LINKS = ["use your password", "use my password", "use a password", "password"];
const MAX_DECLINE_CLICKS = 4;

const WEBAUTHN_KEY = "__apinjWebauthn";
/**
 * Runs in every new document of this tab while the tool runs (and once in the
 * current one): records what the page's get() did, as a fixed word, in a
 * non-enumerable window property. Never a credential, never page text.
 */
export const WEBAUTHN_PROBE =
  `(()=>{try{const c=navigator.credentials;if(!c||c.${WEBAUTHN_KEY}Wrapped)return;` +
  `const set=(v)=>{try{Object.defineProperty(window,'${WEBAUTHN_KEY}',{value:v,configurable:true,enumerable:false})}catch(e){}};` +
  `const g=c.get.bind(c);Object.defineProperty(c,'${WEBAUTHN_KEY}Wrapped',{value:true});` +
  `c.get=function(o){const p=g(o);if(o&&o.publicKey){set('pending');p.then(()=>set('resolved'),()=>set('rejected'))}return p}}catch(e){}})()`;

/** Read-only: presence of a visible password box, the request state, and which fixed label is on the page. */
export function declineStateExpr(): string {
  const labels = JSON.stringify({ other: DECLINE_OTHER_WAY_LINKS, pwd: DECLINE_PASSWORD_LINKS });
  return `(()=>{const L=${labels};const vis=e=>{const r=e.getBoundingClientRect();const s=getComputedStyle(e);return r.width>0&&r.height>0&&s.visibility!=='hidden'&&s.display!=='none'};` +
    `const pwd=[...document.querySelectorAll('input[type=password]')].some(vis);` +
    `const txt=e=>(e.innerText||e.value||e.getAttribute('aria-label')||'').replace(/\\s+/g,' ').trim().toLowerCase();` +
    `const els=[...document.querySelectorAll('a,button,[role=button],[role=link],input[type=button],input[type=submit],div[tabindex]')].filter(vis);` +
    `const find=list=>{for(const l of list){if(els.some(e=>txt(e)===l))return l}return null};` +
    `return {pwd,req:window.${WEBAUTHN_KEY}||'none',pwdLink:find(L.pwd),otherLink:find(L.other)}})()`;
}

/** Clicks the first visible element whose whole label is exactly `label` (one of the fixed lists), with a user gesture. */
export function declineClickExpr(label: string): string {
  return `(()=>{const vis=e=>{const r=e.getBoundingClientRect();return r.width>0&&r.height>0};` +
    `const txt=e=>(e.innerText||e.value||e.getAttribute('aria-label')||'').replace(/\\s+/g,' ').trim().toLowerCase();` +
    `const e=[...document.querySelectorAll('a,button,[role=button],[role=link],input[type=button],input[type=submit],div[tabindex]')].find(e=>vis(e)&&txt(e)===${JSON.stringify(label)});` +
    `if(!e)return false;e.click();return true})()`;
}

interface DeclineState { pwd: boolean; req: string; pwdLink: string | null; otherLink: string | null }

export async function passkeyDecline(args: unknown, d: PasskeyDeps = REAL_PASSKEY_DEPS): Promise<DeclineResult> {
  const a = (args ?? {}) as { tabId?: unknown; selector?: unknown; reload?: unknown; toPassword?: unknown; timeoutMs?: unknown };
  const clicked: string[] = [];
  let request: DeclineResult["passkeyRequest"] = "none";
  const out = (ok: boolean, passwordShown: boolean, reason?: string): DeclineResult =>
    ({ ok, passwordShown, passkeyRequest: request, clicked, ...(reason ? { reason } : {}) });
  const tabId = typeof a.tabId === "string" ? a.tabId : "";
  const tabRefused = tabRefReason(tabId);
  if (tabRefused) return out(false, false, tabRefused);
  const selector = typeof a.selector === "string" && a.selector ? a.selector : null;
  const reload = a.reload === true;
  if (selector && reload) return out(false, false, "selector_or_reload");
  const toPassword = a.toPassword !== false;
  const wait = clampWait(a.timeoutMs);

  let target: { wsUrl: string };
  try { target = await d.resolveTarget(tabId); } catch (e) {
    const code = (e as { code?: string })?.code;
    return out(false, false, code && ENDPOINT_REASONS.has(code) ? code : "tab_unavailable");
  }
  try {
    return await d.withConn(target.wsUrl, async (send) => {
      if (!(await tabVisible(send))) return out(false, false, "tab_not_visible");
      let scriptId = "";
      try {
        // The new-document script only runs on documents the Page domain sees.
        await send("Page.enable", {});
        const s = await send<{ identifier?: string }>("Page.addScriptToEvaluateOnNewDocument", { source: WEBAUTHN_PROBE, runImmediately: true });
        scriptId = s?.identifier ?? "";
        await send("Runtime.evaluate", { expression: WEBAUTHN_PROBE });
        return await withAuthenticator(send, async () => {
          const noGuard: Guard = async () => {};
          await trigger(send, noGuard, selector, reload);
          const deadline = d.now() + wait;
          let lastClickAt = -Infinity;
          for (;;) {
            let st: DeclineState | null = null;
            try {
              const r = await send<{ result: { value?: DeclineState } }>("Runtime.evaluate", { expression: declineStateExpr(), returnByValue: true });
              st = r?.result?.value ?? null;
            } catch { st = null; /* mid-navigation: read again */ }
            if (st) {
              if (st.req === "pending" || st.req === "rejected" || st.req === "resolved") request = st.req;
              if (st.pwd) return out(true, true);
              if (request === "resolved") return out(false, false, "passkey_used");
              const settled = d.now() - lastClickAt >= 750;
              const label = st.pwdLink ?? st.otherLink;
              if (label && settled) {
                if (!toPassword) return out(true, false);
                if (clicked.length >= MAX_DECLINE_CLICKS) return out(false, false, "no_password_after_fallback");
                try {
                  const c = await send<{ result: { value?: boolean } }>("Runtime.evaluate", { expression: declineClickExpr(label), returnByValue: true, userGesture: true });
                  if (c?.result?.value === true) { clicked.push(label); lastClickAt = d.now(); }
                } catch { /* the click navigated: read again */ }
              }
            }
            if (d.now() >= deadline) return out(false, false, request === "none" ? "no_passkey_request" : request === "pending" ? "passkey_still_pending" : "timeout");
            await d.sleep(Math.max(0, Math.min(POLL_MS, deadline - d.now())));
          }
        });
      } finally {
        if (scriptId) { try { await send("Page.removeScriptToEvaluateOnNewDocument", { identifier: scriptId }); } catch { /* the session closing drops it */ } }
      }
    });
  } catch (e) {
    if (e instanceof Refuse) return out(false, false, e.reason);
    return out(false, false, "tab_unavailable");
  }
}

// ── Manifest entries (registered by tools.ts) ────────────────────────────────

const SELECTOR_DESC =
  "Optional CSS selector the tool clicks (with a user gesture) to start the ceremony, e.g. the site's " +
  "'Create passkey' or 'Sign in with a passkey' button. Without it the page must start the ceremony " +
  "itself within the wait.";
const TIMEOUT_DESC = `Max wait for the ceremony in ms (default ${PASSKEY_WAIT_DEFAULT_MS}, capped at ${PASSKEY_WAIT_MAX_MS}).`;

export const PASSKEY_TOOLS = [
  {
    name: "passkey_register",
    description:
      "Create an AGENT-OWNED passkey on a site and save it to the macOS Keychain as apinj-passkey:<name>, bound " +
      "to <origin>. After an origin match and consent, a virtual WebAuthn authenticator is added to this tab only, " +
      "the optional selector is clicked, and the new credential is read and stored; the authenticator is then " +
      "removed. The tab must be visible (active tab of an unminimised window). The human's own passkeys are not " +
      "used or touched. Returns only {saved, name, origin, rpId} or {saved:false, reason}; never the private key.",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "string", description: "CDP target id of the tab. A bare id is the CDP_BASE browser; `endpoint:<name>/<targetId>` is a browser named in CDP_ENDPOINTS (read-only endpoints refuse)" },
        name: { type: "string", description: "Entry name ([a-z0-9][a-z0-9._-], max 64); stored as apinj-passkey:<name>" },
        origin: { type: "string", description: "The site's origin, e.g. https://example.com; must match the tab" },
        selector: { type: "string", description: SELECTOR_DESC },
        timeoutMs: { type: "number", description: TIMEOUT_DESC },
        replace: { type: "boolean", description: "Overwrite an existing apinj-passkey:<name> entry" },
        rpId: {
          type: "string",
          description: "For a hand-off: the rpId the site registers the passkey for when its create() runs on another " +
            "origin than `origin` (a Microsoft account security page sends the tab to login.microsoft.com: " +
            "rpId 'login.microsoft.com'). Only a credential for exactly this rpId is saved, bound to the origin the " +
            "ceremony ran on. Without it, a passkey for another rpId returns {saved:false, reason:'rp_id_mismatch', rpId}.",
        },
      },
      required: ["tabId", "name", "origin"],
      additionalProperties: false,
    },
    fn: (args: unknown) => passkeyRegister(args),
  },
  {
    name: "passkey_login",
    description:
      "Sign in with a saved AGENT passkey (apinj-passkey:<name>). Behind the same origin gate and consent as the " +
      "password tools, the credential is loaded into a virtual authenticator on this tab only, the optional selector " +
      "is clicked, and the tool waits until the site has used it, then saves the new sign count and removes the " +
      "authenticator. The tab must be visible. Returns only {used, reason?}; never the private key.",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "string", description: "CDP target id of the tab. A bare id is the CDP_BASE browser; `endpoint:<name>/<targetId>` is a browser named in CDP_ENDPOINTS (read-only endpoints refuse)" },
        name: { type: "string", description: "Entry name the passkey was registered under" },
        selector: { type: "string", description: SELECTOR_DESC },
        timeoutMs: { type: "number", description: TIMEOUT_DESC },
        startOrigin: {
          type: "string",
          description: "For a hand-off: the origin the tab is on now when the selector (its Next button) sends it to the " +
            "passkey's own origin, which starts get() on load (login.live.com -> login.microsoft.com). Needs selector.",
        },
        reload: { type: "boolean", description: "Reload the tab instead of clicking a selector: for a page that already started its passkey request (an OS passkey window is open)." },
      },
      required: ["tabId", "name"],
      additionalProperties: false,
    },
    fn: (args: unknown) => passkeyLogin(args),
  },
  {
    name: "passkey_decline",
    description:
      "Get past a passkey-first sign-in page (Microsoft's 'Signing in with your passkey... your device is opening a " +
      "security window', with no password box) without the OS passkey window. An EMPTY virtual authenticator is armed " +
      "on this tab only, so the page's passkey request fails at once as if declined; the tool then clicks the page's " +
      "fallback ('Other ways to sign in', then 'Use your password') until the password box shows. Start it with " +
      "`selector` (the username page's Next, so the request fires with the authenticator already armed) or `reload` " +
      "(a passkey page whose OS window is already open). Types nothing and needs no credential. Then use " +
      "fill_credential {field:'password'}. Returns {ok, passwordShown, passkeyRequest, clicked, reason?}.",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "string", description: "CDP target id of the tab. A bare id is the CDP_BASE browser; `endpoint:<name>/<targetId>` is a browser named in CDP_ENDPOINTS (read-only endpoints refuse)" },
        selector: { type: "string", description: "CSS selector the tool clicks (with a user gesture) after arming, e.g. the username page's Next button" },
        reload: { type: "boolean", description: "Reload the tab after arming instead of clicking (the passkey page is already showing)" },
        toPassword: { type: "boolean", description: "Walk the fallback links to the password box (default true). false: stop once a fallback link shows" },
        timeoutMs: { type: "number", description: TIMEOUT_DESC },
      },
      required: ["tabId"],
      additionalProperties: false,
    },
    fn: (args: unknown) => passkeyDecline(args),
  },
] as const;
