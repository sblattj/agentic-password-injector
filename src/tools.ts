import { createHash, randomBytes } from "node:crypto";
import { CdpError, getLoaderId, getOrigin, resolveTarget, withConn, type Send } from "./cdp.ts";
import { type ConsentOutcome, confirmInjection, confirmSecretInjection, consentTimeoutS, dialogRequired, promptForPassword } from "./consent.ts";
import { PUBLIC_SUFFIXES } from "./domain.ts";
import { originMatches } from "./origin.ts";
import { isValidSecretName, normalizeSaveOrigin } from "./validate.ts";
import { PASSKEY_TOOLS } from "./passkeys.ts";
import { SAVE_TOTP_META } from "./save-totp-schema.ts";
import { confirmKind } from "./consent.ts";
import { extractCode } from "./codes/extract.ts";
import { gmailSource } from "./codes/gmail.ts";
import { messagesSource } from "./codes/messages.ts";
import type { CodeSource } from "./codes/types.ts";
import { tabRefReason } from "./endpoints.ts";
import { SUBMIT_HINTS, submitFallbackMs, submitLogin } from "./submit.ts";
import { GateAbort, PASSTHROUGH_REASONS, fail, gatedOnOrigin, type FillResult, type GateDeps, type Guard } from "./gated.ts";
import { frontTab } from "./front.ts";
import { REFUSED_FRAMES_HINT, scanFrames, type FrameScan } from "./frames.ts";
import { drawHiddenForm, type HiddenFormReport } from "./hiddenForm.ts";
import { VISIBLE_FN, detectLoginFields, inspectField, typeIntoField, type MaybeTyped, type TypeOptions } from "./inject.ts";
import { SECRET_FORMATS, isSecretFormat, shape, type SecretFormat } from "./secret.ts";
import { totpCode } from "./totp.ts";
import { resolveCredential, type Resolved } from "./vault/index.ts";
import {
  isCodeOnly, isStorablePassword, isStorableUsername, keychainExisting, keychainHasTotp, keychainSecret, keychainStore,
  keychainSiblingHosts, keychainTotpEntry, keychainTotpName, keychainTotpNameForLogin, keychainTotpSeed, siteOf, type EntryStamp, type NewCredential, type SecretEntry, type TotpEntry,
} from "./vault/keychain.ts";
import { siblingHint, siblingOrigins } from "./siblings.ts";
import type { Cred } from "./vault/chromium.ts";

export interface ToolSchema { name: string; description: string; inputSchema: Record<string, unknown>; }
export const MANIFEST: ToolSchema[] = [];
export const TOOLS: Record<string, (args: unknown) => Promise<unknown>> = {};

// ── Injected dependencies ────────────────────────────────────────────────────
// Every side-effecting collaborator goes through this record so the security
// gate can be tested without a live browser, a live vault, or a real dialog.
/** A vault read: async in production, plain values from test doubles. Callers always await it. */
type Awaitable<T> = T | Promise<T>;

export interface Deps {
  resolveCredential: (domain: string, opts: { name?: string }) => Promise<Resolved>;
  resolveTarget: (tabId: string) => Promise<{ wsUrl: string; url: string }>;
  withConn: <T>(wsUrl: string, fn: (send: Send) => Promise<T>) => Promise<T>;
  /** Issue #26: front a hidden tab for one retry of a dropped fill (see `GateDeps.front`). Absent = never fronted. */
  front?: GateDeps["front"];
  getOrigin: (send: Send) => Promise<string>;
  /** Browser-side identity of the CURRENT document load — the anti-TOCTOU token. */
  getLoaderId: (send: Send) => Promise<string>;
  /** Keychain-only, by NAME. A named secret must never resolve through a browser store — see `fillSecret`. */
  resolveSecret: (name: string) => Promise<SecretEntry | null>;
  /** Prompts with the credential's BOUND origin; the caller domain is context only. */
  confirmInjection: (boundOrigin: string, username: string, requestedDomain: string) => Promise<boolean | ConsentOutcome>;
  /** Prompts with the BOUND origin and the entry name — what is typed, and where. */
  confirmSecret: (boundOrigin: string, secretName: string) => Promise<boolean | ConsentOutcome>;
  detectLoginFields: (send: Send) => Promise<{ user?: string; pass?: string; ambiguous?: boolean }>;
  /** `guard` is re-asserted INSIDE, immediately before the keystroke (M3). */
  typeIntoField: (send: Send, selector: string, value: string, guard?: Guard, opts?: TypeOptions) => Promise<void>;
  probeFields: (send: Send, attr: string, token: string, opts?: ProbeOptions) => Promise<FieldInfo[]>;
  /** The resolved field's type and visibility. Never its value. */
  inspectField: (send: Send, selector: string) => Promise<{ type: string; visible: boolean; textBox?: boolean } | null>;
  totpCode: (seed: string) => string;
  keychainHasTotp: (name: string) => Awaitable<boolean>;
  /** `seen` (from `keychainTotpEntry`): throws `vault_error` when the entry is not that one any more. */
  keychainTotpSeed: (name: string, seen?: EntryStamp | null) => Awaitable<string | null>;
  /**
   * The `apinj-totp:<name>` entry's STORED fill-origin mapping (issue #10):
   * attributes only. Optional so older test doubles keep the old behaviour.
   */
  keychainTotpEntry?: (name: string, account?: string) => Awaitable<TotpEntry | null>;
  /**
   * Issue #27: the `apinj-totp:` entry name that holds the seed for (domain, name):
   * the exact name first, then `<site>-<name>` aliases whose stored account is
   * `name`. Attributes only. Absent = the exact name (`name ?? domain`).
   */
  keychainTotpName?: (domain: string, name?: string) => Awaitable<string | null>;
  /**
   * Issue #28: with no `name`, the entry holding the seed of the login the domain
   * resolved to (account must be its username, stored origin on its site).
   */
  keychainTotpNameForLogin?: (domain: string, username: string, credOrigin: string) => Awaitable<string | null>;
  /**
   * The credential's stored sibling-host list (issue #12), keyed by its SAVED
   * origin, attributes only. Optional so older test doubles keep the old
   * behaviour; every entry is re-checked by `siblingOrigins` before use.
   */
  siblingHosts?: (savedOrigin: string) => Awaitable<string[]>;
  /** Where a mapped fill is logged. Defaults to stderr (the MCP server's log). */
  log?: (line: string) => void;
  /** Waits between submit checks (login's requestSubmit fallback). Defaults to a real timer. */
  sleep?: (ms: number) => Promise<void>;
  /**
   * A hidden tab whose sign-in page drew nothing: emulate focus briefly so it
   * draws (src/hiddenForm.ts). Optional so older test doubles keep the old
   * behaviour; undefined back means the page was not hidden and blank.
   */
  drawHiddenForm?: (send: Send) => Promise<HiddenFormReport | undefined>;
  /** The frames of the tab's own origin a field may be looked for in (src/frames.ts). Absent = top document only. */
  scanFrames?: (send: Send, guard: Guard, bound: string) => Promise<FrameScan>;
}

const realSleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

export const REAL_DEPS: Deps = {
  resolveCredential,
  resolveSecret: keychainSecret,
  resolveTarget,
  withConn,
  front: (tabId, send) => frontTab(tabId, send),
  getOrigin,
  getLoaderId,
  // Auto-approve unless the user opted into the dialog (`APINJ_CONFIRM=1`).
  confirmInjection: async (origin, u, requested) => !dialogRequired() || confirmInjection(origin, u, requested),
  confirmSecret: async (origin, name) => !dialogRequired() || confirmSecretInjection(origin, name),
  detectLoginFields,
  typeIntoField,
  probeFields,
  inspectField,
  totpCode: (seed) => totpCode(seed),
  keychainHasTotp,
  keychainTotpSeed: (name, seen) => keychainTotpSeed(name, {}, seen),
  keychainTotpEntry: (name, account) => keychainTotpEntry(name, {}, account),
  keychainTotpName: (domain, name) => keychainTotpName(domain, name),
  keychainTotpNameForLogin: (domain, username, origin) => keychainTotpNameForLogin(domain, username, origin),
  siblingHosts: (savedOrigin) => keychainSiblingHosts(savedOrigin),
  log: (line) => console.error(line),
  drawHiddenForm: (send) => drawHiddenForm(send),
  scanFrames,
};

// ── Shapes ───────────────────────────────────────────────────────────────────
// A reason is always one of a fixed vocabulary. Raw error text NEVER escapes a
// tool, because a decrypt/keychain error message can carry fragments of state we
// have not audited. Distinct reasons keep "vault is locked" from ever reading
// like "that password was wrong".
/**
 * The origin a credential is BOUND to. Never derived from the caller-supplied
 * domain: doing so would make the gate compare the tab against a value the caller
 * chose, i.e. no binding at all — `login({domain:"evil.com", name:"mybank"})` on
 * evil.com would pass. Browser creds always carry a real origin; Keychain creds carry
 * whatever was stored in the entry's comment attribute, and an empty one FAILS
 * CLOSED at the call site with `no_origin_binding`.
 */
function savedOriginFor(cred: Cred): string {
  return cred.origin;
}

// ── Caller-supplied domain validation ────────────────────────────────────────
// `PUBLIC_SUFFIXES` (imported from ./domain.ts) is the list of suffixes that are
// only ever the TAIL of a registrable name. A lookup keyed on one of them matches
// EVERY saved login under it, which is how `list_credentials({domain:"com"})`
// turned a metadata-only, consent-free tool into a bank-enumeration oracle (I3):
// sweep `com`/`net`/`co.uk`/… and learn which institutions the user banks with,
// under which usernames, with no dialog and no origin gate — prime material for a
// follow-on phishing prompt.
//
// The DATA is shared with the vault-side guard; the FUNCTIONS stay separate, so a
// bug in either check is still caught by the other.

const LABEL_RE = /^(?:xn--)?[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/;

/**
 * Is `domain` a plausible REGISTRABLE domain the caller may look up?
 *
 * Deliberately syntactic and conservative. It is not trying to prove the domain
 * exists — it is closing the entry point so a caller cannot hand the vault a key
 * that matches everything. The vault's own `hostMatches` is tightened separately
 * as defence in depth; neither is allowed to be the only guard.
 */
export function isValidDomain(raw: string): boolean {
  const d = raw.trim().toLowerCase();
  if (!d || d.length > 253) return false;
  // No scheme, port, path, credentials, wildcard or whitespace — a domain only.
  if (/[^a-z0-9.-]/.test(d)) return false;
  if (d.startsWith(".") || d.endsWith(".") || d.includes("..")) return false;
  const labels = d.split(".");
  // A single label is either a bare TLD ("com") or a hostname with no registrable
  // part; both match far too much to be a credential key.
  if (labels.length < 2) return false;
  if (labels.some((l) => !l || l.length > 63 || !LABEL_RE.test(l))) return false;
  // The TLD must look like a TLD: alphabetic (or punycode), at least two chars.
  const tld = labels[labels.length - 1];
  if (tld.length < 2 || !(/^[a-z]+$/.test(tld) || tld.startsWith("xn--"))) return false;
  // "co.uk" is a suffix, not a site.
  if (PUBLIC_SUFFIXES.has(d)) return false;
  return true;
}

/** Maps a thrown vault error onto a fixed reason code without leaking its message. */
function secretFailReason(e: unknown): string {
  const code = (e as CdpError)?.code;
  return code === "vault_locked" || code === "decrypt_failed" || code === "vault_error" ? code : "decrypt_failed";
}

/**
 * A vault that ERRORED is not a vault that came back empty. A Keychain access
 * denial or a browser `Login Data` SQLITE_BUSY must never present as `not_found`,
 * which reads like "you have no such credential" and invites a retry loop.
 */
function vaultFailReason(e: unknown): string {
  return (e as CdpError)?.code === "vault_locked" ? "vault_locked" : "vault_error";
}

/**
 * Resolve → connect → **origin-check** → consent → gate → **re-check before every
 * keystroke**.
 *
 * INVARIANT #1: the live origin is read from the tab (never cached, never taken
 * from the target list URL) and compared BEFORE `confirmInjection` is called, so
 * a mismatched tab cannot even raise a dialog — an attacker-controlled page must
 * not be able to make the user answer a prompt about someone else's domain.
 *
 * INVARIANT #1b (C1): the check is repeated immediately before EVERY keystroke.
 * `confirmInjection` is an osascript dialog that waits up to
 * `APINJ_CONSENT_TIMEOUT_S` (default 25 s), so a single pre-dialog check leaves
 * a window of that length in which the tab can be
 * navigated away — by a page timer, a meta-refresh, a frame navigating the top,
 * or, most directly, the same prompt-injected model issuing `navigate_page`
 * through its own browser MCP. The user truthfully approved `mybank.com`; the
 * password landed on `evil.com`. Re-checking the captured STRING (what
 * `decideGate` does) authorises nothing new, so `guard` re-reads the LIVE origin
 * and compares the main frame's `loaderId` — a same-origin string can survive a
 * navigation, and an in-flight cross-origin load can commit between an origin
 * read and the keystroke, but any document commit mints a new loaderId. Both must
 * be unchanged; anything else aborts BEFORE the keystroke with
 * `navigated_during_consent`.
 */
async function gated(
  d: Deps,
  args: { tabId?: unknown; domain?: unknown; name?: unknown },
  run: (send: Send, cred: Cred, guard: Guard, boundOrigin: string, viaSibling: boolean) => Promise<FillResult>,
  consent?: (cred: Cred, boundOrigin: string) => Promise<boolean | ConsentOutcome>,
  /**
   * Extra origins from a STORED mapping (fill_totp only). Never from call args.
   * Runs once, after the credential resolved and before any connection; a
   * throw is a vault fault and ends the fill with its reason.
   */
  alsoAllow: (cred: Cred) => Awaitable<string[]> = () => [],
  /** Issue #15: this fill types the PASSWORD, so a code-only entry is refused. */
  opts: { needsPassword?: boolean } = {},
): Promise<FillResult> {
  const tabId = typeof args.tabId === "string" ? args.tabId : "";
  const domain = typeof args.domain === "string" ? args.domain : "";
  const name = typeof args.name === "string" ? args.name : undefined;
  const tabRefused = tabRefReason(tabId);
  if (tabRefused) return fail(tabRefused);
  // A MISSING argument and a BAD argument are different mistakes, and neither is
  // `not_found` — that reads as "no such credential" and sends the caller hunting
  // for a vault entry that was never the problem.
  if (!domain) return fail("domain_required");
  if (!isValidDomain(domain)) return fail("bad_domain");

  let r: Resolved;
  try { r = await d.resolveCredential(domain, { name }); }
  catch (e) { return fail(vaultFailReason(e)); }
  if ("found" in r) return fail("not_found");
  const cred = r.cred;

  // Fail closed before anything else: a credential with no bound origin cannot be
  // gated, so it is not injectable. Checked here, ahead of the connection and the
  // dialog, so an unbound credential can never raise a prompt.
  const savedOrigin = savedOriginFor(cred);
  if (!savedOrigin) return fail("no_origin_binding");
  // Issue #15: a code-only entry has no password. Refused here, beside the
  // binding check, so a password path never connects, prompts or reads for it.
  if (opts.needsPassword && cred.codeOnly) return fail("no_password");

  // Issue #12: the credential's stored sibling-host list, keyed by its SAVED
  // origin (never by `domain` or `name`, which the caller chose). Every entry is
  // re-checked here: same registrable domain, exact https host, or dropped.
  // A fault reading the list must not break a fill on the saved origin itself,
  // so it is remembered and reported only if the tab then fails to match.
  let siblings: string[] = [];
  let listed: string[] = [];
  let siblingFault: unknown = null;
  if (d.siblingHosts) {
    try { listed = await d.siblingHosts(savedOrigin); siblings = siblingOrigins(savedOrigin, listed); }
    catch (e) { siblingFault = e; }
  }
  let extra: string[];
  try { extra = await alsoAllow(cred); }
  catch (e) { return fail(vaultFailReason(e)); }
  const primary = [savedOrigin, ...extra];
  const isSibling = (bound: string) => !primary.some((o) => originMatches(bound, o)) && siblings.some((o) => originMatches(bound, o));

  // The human authorises the BOUND origin — the same value the gate enforces.
  const res = await gatedOnOrigin(
    d, tabId, [...primary, ...siblings],
    // The dialog names the origin the tab actually matched: for a mapped TOTP
    // fill that is the mapped origin, for a sibling the sibling host, which is
    // where the value will land.
    consent ? (bound) => consent(cred, bound) : (bound) => d.confirmInjection(bound, cred.username, domain),
    async (send, guard, bound) => {
      const viaSibling = isSibling(bound);
      const out = await run(send, cred, guard, bound, viaSibling);
      if (!viaSibling || !out.filled) return out;
      // A sibling fill is never silent: one stderr line per use, names only, and
      // the result says which host the rule matched.
      const host = new URL(bound).hostname;
      (d.log ?? ((l: string) => console.error(l)))(
        `[agentic-password-injector] sibling host ${host} matched the stored list for ${savedOrigin}`,
      );
      return { ...out, siblingHost: host };
    },
    // Issue #20: a same-site tab that is not listed says how a person lists it.
    (tabOrigin) => siblingHint(tabOrigin, savedOrigin, listed),
  );
  if (siblingFault && res.reason === "origin_mismatch") return fail(vaultFailReason(siblingFault));
  return res;
}

// ── list_credentials ─────────────────────────────────────────────────────────
export interface CredentialMeta {
  origin: string; username: string; backend: string; has_totp: boolean;
  /** Issue #12: the stored sibling hosts that pass the checks. Present only when there are some. */
  sibling_hosts?: string[];
  /** Issue #15: present (true) only for a code-only entry: it fills emailed/texted codes, never a password. */
  code_only?: true;
}

/** Metadata only — no password, no seed, no getSecret call. */
export async function listCredentials(args: unknown, d: Deps = REAL_DEPS): Promise<{ credentials: CredentialMeta[]; reason?: string }> {
  const a = (args ?? {}) as { domain?: unknown; name?: unknown };
  const domain = typeof a.domain === "string" ? a.domain : "";
  const name = typeof a.name === "string" ? a.name : undefined;
  // The vault backends are lookup-by-domain, not enumerable, so a listing is
  // scoped to a domain rather than dumping every saved login. That scoping is
  // ONLY meaningful if the key cannot match everything — see `isValidDomain`.
  // This tool has no consent dialog and no origin gate (correctly: it is
  // metadata-only), which makes it the cheapest sweep surface in the server, so
  // the validation has to happen here rather than downstream.
  if (!domain) return { credentials: [], reason: "domain_required" };
  if (!isValidDomain(domain)) return { credentials: [], reason: "bad_domain" };
  let r: Resolved;
  try { r = await d.resolveCredential(domain, { name }); }
  catch (e) { return { credentials: [], reason: vaultFailReason(e) }; }
  if ("found" in r) return { credentials: [] };
  // The TOTP probe is a SECOND vault call, and since it learned to distinguish a
  // fault from a miss it can THROW (`vault_locked`) — outside the resolve above's
  // catch. An uncaught throw here escapes the tool as a raw MCP error instead of
  // the fixed reason vocabulary every other path returns, so it is mapped the
  // same way: a locked keychain is a status, not a crash.
  let has_totp: boolean;
  // A backend that knows it from its own metadata (Bitwarden) says so; else the Keychain.
  try { has_totp = r.cred.hasTotp ?? (d.keychainTotpName ? (await totpEntryName(d, domain, name, r.cred)) !== null : await d.keychainHasTotp(name ?? domain)); }
  catch (e) { return { credentials: [], reason: vaultFailReason(e) }; }
  let sibling_hosts: string[] = [];
  if (d.siblingHosts && r.cred.origin) {
    try { sibling_hosts = siblingOrigins(r.cred.origin, await d.siblingHosts(r.cred.origin)).map((o) => new URL(o).hostname); }
    catch (e) { return { credentials: [], reason: vaultFailReason(e) }; }
  }
  return {
    credentials: [{
      // Metadata only, and metadata must still render for an unbound credential —
      // reporting origin "" is how the user SEES that it needs a `-j` origin.
      origin: r.cred.origin,
      username: r.cred.username,
      backend: r.backend,
      has_totp,
      ...(sibling_hosts.length ? { sibling_hosts } : {}),
      ...(r.cred.codeOnly ? { code_only: true as const } : {}),
    }],
  };
}

// ── Field probing ────────────────────────────────────────────────────────────
// The page reports candidate inputs; the CHOICE is made here in Node as a pure
// function, mirroring `chooseFields` in inject.ts. That keeps the selection logic
// unit-testable instead of buried in a serialized expression string.

export interface FieldInfo {
  sel: string; type: string; name: string; id: string;
  placeholder: string; label: string; autocomplete: string; focused: boolean;
}

export const OTP_ATTR = "data-apinj-otp";
export const USER_ATTR = "data-apinj-user";
export const SECRET_ATTR = "data-apinj-secret";

/**
 * Both defaults are the narrow, existing behaviour. `fill_credential` and
 * `fill_totp` keep exactly the candidate set they had: widening it would change
 * which pages they call AMBIGUOUS, and their ambiguity refusals are load-bearing.
 */
export interface ProbeOptions {
  /** Also enumerate inputs inside open shadow roots (see `PIERCE_FN`). */
  deep?: boolean;
  /** Include `type="password"` inputs among the candidates. */
  includePassword?: boolean;
}

// A stamp value must be UNIQUE PER CALL. A shared literal (`="1"`) leaves the
// previous call's attribute on the DOM, so a later probe's selector resolves to
// the STALE element and the code is typed into the wrong field while reporting
// success. Each probe also strips its own prior stamps before re-stamping.
let stampSeq = 0;
export function nextToken(kind: string): string { return `${kind}${++stampSeq}`; }

export function probeExpr(attr: string, token: string, opts: ProbeOptions = {}): string {
  const a = JSON.stringify(attr), t = JSON.stringify(token);
  // The roots to enumerate. Shallow is `[document]` and issues no `'*'` query at
  // all, so the shallow expression is byte-for-byte the shape it always was.
  const roots = opts.deep
    ? `(()=>{const rs=[document];for(let i=0;i<rs.length;i++){let all=[];` +
      `try{all=[...rs[i].querySelectorAll('*')]}catch(_){}` +
      `for(const e of all)if(e.shadowRoot)rs.push(e.shadowRoot)}return rs})()`
    : `[document]`;
  // A password box is excluded by default because the two tools that probe want
  // a NON-password field; `fill_secret` needs them, since a secret whose entry
  // does not say `kind=text` may only ever land in one.
  const typeFilter = opts.includePassword ? `e.type!=='hidden'` : `e.type!=='password'&&e.type!=='hidden'`;
  // `deepActive` matches the deep-activeElement walk in inject.ts's FOCUS_CHECK:
  // with an open shadow root `document.activeElement` is the HOST, so a flat
  // comparison reports `focused:false` for the very field the user is typing in.
  // Issue #19: the label is the aria-label PLUS the text of <label for>, a
  // wrapping <label> and aria-labelledby, so a box whose only hint is a visible
  // "Email or phone number" label is named. Each read is guarded (a missing API or
  // a detached id reads as empty) and the joined text is capped.
  const labelText = `(e=>{const t=[e.getAttribute('aria-label')||''];` +
    `try{for(const l of (e.labels||[]))t.push(l.textContent||'')}catch(_){}` +
    `try{const ids=(e.getAttribute('aria-labelledby')||'').split(/\\s+/).filter(Boolean);` +
    `const r=e.getRootNode&&e.getRootNode();const by=r&&r.getElementById?r:document;` +
    `for(const i of ids){const n=by.getElementById&&by.getElementById(i);if(n)t.push(n.textContent||'')}}catch(_){}` +
    `return t.join(' ').replace(/\\s+/g,' ').trim().slice(0,200)})`;
  const deepActive = `(()=>{let x=document.activeElement;` +
    `while(x&&x.shadowRoot&&x.shadowRoot.activeElement)x=x.shadowRoot.activeElement;return x})()`;
  return `(()=>{const rts=${roots};` +
    `rts.forEach(r=>{try{r.querySelectorAll('['+${a}+']').forEach(e=>e.removeAttribute(${a}))}catch(_){}});` +
    // Same honest visibility test as the password path: `offsetParent` alone lets
    // an opacity:0 / 0x0 decoy earlier in DOM order win, and this probe feeds the
    // username, the live OTP code and now a named secret.
    `const vis=${VISIBLE_FN};const act=${deepActive};const lbl=${labelText};` +
    `const els=rts.flatMap(r=>[...r.querySelectorAll('input')]).filter(e=>vis(e)&&${typeFilter});` +
    `return els.map((e,i)=>{const v=${t}+'-'+i;e.setAttribute(${a},v);` +
    `return {sel:'['+${a}+'=\"'+v+'\"]',type:e.type||'text',name:e.name||'',id:e.id||'',` +
    `placeholder:e.placeholder||'',label:lbl(e),` +
    `autocomplete:e.autocomplete||'',focused:e===act}})})()`;
}

export async function probeFields(send: Send, attr: string, token: string, opts: ProbeOptions = {}): Promise<FieldInfo[]> {
  const r = await send<{ result: { value?: FieldInfo[] } }>("Runtime.evaluate", {
    expression: probeExpr(attr, token, opts),
    returnByValue: true,
  });
  return r?.result?.value ?? [];
}

const text = (f: FieldInfo) => `${f.name} ${f.id} ${f.placeholder} ${f.label}`;

// Deliberately NOT matching a bare "code": "Zip code" and "Promo code" are
// ordinary fields that routinely precede the real OTP box in DOM order, and
// typing a live one-time code into one is a disclosure, not a typo.
const OTP_RE = /one.?time|\botp|\btotp|2fa|two.?factor|\bmfa\b|verification.?code|authenticat|auth.?code|security.?code|passcode/i;

export function chooseOtpField(f: FieldInfo[]): string | null {
  const explicit = f.find((x) => x.autocomplete === "one-time-code");
  if (explicit) return explicit.sel;
  const named = f.find((x) => OTP_RE.test(text(x)));
  if (named) return named.sel;
  const focused = f.find((x) => x.focused);
  if (focused) return focused.sel;
  return f.length === 1 ? f[0].sel : null;
}

// Issue #19: `phone` without word boundaries (`phonenumber`, `phone_number`,
// "Email or phone number"), plus `mobile` and `msisdn`.
const USER_RE = /user|e-?mail|login|ident|account|phone|mobile|msisdn/i;

/** Words that say a box is for something other than a sign-in identifier. */
const NOT_USER_RE = /search|query|promo|coupon|voucher|gift.?card|zip|postal|post.?code|captcha/i;
/** Bare names sites give their search box. */
const NOT_USER_NAMES = new Set(["q", "s", "k", "kw", "keyword", "keywords"]);

/** The box types a username, email or phone number can be typed into (issue #19: tel too). */
const USERNAME_TYPES = new Set(["text", "email", "tel"]);

/** The autocomplete tokens that name a sign-in identifier, in order of preference. */
const USER_AUTOCOMPLETE = ["username", "email", "tel"] as const;

export function chooseUsernameField(f: FieldInfo[]): string | null {
  // Issue #19: only boxes a username can be typed into. A "remember my username"
  // checkbox matches the naming rule but must never receive the username.
  // A box that says it is for something else (site search, a promo code, a postal
  // code) is never a candidate either. Without this, a hidden sign-in page whose
  // form had not drawn yet offered its header search box as the SOLE box, the
  // username was typed into it and the call reported success (issue #19).
  const boxes = f.filter((x) => USERNAME_TYPES.has(x.type) && !NOT_USER_RE.test(text(x)) && !NOT_USER_NAMES.has(x.name.toLowerCase()));
  // autocomplete is a token list ("username webauthn", "section-a email"), so
  // match a token, not the whole string.
  const tokens = (x: FieldInfo) => (x.autocomplete || "").toLowerCase().split(/\s+/);
  for (const t of USER_AUTOCOMPLETE) {
    const explicit = boxes.find((x) => tokens(x).includes(t));
    if (explicit) return explicit.sel;
  }
  const named = boxes.find((x) => USER_RE.test(text(x)));
  if (named) return named.sel;
  // Last resort: accept an UNLABELLED input only when it is the sole candidate.
  // Taking the first one in DOM order would type the username into a site-search
  // or promo-code box that happens to render earlier — the same
  // wrong-field-reported-as-success shape the OTP stamp fix closed. Ambiguity
  // must refuse, not guess.
  return boxes.length === 1 ? boxes[0].sel : null;
}

/** Two or more boxes that could be the one asked for, and no way to tell. Search and promo boxes do not count. */
const unclear = (f: FieldInfo[]): typeof UNCLEAR | null =>
  f.filter((x) => (USERNAME_TYPES.has(x.type) || x.type === "number") && !NOT_USER_RE.test(text(x)) && !NOT_USER_NAMES.has(x.name.toLowerCase())).length > 1 ? UNCLEAR : null;

/**
 * A chooser without its last resort (a lone or a focused box): two blank boxes
 * are added, so only one that is labelled for the job can win. For frames, where
 * a chat or comment box is as likely as a sign-in form.
 */
function chooseLabelled(f: FieldInfo[], choose: (f: FieldInfo[]) => string | null): string | null {
  const blank = (i: number): FieldInfo => ({ sel: `blank-${i}`, type: "text", name: "", id: "", placeholder: "", label: "", autocomplete: "", focused: false });
  const s = choose([...f.map((x) => ({ ...x, focused: false })), blank(0), blank(1)]);
  return s && f.some((x) => x.sel === s) ? s : null;
}

/**
 * Which field a NAMED SECRET may be auto-detected into. Sole candidate, or
 * refuse.
 *
 * Unlike `chooseOtpField` there is deliberately NO naming heuristic and NO
 * focus tiebreak. An OTP box announces itself (`autocomplete="one-time-code"`,
 * "verification code") and the code it holds expires in thirty seconds. An SSN
 * announces nothing, and does not expire — the cost of guessing wrong is the
 * value rendered in a visible box on a page the human trusts, which is precisely
 * what the default `sel=deny` exists to prevent. Focus is worse than useless
 * here: it is one line of attacker JavaScript on the matched origin, so honouring
 * it would hand back the field control the caller was refused.
 *
 * Sole-candidate is the one rule an attacker cannot exploit in that direction:
 * adding an input creates AMBIGUITY, and ambiguity refuses. A real identity form
 * has many text boxes and will therefore refuse — correctly. That is what
 * `sel=allow` is for, and setting it is a human's decision.
 */
export function chooseSecretField(
  f: FieldInfo[],
  opts: { kindText: boolean },
): { sel?: string; ambiguous?: boolean } {
  // `f` is already visible-only and non-hidden. Without `kind=text` a secret may
  // land in a password box and nowhere else — the same protection `chooseFields`
  // gets for free by keying on `type === "password"`.
  const cands = opts.kindText ? f : f.filter((x) => x.type === "password");
  if (cands.length === 0) return {};
  if (cands.length > 1) return { ambiguous: true };
  return { sel: cands[0].sel };
}

// ── fill_credential ──────────────────────────────────────────────────────────
export async function fillCredential(args: unknown, d: Deps = REAL_DEPS): Promise<FillResult> {
  const a = (args ?? {}) as { field?: unknown; events?: unknown };
  const field = a.field === "username" || a.field === "password" ? a.field : null;
  if (!field) return fail("bad_field");
  const events = Boolean(a.events);

  return gated(d, (args ?? {}) as any, async (send, cred, guard, bound) => {
    // Gate on the REQUESTED field only. Identifier-first flows (Google, Microsoft)
    // show a username box with no password field on the page yet — demanding a
    // password field here would break the exact case per-field filling exists for.
    if (field === "username") {
      const at = await findField(send, guard, bound, d, async (send, inFrame) => {
        const fields = await d.detectLoginFields(send);
        // detectLoginFields anchors on the password input, so it yields nothing at
        // all on an identifier-first page; probe for the username box directly.
        let s = fields.user ?? null;
        const pick = async (opts?: ProbeOptions) => {
          const f = await (opts ? d.probeFields(send, USER_ATTR, nextToken("user"), opts) : d.probeFields(send, USER_ATTR, nextToken("user")));
          if (inFrame) return chooseLabelled(f, chooseUsernameField);
          const c = chooseUsernameField(f);
          if (!c && unclear(f)) boxesUnclear = true;
          return c;
        };
        let boxesUnclear = false;
        if (!s) s = await pick();
        // Issue #14: a username-first page whose only box lives in an OPEN shadow
        // root (a design-system `<x-input>`). Light DOM first, as before; only when
        // it yields no answer does the probe cross open roots, with the same
        // chooser, so a lone unlabelled box still needs to be the sole candidate.
        if (!s) s = await pick({ deep: true });
        return s ?? (boxesUnclear ? UNCLEAR : null);
      }, { drawHidden: true });
      if (!at.found) return notFound("no_username_field", at);
      const sel = at.found;
      // No secret is read here, so ask: the user name of an entry that has moved on is not typed either.
      try { await cred.assertSame?.(); } catch (e) { return fail(vaultFailReason(e)); }
      return typeInto(at, async (type) => {
        await type("username", (send, guard) => d.typeIntoField(send, sel, cred.username, guard, { events, kind: "username" }));
        return { filled: true };
      });
    }

    const at = await findField(send, guard, bound, d, (send) => detectPasswordForm(send, d), { drawHidden: true });
    if (at.found?.ambiguous) return fail("ambiguous_password_field");
    const pass = at.found?.pass;
    if (!pass) return notFound("no_password_field", at);
    let secret: string;
    try { secret = await cred.getSecret(); } catch (e) { return fail(secretFailReason(e)); }
    try {
      return await typeInto(at, async (type) => {
        await type("password", (send, guard) => d.typeIntoField(send, pass, secret, guard, { events, kind: "password" }));
        return { filled: true };
      });
    } finally { secret = ""; }
  }, undefined, undefined, { needsPassword: field === "password" });
}

// ── hidden tab, blank page ───────────────────────────────────────────────────
/**
 * Find a field; when there is none and the tab is hidden with a blank page, let
 * `drawHiddenForm` emulate focus for a moment and find once more. A miss after
 * that carries the hint (cause and fix), so the caller sees why, not just
 * `no_password_field`. A page that is not hidden and blank costs one probe.
 */
async function findOnHiddenPage<T>(send: Send, d: Deps, find: () => Promise<T | null>): Promise<{ found: T | null; hint?: string }> {
  const first = await find();
  if (first !== null || !d.drawHiddenForm) return { found: first };
  const report = await d.drawHiddenForm(send).catch(() => undefined);
  if (!report) return { found: null };
  const again = report.drawn ? await find() : null;
  return again !== null ? { found: again } : { found: null, hint: report.hint };
}

// ── top document, then frames ───────────────────────────────────────────────

/** A found field and where it is: the tab's own `send`/`guard`, or a frame's. */
interface Found<T> { found: T | null; send: Send; guard: Guard; inFrame: boolean; reason?: string; hint?: string; refusedFrames?: string[] }

/** The page itself has boxes, and nothing says which one: a refusal, as always. A frame is not the way out of it. */
const UNCLEAR = Symbol("unclear");

/**
 * Look in the top document first, exactly as before frames were searched. Only
 * when it has no answer, look in each frame of the page's own origin
 * (src/frames.ts). Two frames that both answer is a refusal, not a guess.
 */
async function findField<T>(
  send: Send, guard: Guard, bound: string, d: Deps, find: (send: Send, inFrame: boolean) => Promise<T | null | typeof UNCLEAR>,
  opts: { drawHidden?: boolean } = {},
): Promise<Found<T>> {
  let refused: string[] = [];
  const look = async (): Promise<Found<T> | null> => {
    const top = await find(send, false);
    if (top === UNCLEAR) return { found: null, send, guard, inFrame: false };
    if (top !== null) return { found: top, send, guard, inFrame: false };
    if (!d.scanFrames) return null;
    const scan = await d.scanFrames(send, guard, bound);
    refused = scan.refused;
    if (scan.tooMany) return { found: null, send, guard, inFrame: true, reason: "too_many_frames" };
    const hits: Found<T>[] = [];
    for (const p of scan.places) {
      let v: T | null | typeof UNCLEAR;
      // A frame that changed while it was read could be a second match: refuse, do not skip it.
      try { v = await find(p.send, true); }
      catch { return { found: null, send, guard, inFrame: true, reason: "frame_changed" }; }
      if (v !== null && v !== UNCLEAR) hits.push({ found: v, send: p.send, guard: p.guard, inFrame: true });
    }
    return hits.length > 1 ? { found: null, send, guard, inFrame: true, reason: "ambiguous_frame" } : hits[0] ?? null;
  };
  const { found, hint } = opts.drawHidden ? await findOnHiddenPage(send, d, look) : { found: await look(), hint: undefined };
  if (found) return found;
  const why = refused.length ? { refusedFrames: refused, hint: hint ? `${hint} ${REFUSED_FRAMES_HINT}` : REFUSED_FRAMES_HINT } : { hint };
  return { found: null, send, guard, inFrame: false, ...why };
}

function notFound(reason: string, at: Found<unknown>): FillResult {
  const r = failWithHint(at.reason ?? reason, at.hint);
  return at.refusedFrames ? { ...r, refusedFrames: at.refusedFrames } : r;
}

type TypedField = NonNullable<FillResult["typed"]>[number];
const MAY_HAVE_TYPED_HINT =
  "The value named in mayHaveTyped was sent before the fill stopped, so the page may have taken it. Look at the page before trying again.";
type TypeStep = (field: TypedField, put: (send: Send, guard: Guard) => Promise<void>) => Promise<void>;

/**
 * Runs the keystrokes of one fill, a guard before each. In the top document a
 * failure is thrown on, as always. In a frame the answer also says how far the
 * fill got: the names of the fields already typed, never a value.
 */
async function typeInto(at: Found<unknown>, run: (type: TypeStep) => Promise<FillResult>): Promise<FillResult> {
  const typed: TypedField[] = [];
  let typing = null as TypedField | null;
  try {
    const r = await run(async (field, put) => {
      typing = field;
      await at.guard();
      await put(at.send, at.guard);
      typing = null;
      typed.push(field);
    });
    return at.inFrame && r.filled ? { ...r, inFrame: true } : r;
  } catch (e) {
    if (!at.inFrame || !typing) throw e;
    const code = e instanceof GateAbort ? e.reason : (e as CdpError)?.code;
    // A dead execution context or element: the frame's document is gone.
    const sent = (e as MaybeTyped)?.maybeTyped === true;
    const reason = code === "cdp_error" ? "frame_changed" : code && PASSTHROUGH_REASONS.has(code) ? code : "tab_unavailable";
    return { ...fail(reason), inFrame: true, typed, ...(sent ? { mayHaveTyped: typing, hint: MAY_HAVE_TYPED_HINT } : {}) };
  }
}

/** A caller's selector as a `findField` lookup. In a frame the field must also be visible: nobody can see it is wrong. */
const bySelector = (d: Deps, tab: Send, selector: string) => async (send: Send): Promise<string | null> => {
  if (!d.scanFrames) return selector;
  const info = await d.inspectField(send, selector);
  return info && (send === tab || (info.visible && info.textBox !== false)) ? selector : null;
};

/** Detection for the password paths: a miss is null, an ambiguity is an answer (it must refuse, not retry). */
async function detectPasswordForm(send: Send, d: Deps) {
  const f = await d.detectLoginFields(send);
  return f.pass || f.ambiguous ? f : null;
}

const failWithHint = (reason: string, hint?: string): FillResult => (hint ? { ...fail(reason), hint } : fail(reason));

// ── login ────────────────────────────────────────────────────────────────────
/** One origin check, ONE consent dialog, then username + password + optional submit. */
export async function login(args: unknown, d: Deps = REAL_DEPS): Promise<FillResult> {
  const submit = Boolean((args as { submit?: unknown } | null)?.submit);
  const events = Boolean((args as { events?: unknown } | null)?.events);
  return gated(d, (args ?? {}) as any, async (send, cred, guard, bound) => {
    const at = await findField(send, guard, bound, d, (send) => detectPasswordForm(send, d), { drawHidden: true });
    if (at.found?.ambiguous) return fail("ambiguous_password_field");
    const { user, pass } = at.found ?? {};
    if (!pass) return notFound("no_password_field", at);

    let secret: string;
    try { secret = await cred.getSecret(); } catch (e) { return fail(secretFailReason(e)); }
    let done: FillResult;
    try {
      // A guard before EACH keystroke, not one before the pair: the username fill
      // is itself a round-trip the page can navigate under.
      done = await typeInto(at, async (type) => {
        if (user) await type("username", (send, guard) => d.typeIntoField(send, user, cred.username, guard, { events, kind: "username" }));
        await type("password", (send, guard) => d.typeIntoField(send, pass, secret, guard, { events, kind: "password" }));
        return { filled: true };
      });
    } finally {
      secret = ""; // drop the plaintext the moment the keystrokes are out
    }
    if (!done.filled) return done;

    if (submit) {
      // The fill was itself several round-trips; a navigation that lands after
      // the password and before the click would have this `.click()` fire on an
      // attacker document (no secret at risk, but the human authorised a submit
      // on THEIR bank, not a click on whatever replaced it). Guard, then click.
      // What counts as submitted, and when a second step may run: src/submit.ts.
      try {
        await at.guard();
        return { ...done, ...(await submitLogin(at.send, at.guard, d.sleep ?? realSleep, submitFallbackMs(), pass)) };
      } catch (e) {
        // In a frame the fill is already reported as done: say so, not `filled:false`.
        if (!at.inFrame) throw e;
        return { ...done, submitted: false, reason: "submit_unconfirmed", hint: SUBMIT_HINTS.submit_unconfirmed };
      }
    }
    return { ...done, submitted: false };
  }, undefined, undefined, { needsPassword: true });
}

// ── fill_totp ────────────────────────────────────────────────────────────────

/** The one-time-code box: the caller's selector, else the chooser. A selector nothing matches still fails at the top document, as before. */
async function findCodeBox(send: Send, guard: Guard, bound: string, d: Deps, selector: string | null): Promise<Found<string>> {
  if (!selector) return findField(send, guard, bound, d, async (s, inFrame) => {
    const f = await d.probeFields(s, OTP_ATTR, nextToken("otp"));
    // In a frame only a box that says it takes a code; a lone or focused one is not enough.
    return inFrame ? chooseLabelled(f, chooseOtpField) : chooseOtpField(f) ?? unclear(f);
  });
  const at = await findField(send, guard, bound, d, bySelector(d, send, selector));
  return at.found || at.reason ? at : { ...at, found: selector };
}

export async function fillTotp(args: unknown, d: Deps = REAL_DEPS): Promise<FillResult> {
  const a = (args ?? {}) as { selector?: unknown; domain?: unknown; name?: unknown };
  const selector = typeof a.selector === "string" && a.selector ? a.selector : null;
  const domain = typeof a.domain === "string" ? a.domain : "";
  const name = typeof a.name === "string" ? a.name : undefined;
  let entryName = name ?? domain;
  let mapped: string[] = [];
  /** The entry the seed must still come from: null when there was none, undefined when this vault cannot say. */
  let seen: EntryStamp | null | undefined;

  // Which `apinj-totp:` entry, and its STORED mapping (issue #10: the enrol
  // confirm box often sits on another origin than the login; the entry may carry
  // where it was enrolled plus `fill=` origins a human added). Both are read
  // after the credential resolved (issue #28 needs its username), before any
  // connection, attributes only, and never from `args`: a caller-chosen fill
  // origin would let a steered model aim a live code at any page. A vault fault
  // here is a fault (gated returns its reason), not "no seed" or "no mapping".
  // A backend that holds the seed with the login (Bitwarden) uses neither.
  const pickEntry = async (cred: Cred): Promise<string[]> => {
    if (cred.getTotpSeed || !isValidDomain(domain)) return [];
    if (d.keychainTotpName) entryName = (await totpEntryName(d, domain, name, cred)) ?? entryName;
    if (d.keychainTotpEntry) {
      // An entry that was picked by its account (an alias, or the resolved login's own) is read by it, and the
      // latter must still be for the login's site: it can have changed since the pick.
      const byLogin = name === undefined && entryName !== domain;
      const owner = byLogin ? cred.username : name !== undefined && entryName !== name ? name : undefined;
      const e = await d.keychainTotpEntry(entryName, owner);
      if (e?.seen !== undefined && byLogin && siteOf(e.origin) !== siteOf(savedOriginFor(cred))) {
        throw new CdpError("vault_error", "TOTP entry changed since it was picked");
      }
      seen = e ? e.seen : null;
      if (e) mapped = [e.origin, ...e.fill].filter(Boolean);
    }
    return mapped;
  };

  return gated(d, (args ?? {}) as any, async (send, cred, guard, bound, viaSibling) => {
    // The seed is read here, used here, and dropped here. It is never returned,
    // never logged, and the generated code is never returned either.
    // Issue #22: a backend that holds the seed with the login (Bitwarden) reads it
    // here, inside the gate, in its own unlock -> read -> lock cycle.
    let seed: string | null;
    if (cred.getTotpSeed) {
      try { seed = await cred.getTotpSeed(); }
      catch (e) { return fail((e as CdpError)?.code === "bad_totp_seed" ? "bad_totp_seed" : vaultFailReason(e)); }
    } else {
      try { seed = await d.keychainTotpSeed(entryName, seen); } catch (e) { return fail(vaultFailReason(e)); }
    }
    if (!seed) return fail("no_totp");
    // The page was approved for the login's site, so the login must not have moved on either.
    try { await cred.assertSame?.(); } catch (e) { return fail(vaultFailReason(e)); }

    const at = await findCodeBox(send, guard, bound, d, selector);
    if (!at.found) return notFound("no_otp_field", at);
    const sel = at.found;

    let code: string;
    try { code = d.totpCode(seed); } catch { return fail("bad_totp_seed"); }
    let done: FillResult;
    try {
      done = await typeInto(at, async (type) => {
        await type("code", (send, guard) => d.typeIntoField(send, sel, code, guard, { kind: "code" }));
        return { filled: true };
      });
    } finally { code = ""; }
    if (!done.filled) return done;
    // A sibling fill is reported by `gated` (siblingHost), not as a mapping.
    if (viaSibling || originMatches(bound, savedOriginFor(cred))) return done;
    // A mapped fill is never silent: one stderr line per use, names only.
    (d.log ?? ((l: string) => console.error(l)))(
      `[agentic-password-injector] fill_totp: apinj-totp:${entryName.replace(/[^\x21-\x7e]/g, "?")} typed on mapped origin ${bound} ` +
      `(credential bound to ${savedOriginFor(cred)})`,
    );
    return { ...done, mappedOrigin: bound };
  // A stored Keychain mapping belongs to the Keychain seed; a Bitwarden seed is typed on its bound origin (and siblings) only.
  }, undefined, pickEntry);
}

/**
 * The `apinj-totp:` entry for this fill, or null. Issue #27: the exact name,
 * then `<site>-<name>` aliases. Issue #28: with no `name`, after the domain
 * entry misses, the resolved login's own seed, held to its account and site.
 */
async function totpEntryName(d: Deps, domain: string, name: string | undefined, cred: Cred): Promise<string | null> {
  const n = await d.keychainTotpName!(domain, name);
  if (n !== null || name !== undefined || !d.keychainTotpNameForLogin) return n;
  const origin = savedOriginFor(cred);
  return cred.username && origin ? d.keychainTotpNameForLogin(domain, cred.username, origin) : null;
}

// ── fill_secret ──────────────────────────────────────────────────────────────
//
// A named secret is not a credential: an SSN, a freeze PIN, a date of birth, an
// account number. It has no username, it rarely goes into a password box, and
// the same nine digits are wanted in five different shapes. What it shares with
// a credential is the part that matters — a mandatory origin binding, a consent
// dialog, and a guard re-asserted before every keystroke.
//
// The reference implementation this replaces took an arbitrary CSS selector,
// because a human typed it. This server assumes the caller may be steered by
// page content, so selector control is DENIED by default and granted per entry,
// at storage time, by the human who stores it. That single flag is the whole
// difference between the two threat models; everything else here is plumbing.

/**
 * A secret name, validated at the entry point.
 *
 * Independent of `consent.ts:safeSecretName` on purpose, exactly as
 * `isValidDomain` is independent of `safeRequestedDomain`: this one keeps a
 * hostile string out of `security` and out of the reason vocabulary, that one
 * keeps it out of the sentence a human reads. Neither is allowed to be the only
 * guard.
 */
/** `shape()` failures, mapped onto the fixed vocabulary without their message. */
function shapeFailReason(e: unknown): string {
  const code = (e as CdpError)?.code;
  return code === "format_mismatch" || code === "bad_format" ? code : "format_mismatch";
}

export async function fillSecret(args: unknown, d: Deps = REAL_DEPS): Promise<FillResult> {
  const a = (args ?? {}) as { tabId?: unknown; name?: unknown; selector?: unknown; format?: unknown; events?: unknown };
  const tabId = typeof a.tabId === "string" ? a.tabId : "";
  const name = typeof a.name === "string" ? a.name : "";
  const selector = typeof a.selector === "string" && a.selector ? a.selector : null;
  const events = Boolean(a.events);

  const tabRefused = tabRefReason(tabId);
  if (tabRefused) return fail(tabRefused);
  // `name` is the vault key here, the way `domain` is for a credential. Missing
  // and malformed are different mistakes, and neither is `not_found`.
  if (!name) return fail("name_required");
  if (!isValidSecretName(name)) return fail("bad_name");
  const rawFormat = a.format === undefined ? "raw" : a.format;
  if (!isSecretFormat(rawFormat)) return fail("bad_format");
  const format: SecretFormat = rawFormat;

  // KEYCHAIN ONLY, never the credential chain. `resolveCredential` would try the browser stores
  // first and hand back a saved LOGIN whose username happens to equal the name —
  // a different value than the one the human authorised, from a backend that
  // carries no `sel`/`kind` flags. That is the substitution `resolveCredentialWith`
  // rule 1 forbids, arriving through the back door.
  let entry: SecretEntry | null;
  try { entry = await d.resolveSecret(name); }
  catch (e) { return fail(vaultFailReason(e)); }
  if (!entry) return fail("not_found");
  // Issue #15: a code-only entry under this name holds a placeholder, not a
  // secret. Refused before the binding check, the connection and the prompt.
  if (isCodeOnly(entry.flags)) return fail("no_password");

  const savedOrigin = entry.origin;
  if (!savedOrigin) return fail("no_origin_binding");

  // The two capabilities a stored entry can grant. Both default to DENY, and
  // both are read from the vault — never from the arguments.
  const selAllowed = entry.flags.sel === "allow";
  const kindText = entry.flags.kind === "text";

  // Refused before the connection and before the dialog: a caller that supplies
  // a selector for an entry that does not permit one must not be able to make a
  // human answer a prompt about it.
  if (selector && !selAllowed) return fail("selector_not_allowed");

  return gatedOnOrigin(
    d, tabId, savedOrigin,
    () => d.confirmSecret(savedOrigin, name),
    async (send, guard, bound) => {
      const at = await findField<{ sel?: string; ambiguous?: boolean }>(send, guard, bound, d, async (s) => {
        if (selector) return (await bySelector(d, send, selector)(s)) ? { sel: selector } : null;
        // Deep, and password boxes included: the chooser needs to SEE a password
        // field to pick it when `kind=text` is absent, and to see the other
        // candidates in order to refuse when there is more than one.
        const fields = await d.probeFields(s, SECRET_ATTR, nextToken("sec"), { deep: true, includePassword: true });
        const c = chooseSecretField(fields, { kindText });
        return c.sel || c.ambiguous ? c : null;
      });
      if (at.found?.ambiguous) return fail("ambiguous_secret_field");
      const sel = at.found?.sel;
      if (!sel) return notFound("no_secret_field", at);

      // Re-read the field the injection will actually resolve to, on BOTH paths.
      // On the selector path this is where `kind` is enforced at all; on the
      // probe path it re-checks the same element through the same piercing
      // resolver the keystroke will use, so the type that was approved is the
      // type that gets typed into.
      const info = await d.inspectField(at.send, sel);
      if (!info) return fail("no_secret_field");
      // An opacity:0 input still takes focus, so the focus verification alone
      // does not rule out an invisible capture box (I5).
      if (!info.visible) return fail("field_not_visible");
      if (!kindText && info.type !== "password") return fail("kind_not_allowed");

      let value: string;
      try { value = shape(await entry.getSecret(), format); }
      catch (e) {
        // A vault fault and a shape refusal are different failures and must not
        // collapse: one means "grant Keychain access", the other means "the
        // stored value is not what this format needs".
        const code = (e as CdpError)?.code;
        return fail(code === "vault_locked" || code === "vault_error" ? code : shapeFailReason(e));
      }
      try {
        return await typeInto(at, async (type) => {
          await type("secret", (send, guard) => d.typeIntoField(send, sel, value, guard, { events, kind: "secret" }));
          return { filled: true };
        });
      } finally { value = ""; }
    },
  );
}

// ── fill_sms_code / fill_email_code ──────────────────────────────────────────
//
// A one-time code sent by SMS or email, read from the user's own Messages
// database or mailbox and typed into the tab. Same gate as `fill_totp`: the tab
// must match a SAVED credential's bound origin (a caller-named domain alone is no
// binding), then consent, then a guard before the keystroke. The code, the
// message, and the sender never leave this function.
//
// What the binding does NOT prove: that the code was meant for this site. A code
// from site B that arrives while the agent waits on bound site A is typed into A.
// Two narrowing rules: a WebOTP origin-bound line (`@host #code`) naming another
// host is skipped, and a number with no code keyword near it is never taken.

export interface CodeDeps {
  sms: () => CodeSource;
  email: () => CodeSource;
  sleep: (ms: number) => Promise<void>;
  now: () => number;
  confirm: (kind: "sms_code" | "email_code", origin: string) => Promise<boolean | ConsentOutcome>;
  /**
   * Codes (by `codeKey`) in use: how many calls are typing one now, `Infinity` once it was typed.
   * Read only for a message stamped before `since`.
   */
  usedCodes: Map<string, number>;
}

export const REAL_CODE_DEPS: CodeDeps = {
  sms: () => messagesSource(),
  email: () => gmailSource(),
  sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
  now: () => Date.now(),
  confirm: async (kind, origin) => !dialogRequired() || confirmKind(kind, origin),
  usedCodes: new Map(),
};

export const CODE_WAIT_DEFAULT_MS = 20_000;
export const CODE_WAIT_MAX_MS = 25_000;
/** How far back `since` may reach. A code older than this is not "the one just requested". */
export const CODE_LOOKBACK_MAX_MS = 10 * 60_000;
/** Default lookback when the caller gives no `since`: covers "clicked Send code, then called the tool". */
export const CODE_LOOKBACK_DEFAULT_MS = 60_000;
const CODE_POLL_MS = 2_000;
/** A message stamped this much before `since`'s second is reported (`message_just_before_since`), never filled. */
export const CODE_NEAR_MISS_MS = 10_000;
/** How long a code stamped before `since` waits for a newer one before it is typed. */
export const CODE_SAME_SECOND_HOLD_MS = 4_000;
/** Longest wait for the one look at mail from just before `since`. It only picks the `detail` word. */
const CODE_NEAR_MISS_LOOK_MS = 2_000;
const CODE_KEY_SALT = randomBytes(16);
/** Remembers a code without keeping it. The code, not the message: the same code can come in two copies. */
const codeKey = (code: string): string => createHash("sha256").update(CODE_KEY_SALT).update(code).digest("hex");

/** Did any message come in the seconds before `second`? Read once, only when the call has already come up empty. */
async function cameJustBefore(src: CodeSource, second: number, since: number, capMs: number): Promise<boolean> {
  if (capMs <= 0) return false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const look = (async () => (await src.fetchSince(second - CODE_NEAR_MISS_MS))
    .some((m) => m.at >= second - CODE_NEAR_MISS_MS && m.at < since))().catch(() => false);
  const cap = new Promise<boolean>((r) => { timer = setTimeout(() => r(false), capMs); });
  try { return await Promise.race([look, cap]); } finally { clearTimeout(timer); }
}

const SOURCE_REASONS = new Set(["messages_access_denied", "email_source_unavailable", "email_source_error", "source_error"]);

/** Default fix-it text for `messages_access_denied`. `APINJ_FDA_HINT` replaces it (a host can name its launcher and grant script). */
export const FDA_HINT_DEFAULT =
  "grant Full Disk Access to the program that launches this server (System Settings > Privacy & Security > Full Disk Access), then restart the server";

/** A source failure as a result; access denied carries a fixed, operator-set hint (never page or mailbox text). */
function sourceFail(code: string | undefined, env: Record<string, string | undefined> = process.env): FillResult {
  const reason = code && SOURCE_REASONS.has(code) ? code : "source_error";
  if (reason !== "messages_access_denied") return fail(reason);
  const hint = env.APINJ_FDA_HINT?.trim() || FDA_HINT_DEFAULT;
  return { filled: false, reason, hint };
}

/** `since` as ms epoch: a number (ms) or an ISO string, clamped to the lookback window. */
export function resolveSince(raw: unknown, now: number): number {
  let t = NaN;
  if (typeof raw === "number") t = raw;
  else if (typeof raw === "string" && raw) t = Date.parse(raw);
  if (!Number.isFinite(t)) t = now - CODE_LOOKBACK_DEFAULT_MS;
  return Math.min(now, Math.max(now - CODE_LOOKBACK_MAX_MS, t));
}

async function fillCode(kind: "sms" | "email", args: unknown, d: Deps, c: CodeDeps): Promise<FillResult> {
  const a = (args ?? {}) as { selector?: unknown; since?: unknown; timeoutMs?: unknown; events?: unknown };
  const selector = typeof a.selector === "string" && a.selector ? a.selector : null;
  const events = Boolean(a.events);
  const since = resolveSince(a.since, c.now());
  // A mailbox may give a message a whole-second time, which can be the time the
  // sender wrote it. A code written right after `since` can then look up to
  // 999 ms older. Only a stamp exactly on the start of `since`'s second gets
  // that benefit of the doubt: a stamp with milliseconds in it was not cut.
  const second = Math.floor(since / 1000) * 1000;
  const rawWait = typeof a.timeoutMs === "number" && Number.isFinite(a.timeoutMs) ? a.timeoutMs : CODE_WAIT_DEFAULT_MS;
  const wait = Math.min(CODE_WAIT_MAX_MS, Math.max(0, Math.floor(rawWait)));
  const promptKind = kind === "sms" ? "sms_code" : "email_code";
  // One time budget for the whole call (issue #1): the code wait shares it with
  // the consent dialog, so a slow Allow followed by a full wait cannot outlive a
  // gateway's ~30 s call timeout. With no dialog, consent is instant and the
  // whole `wait` is available.
  const callDeadline = c.now() + Math.max(wait, consentTimeoutS() * 1000);

  return gated(d, (args ?? {}) as any, async (send, cred, guard, bound) => {
    let host: string;
    try { host = new URL(cred.origin).hostname.toLowerCase(); } catch { return fail("no_origin_binding"); }

    let src: CodeSource;
    try { src = kind === "sms" ? c.sms() : c.email(); }
    catch (e) { return sourceFail((e as CdpError)?.code); }

    let code: string | null = null;
    let sawMessage = false; // on any poll
    let sawTooEarly = false; // on any poll
    let holdUntil: number | null = null;
    let onSlack = false; // `code` came from a message stamped before `since`
    const deadline = Math.min(c.now() + wait, callDeadline);
    for (;;) {
      const polledAt = c.now(); // before the read: a slow mailbox must not count as time spent watching
      let msgs;
      try { msgs = await src.fetchSince(second); }
      catch (e) { return sourceFail((e as CdpError)?.code); }
      const readAt = c.now();
      // Newest first: the first message carrying a code for this host wins.
      for (const m of msgs) {
        if (m.at < second) continue;
        const early = m.at < since;
        const found = extractCode(m.body, host);
        // An early code that was already typed belongs to an earlier request, and so does anything older.
        if (early && found && c.usedCodes.has(codeKey(found))) { sawTooEarly = true; break; }
        if (early && m.at !== second) { sawTooEarly = true; continue; }
        if (!found) { sawMessage = true; continue; }
        if (early) {
          // It may still be an earlier request's code: give a newer one time to show up.
          holdUntil ??= readAt + CODE_SAME_SECOND_HOLD_MS;
          if (polledAt < holdUntil && readAt < deadline) break;
        }
        code = found;
        onSlack = early;
        break;
      }
      msgs = null;
      if (code) break;
      if (readAt >= deadline) {
        // `detail` is one of three fixed words, never anything from a message.
        if (sawMessage) return { ...fail("no_code"), detail: "no_code_in_messages" };
        const near = sawTooEarly || await cameJustBefore(src, second, since, deadline + CODE_NEAR_MISS_LOOK_MS - readAt);
        return { ...fail("no_code"), detail: near ? "message_just_before_since" : "no_message" };
      }
      await c.sleep(Math.max(0, Math.min(CODE_POLL_MS, deadline - c.now())));
    }

    // Taken before the first await, so a second call running now sees it; given back if nothing was typed.
    const key = codeKey(code);
    c.usedCodes.set(key, (c.usedCodes.get(key) ?? 0) + 1);
    let sent = false;
    let refused = false;
    try {
      // The field is chosen AFTER the code arrived: many pages render the
      // one-time-code box only once the code has been sent.
      const at = await findCodeBox(send, guard, bound, d, selector);
      if (!at.found) return notFound("no_otp_field", at);
      const sel = at.found, value = code;
      return await typeInto(at, async (type) => {
        await type("code", async (send, guard) => {
          // Another call may have typed this code, or begun to, while this one looked for the box.
          const taken = () => onSlack && c.usedCodes.get(key) !== 1;
          if (taken()) { refused = true; return; }
          // Typing takes several page round trips, so ask again in the guard that runs last before the insert.
          const last: Guard = async () => {
            await guard();
            if (taken()) { refused = true; throw new GateAbort("request_cancelled"); }
          };
          try { await d.typeIntoField(send, sel, value, last, { events, kind: "code" }); sent = true; }
          catch (e) {
            if (refused) return;
            // The page may hold the code even though the step failed, unless the check after it found an empty box.
            sent = (e as MaybeTyped)?.maybeTyped === true && (e as CdpError)?.code !== "input_dropped";
            throw e;
          }
        });
        if (refused) return { ...fail("no_code"), detail: "message_just_before_since" };
        return { filled: true };
      });
    } finally {
      code = "";
      // Infinity stays for good; a call that failed gives back only its own count.
      const left = sent ? Infinity : (c.usedCodes.get(key) ?? 1) - 1;
      if (left > 0) c.usedCodes.set(key, left);
      else c.usedCodes.delete(key);
    }
  }, (_cred, bound) => c.confirm(promptKind, bound));
}

export const fillSmsCode = (args: unknown, d: Deps = REAL_DEPS, c: CodeDeps = REAL_CODE_DEPS) => fillCode("sms", args, d, c);
export const fillEmailCode = (args: unknown, d: Deps = REAL_DEPS, c: CodeDeps = REAL_CODE_DEPS) => fillCode("email", args, d, c);

// ── Registration ─────────────────────────────────────────────────────────────
const TAB = {
  tabId: { type: "string", description: "CDP target id of the tab to inject into. A bare id is the CDP_BASE browser; `endpoint:<name>/<targetId>` is a browser named in CDP_ENDPOINTS (read-only endpoints refuse)" },
  domain: { type: "string", description: "Domain of the saved credential, e.g. github.com" },
  name: { type: "string", description: "Optional Keychain entry name when several credentials share a domain" },
} as const;

const EVENTS_PROP = {
  type: "boolean",
  description:
    "Fire synthetic keydown/keypress/keyup/change after the insert. Set this when a page's validator " +
    "keys off keyup and shows 'criteria not met' against a value that is actually correct.",
} as const;

// ── save_credential ──────────────────────────────────────────────────────────
// The one WRITE tool. The model names the site, the user and the entry; a human
// types the password into a native hidden-answer dialog; the value goes from that
// dialog straight to `security -i` over a pipe. It is never returned, logged,
// measured or masked, and it never lands on argv.

export interface SaveDeps {
  /** Attributes-only existence check. Never `-g` or `-w`. */
  keychainExisting: (name: string) => Awaitable<{ account: string | null } | null>;
  keychainStore: (c: NewCredential, opts: { replace?: { account: string | null } }) => Awaitable<void>;
  /** ALWAYS a real dialog: `APINJ_CONFIRM` does not apply, because only a human can type the secret. */
  promptForPassword: (origin: string, username: string, name: string) => Promise<string | null>;
}

export const REAL_SAVE_DEPS: SaveDeps = {
  keychainExisting: (name) => keychainExisting(name),
  keychainStore: (c, opts) => keychainStore(c, opts),
  promptForPassword: (origin, username, name) => promptForPassword(origin, username, name),
};

export type SaveResult =
  | { saved: true; name: string; origin: string; username: string; backend: "keychain" }
  | { saved: false; reason: string };

export async function saveCredential(args: unknown, d: SaveDeps = REAL_SAVE_DEPS): Promise<SaveResult> {
  const a = (args ?? {}) as { name?: unknown; origin?: unknown; username?: unknown; replace?: unknown };
  const no = (reason: string): SaveResult => ({ saved: false, reason });

  // 1. Validate everything BEFORE any dialog or keychain call.
  const name = typeof a.name === "string" ? a.name : "";
  if (!isValidSecretName(name)) return no("invalid_name");
  const origin = normalizeSaveOrigin(a.origin);
  if (!origin) return no("invalid_origin");
  const username = typeof a.username === "string" ? a.username : "";
  if (!isStorableUsername(username)) return no("invalid_username");
  const replace = a.replace === true;

  // 2. Refuse to overwrite unless asked. Attributes only.
  let existing: { account: string | null } | null;
  try { existing = await d.keychainExisting(name); }
  catch (e) { return no(vaultFailReason(e)); }
  if (existing && !replace) return no("exists");

  // 3. A human types the secret. Always.
  let password: string | null;
  try { password = await d.promptForPassword(origin, username, name); }
  catch { password = null; }
  if (password === null || password === "") return no("user_cancelled");
  // Which rule failed (length, a tab, an accent, a trailing space) is NOT said:
  // each one is a fact about a secret the model must not learn.
  if (!isStorablePassword(password)) return no("password_unsupported");

  // 4. Write. Any fault is a fixed reason; the error object is never read for text.
  try {
    await d.keychainStore({ name, origin, username, password }, existing ? { replace: existing } : {});
  } catch {
    return no("vault_error");
  }

  // 5. Metadata only.
  return { saved: true, name, origin, username, backend: "keychain" };
}

export { isValidSecretName, normalizeSaveOrigin };

function register(name: string, description: string, inputSchema: Record<string, unknown>, fn: (args: unknown) => Promise<unknown>) {
  MANIFEST.push({ name, description, inputSchema });
  TOOLS[name] = fn;
}

register(
  "list_credentials",
  "List saved credential METADATA for a domain (origin, username, backend, has_totp). Never returns a password or TOTP seed.",
  { type: "object", properties: { domain: TAB.domain, name: TAB.name }, required: ["domain"], additionalProperties: false },
  (args) => listCredentials(args),
);

register(
  "fill_credential",
  "Type ONE field (username or password) of a saved credential into the tab's login form, after an origin match and user consent. Looks in the top document, then in frames of the page's own origin (inFrame:true); a frame of another origin, a sandboxed one, about:blank and srcdoc are never filled. Returns only {filled, reason?, hint?, inFrame?, typed?, refusedFrames?}.",
  {
    type: "object",
    properties: {
      ...TAB,
      field: { type: "string", enum: ["username", "password"], description: "Which field to fill" },
      events: EVENTS_PROP,
    },
    required: ["tabId", "domain", "field"],
    additionalProperties: false,
  },
  (args) => fillCredential(args),
);

register(
  "login",
  "Fill username and password into the tab's login form behind a single origin match and one consent prompt, optionally submitting. Looks in the top document, then in frames of the page's own origin (inFrame:true); a frame of another origin, a sandboxed one, about:blank and srcdoc are never filled. If a fill in a frame stops part way, typed names the fields already typed. Returns only {filled, submitted, submitVia?, reason?, hint?, passwordRemasked?, passwordVisible?, inFrame?, typed?, refusedFrames?}. submitted is true only when the page moved on.",
  {
    type: "object",
    properties: {
      ...TAB,
      submit: { type: "boolean", description: "Click the form's sign-in button after filling (never a show-password toggle) and watch the page. submitted:true means the page moved on. Otherwise submitted:false with a reason: no_submit_button (nothing was clicked), submit_no_effect (clicked, nothing happened), submit_unconfirmed (a sign-in may already have gone out: look at the page before trying again, a repeat can lock the account). A second step (trusted click, then requestSubmit) runs only when the one before sent nothing; submitVia says which ran last" },
      events: EVENTS_PROP,
    },
    required: ["tabId", "domain"],
    additionalProperties: false,
  },
  (args) => login(args),
);

register(
  "fill_totp",
  "Generate the current TOTP code from the saved seed and type it into the one-time-code field. Never returns the seed or the code.",
  {
    type: "object",
    properties: { ...TAB, selector: { type: "string", description: "Optional CSS selector for the one-time-code input" } },
    required: ["tabId", "domain"],
    additionalProperties: false,
  },
  (args) => fillTotp(args),
);

register(
  "fill_secret",
  "Type a NAMED secret (SSN, PIN, account number) from the Keychain into a field, after an origin match " +
  "and user consent. The entry is apinj:<name>; its stored origin is the binding. A caller-supplied " +
  "selector is honoured only if the entry was stored with sel=allow, and a non-password field only if it " +
  "was stored with kind=text. Returns only {filled, reason?} — never the value, its length, or a mask.",
  {
    type: "object",
    properties: {
      tabId: TAB.tabId,
      name: { type: "string", description: "Keychain entry name; the secret is stored under apinj:<name>" },
      selector: {
        type: "string",
        description: "Optional CSS selector for the target field (pierces open shadow roots). " +
          "Refused with selector_not_allowed unless the entry was stored with sel=allow.",
      },
      format: {
        type: "string",
        enum: [...SECRET_FORMATS],
        description: "Shape the stored value before typing: raw (default), dashed (XXX-XX-XXXX), " +
          "last4, first3, mid2. Everything but raw requires a nine-digit stored value.",
      },
      events: EVENTS_PROP,
    },
    required: ["tabId", "name"],
    additionalProperties: false,
  },
  (args) => fillSecret(args),
);

register(
  "save_credential",
  "Save a NEW login to the macOS Keychain as apinj:<name>, bound to <origin>, for <username>. The human " +
  "types or pastes the password into a native hidden-answer dialog; the model never sees it, and it never " +
  "appears in a return value, error, log, or command line. The dialog always appears. Afterwards " +
  "login({domain, name}) finds it. Refuses an existing entry unless replace is true. Accepts printable " +
  "ASCII passwords up to 1024 chars with no leading or trailing space. Returns only " +
  "{saved, name, origin, username, backend} or {saved:false, reason}.",
  {
    type: "object",
    properties: {
      name: { type: "string", description: "Entry name ([a-z0-9][a-z0-9._-], max 64); stored as apinj:<name>" },
      origin: {
        type: "string",
        description: "The site the login is bound to, e.g. https://example.com (http only for localhost/127.0.0.1). " +
          "Normalised to scheme://host[:port].",
      },
      username: { type: "string", description: "Account name, 1-128 printable ASCII chars, no quotes or backslashes" },
      replace: { type: "boolean", description: "Overwrite an existing apinj:<name> entry" },
    },
    required: ["name", "origin", "username"],
    additionalProperties: false,
  },
  (args) => saveCredential(args),
);

const CODE_PROPS = {
  ...TAB,
  selector: { type: "string", description: "Optional CSS selector for the one-time-code input" },
  since: {
    type: "number",
    description: "When the code was requested, in ms since epoch (Date.now()), e.g. just before clicking 'Send code'. " +
      "Only messages at or after it count, plus one stamped with the start of its own second (some mailboxes keep whole seconds only). " +
      "detail message_just_before_since: some message, maybe unrelated, came a few seconds too early; ask for a new code, do not lower since. Default: 60 s before the call; clamped to the last 10 minutes.",
  },
  timeoutMs: { type: "number", description: `Max wait for the code in ms (default ${CODE_WAIT_DEFAULT_MS}, max ${CODE_WAIT_MAX_MS})` },
  events: EVENTS_PROP,
} as const;

register(
  "fill_sms_code",
  "Wait (bounded) for the newest one-time code that arrived by text message (macOS Messages) since <since>, and " +
  "type it into the one-time-code field, after an origin match against a saved credential for <domain> (a " +
  "code-only entry from apinj-code-only counts) and consent. Needs Full Disk Access for the process running this server. Returns only {filled, reason?, detail?}; never " +
  "the code, the message, or the sender.",
  { type: "object", properties: CODE_PROPS, required: ["tabId", "domain"], additionalProperties: false },
  (args) => fillSmsCode(args),
);

register(
  "fill_email_code",
  "Wait (bounded) for the newest one-time code that arrived by email since <since>, and type it into the " +
  "one-time-code field, after an origin match against a saved credential for <domain> (a code-only entry from " +
  "apinj-code-only counts, for sites with no password) and consent. The email " +
  "source is Gmail via OAuth token files named by APINJ_GMAIL_TOKEN_FILE (one per inbox, ':'-joined; all are read). Returns only {filled, reason?, detail?}; " +
  "never the code, the message, or the sender.",
  { type: "object", properties: CODE_PROPS, required: ["tabId", "domain"], additionalProperties: false },
  (args) => fillEmailCode(args),
);

// Loaded on first call: totp-enrol.ts imports this module, so a static import back is an init-order cycle.
register(SAVE_TOTP_META.name, SAVE_TOTP_META.description, SAVE_TOTP_META.inputSchema as unknown as Record<string, unknown>,
  async (args) => (await import("./totp-enrol.ts")).saveTotp(args));

for (const t of PASSKEY_TOOLS) register(t.name, t.description, t.inputSchema as unknown as Record<string, unknown>, t.fn);
