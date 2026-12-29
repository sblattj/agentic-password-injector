// save_totp (issue #10): store an authenticator seed while enrolling, without
// the seed ever passing through the model.
//
// The seed is read from the PAGE, inside this process: an `otpauth://` link, an
// element holding only the key, or a QR image. There is deliberately no seed
// argument: a value in a tool argument is already in the transcript. The seed
// goes to `security -i` over stdin (`keychainStoreTotp`), is read back to prove
// the round trip, and yields one code to prove it is usable. The return is
// metadata only: never the seed, its length, a mask of it, or a code.
import { type CdpError, type Send } from "./cdp.ts";
import { type ConsentOutcome, type PromptKind, confirmKind, dialogRequired } from "./consent.ts";
import { tabRefReason } from "./endpoints.ts";
import { GateAbort, fail, gatedOnOrigin, type FillResult, type GateDeps, type Guard } from "./gated.ts";
import { frontTab } from "./front.ts";
import { typeIntoField } from "./inject.ts";
import { totpCode } from "./totp.ts";
import { isValidSecretName, normalizeSaveOrigin } from "./validate.ts";
import { isStorableUsername, keychainHasTotp, keychainStoreTotp, keychainTotpSeed, type NewTotpSeed } from "./vault/keychain.ts";
import { getLoaderId, getOrigin, resolveTarget, withConn } from "./cdp.ts";
import { SAVE_TOTP_META } from "./save-totp-schema.ts";
import { OTP_ATTR, chooseOtpField, nextToken, probeFields, type FieldInfo } from "./tools.ts";

// ── Seed parsing (pure) ──────────────────────────────────────────────────────

const BASE32_SEED = /^[A-Z2-7]{16,128}$/;

/**
 * A base32 seed as sites print it ("jbsw y3dp ehpk 3pxp", dashes, `=` padding)
 * folded to the canonical upper-case run, or null. Strict: `b32decode` silently
 * SKIPS a bad character, so a typo would store a seed that makes wrong codes
 * forever. 16 chars (80 bits) is the RFC 4226 minimum; 128 is far past any
 * real seed and keeps the `security -i` line short.
 */
export function normalizeTotpSeed(raw: string): string | null {
  if (typeof raw !== "string") return null;
  const groups = raw.trim().replace(/=+$/, "").split(/[\s-]+/).filter(Boolean);
  // Separators are only a key's GROUPING ("JBSW Y3DP EHPK 3PXP"): every group
  // but the last has the same length (3 to 8), the last is no longer. Without
  // this, prose such as "Use your AUTHENTICATORAPP to scan" folds into a valid
  // base32 run once the spaces go.
  if (groups.length > 1) {
    const n = groups[0].length;
    if (n < 3 || n > 8) return null;
    if (groups.slice(0, -1).some((g) => g.length !== n) || groups[groups.length - 1].length > n) return null;
  }
  const s = groups.join("").toUpperCase();
  return BASE32_SEED.test(s) ? s : null;
}

/**
 * The seed from an `otpauth://` URI. `totpCode` is SHA-1, 6 digits, 30 s, so a
 * URI asking for anything else (or HOTP) is refused as `seed_unsupported`:
 * storing it would make codes the site rejects. Null = not an otpauth URI.
 */
export function parseOtpauth(uri: string): { seed: string } | { reason: "seed_unsupported" } | null {
  let u: URL;
  try { u = new URL(uri.trim()); } catch { return null; }
  if (u.protocol !== "otpauth:") return null;
  const unsupported = { reason: "seed_unsupported" as const };
  if (u.host.toLowerCase() !== "totp") return unsupported;
  const p = u.searchParams;
  const alg = p.get("algorithm");
  if (alg !== null && alg.toUpperCase() !== "SHA1") return unsupported;
  if (p.get("digits") !== null && p.get("digits") !== "6") return unsupported;
  if (p.get("period") !== null && p.get("period") !== "30") return unsupported;
  const seed = normalizeTotpSeed(p.get("secret") ?? "");
  return seed ? { seed } : unsupported;
}

/**
 * The seed from the strings read off one element (href, value, a few data
 * attributes, text). An otpauth URI anywhere wins. Otherwise ONE string must be
 * the key and nothing else: scanning prose for a base32-looking run would pick
 * up words like "AUTHENTICATORAPP", so the selector must point at the key.
 */
export function seedFromTexts(texts: string[]): { seed: string } | { reason: string } {
  for (const t of texts) {
    const m = t.match(/otpauth:\/\/[^\s"'<>]+/i);
    if (m) { const r = parseOtpauth(m[0]); if (r) return r; }
  }
  for (const t of texts) {
    const s = normalizeTotpSeed(t);
    if (s) return { seed: s };
  }
  return { reason: "no_seed" };
}

// ── Page reads (run in the tab; the result stays in this process) ────────────

export type PageRead = { miss?: true; qr?: true; texts?: string[] };

function findExpr(selector: string | null): string {
  // No selector: exactly one otpauth link on the page, else nothing.
  return selector
    ? `(()=>{try{return document.querySelector(${JSON.stringify(selector)})}catch(_){return null}})()`
    : `(()=>{const l=[...document.querySelectorAll('a[href^="otpauth:"]')];return l.length===1?l[0]:null})()`;
}

export function readPageExpr(selector: string | null): string {
  return `(()=>{const e=${findExpr(selector)};if(!e)return {miss:true};` +
    `if(e.matches('img,canvas,video'))return {qr:true};const t=[];` +
    `const h=e.getAttribute('href');if(h)t.push(h);` +
    `if(typeof e.value==='string'&&e.value)t.push(e.value);` +
    `for(const n of ['data-secret','data-key','data-uri','title','aria-label']){const v=e.getAttribute(n);if(v)t.push(v)}` +
    `t.push((e.textContent||'').trim());return {texts:t.slice(0,8).map(x=>String(x).slice(0,2048))}})()`;
}

/**
 * QR images go through the browser's own `BarcodeDetector` (no decoder ships in
 * this package). It is not always there, and it has been seen to hang in a
 * background tab, so the page-side race is 5 s and the CDP call's own timeout
 * backs it up. Any failure is null, which the tool reports as `qr_unsupported`:
 * point the selector at the "enter this key" text instead.
 */
export function decodeQrExpr(selector: string | null): string {
  return `(async()=>{const e=${findExpr(selector)};if(!e||typeof BarcodeDetector!=='function')return null;` +
    `try{const r=await Promise.race([new BarcodeDetector({formats:['qr_code']}).detect(e),` +
    `new Promise(z=>setTimeout(()=>z([]),5000))]);return r.length===1?String(r[0].rawValue):null}catch(_){return null}})()`;
}

async function readPage(send: Send, selector: string | null): Promise<PageRead> {
  const r = await send<{ result?: { value?: PageRead } }>("Runtime.evaluate", { expression: readPageExpr(selector), returnByValue: true });
  return r?.result?.value ?? { miss: true };
}

async function decodeQr(send: Send, selector: string | null): Promise<string | null> {
  try {
    const r = await send<{ result?: { value?: unknown } }>("Runtime.evaluate", {
      expression: decodeQrExpr(selector), returnByValue: true, awaitPromise: true,
    });
    return typeof r?.result?.value === "string" ? r.result.value : null;
  } catch { return null; }
}

// ── The tool ─────────────────────────────────────────────────────────────────

export interface TotpSaveDeps extends GateDeps {
  confirm: (kind: PromptKind, origin: string, name: string) => Promise<boolean | ConsentOutcome>;
  /** Attributes only. Throws `vault_locked` on a fault. */
  hasTotp: (name: string) => boolean | Promise<boolean>;
  storeTotp: (e: NewTotpSeed) => void | Promise<void>;
  readSeed: (name: string) => string | null | Promise<string | null>;
  totpCode: (seed: string) => string;
  readPage: (send: Send, selector: string | null) => Promise<PageRead>;
  decodeQr: (send: Send, selector: string | null) => Promise<string | null>;
  probeFields: (send: Send, attr: string, token: string) => Promise<FieldInfo[]>;
  typeIntoField: (send: Send, selector: string, value: string, guard?: Guard) => Promise<void>;
}

// Built on first use: tools.ts imports this module to register the tool, so a
// module-level object would read tools.ts exports before they exist.
let realDeps: TotpSaveDeps | null = null;
/** The production deps (exported so a caller can swap only the vault, e.g. a temp keychain). */
export function realTotpSaveDeps(): TotpSaveDeps {
  return realDeps ??= {
    resolveTarget, withConn, getOrigin, getLoaderId,
    front: (tabId, send) => frontTab(tabId, send),
    confirm: async (kind, origin, name) => !dialogRequired() || confirmKind(kind, origin, name),
    hasTotp: (name) => keychainHasTotp(name),
    storeTotp: (e) => keychainStoreTotp(e),
    readSeed: (name) => keychainTotpSeed(name),
    totpCode: (s) => totpCode(s),
    readPage, decodeQr,
    probeFields: (send, attr, token) => probeFields(send, attr, token),
    typeIntoField: (send, sel, v, guard) => typeIntoField(send, sel, v, guard),
  };
}

export type SaveTotpResult =
  | { saved: true; name: string; origin: string; account: string; verified: true; confirmTyped?: boolean; confirmReason?: string }
  | { saved: false; reason: string };

const vaultReason = (e: unknown) => ((e as CdpError)?.code === "vault_locked" ? "vault_locked" : "vault_error");

export async function saveTotp(args: unknown, d: TotpSaveDeps = realTotpSaveDeps()): Promise<SaveTotpResult> {
  const a = (args ?? {}) as { tabId?: unknown; name?: unknown; origin?: unknown; account?: unknown; selector?: unknown; confirm?: unknown };
  const no = (reason: string): SaveTotpResult => ({ saved: false, reason });

  // 1. Validate everything before the browser or the vault is touched.
  const tabId = typeof a.tabId === "string" ? a.tabId : "";
  const tabRefused = tabRefReason(tabId);
  if (tabRefused) return no(tabRefused);
  const name = typeof a.name === "string" ? a.name : "";
  if (!isValidSecretName(name)) return no("invalid_name");
  const origin = normalizeSaveOrigin(a.origin);
  if (!origin) return no("invalid_origin");
  const account = a.account === undefined ? name : typeof a.account === "string" ? a.account : "";
  if (!isStorableUsername(account)) return no("invalid_account");
  const selector = typeof a.selector === "string" && a.selector ? a.selector : null;
  const wantConfirm = a.confirm === true;

  // 2. Never overwrite. A replaced seed locks the human out of the account, and
  //    the page asking for it may be the one steering the caller.
  try { if (await d.hasTotp(name)) return no("exists"); }
  catch (e) { return no(vaultReason(e)); }

  let out: SaveTotpResult | null = null;
  const r: FillResult = await gatedOnOrigin(d, tabId, origin, () => d.confirm("totp_save", origin, name), async (send, guard) => {
    await guard();
    let page: PageRead;
    try { page = await d.readPage(send, selector); } catch { return fail("no_seed_field"); }
    if (page.miss) return fail("no_seed_field");

    let found: { seed: string } | { reason: string };
    if (page.qr) {
      const uri = await d.decodeQr(send, selector).catch(() => null);
      if (!uri) return fail("qr_unsupported");
      found = seedFromTexts([uri]);
    } else {
      found = seedFromTexts(page.texts ?? []);
    }
    if (!("seed" in found)) return fail(found.reason);
    let seed = found.seed;
    let code = "";
    try {
      // The bare origin in the entry's comment is where it was enrolled; that
      // is what lets `fill_totp` type the confirm code back here (issue #10).
      try { await d.storeTotp({ name, account, origin, seed }); } catch (e) { return fail(vaultReason(e)); }
      // 3. Prove it: the stored seed reads back unchanged and makes a code.
      let back: string | null;
      try { back = await d.readSeed(name); } catch { back = null; }
      if (back !== seed) return fail("verify_failed");
      try { code = d.totpCode(seed); } catch { code = ""; }
      if (!/^\d{6}$/.test(code)) return fail("verify_failed");

      out = { saved: true, name, origin, account, verified: true };
      // 4. Optionally type that first code into the confirm box on THIS tab.
      if (wantConfirm) {
        let confirmReason: string | undefined;
        try {
          const sel = chooseOtpField(await d.probeFields(send, OTP_ATTR, nextToken("otp")));
          if (!sel) confirmReason = "no_otp_field";
          else { await guard(); await d.typeIntoField(send, sel, code, guard); }
        } catch (e) {
          confirmReason = e instanceof GateAbort ? e.reason : "confirm_failed";
        }
        out = confirmReason ? { ...out, confirmTyped: false, confirmReason } : { ...out, confirmTyped: true };
      }
      return { filled: true };
    } finally { seed = ""; code = ""; }
  });
  if (out) return out;
  return no(r.reason ?? "tab_unavailable");
}

export const SAVE_TOTP_TOOL = { ...SAVE_TOTP_META, fn: (args: unknown) => saveTotp(args) } as const;
