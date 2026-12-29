import { Database } from "bun:sqlite";
import { mkdtempSync, rmSync } from "node:fs";
import { copyFile } from "node:fs/promises";
import { tmpdir, homedir } from "node:os";
import { join } from "node:path";
import { decryptChromium } from "./decrypt.ts";
import { execSecurity, oneAtATime } from "./store.ts";
import { CdpError } from "../cdp.ts";
import { PUBLIC_SUFFIXES as SUFFIXES } from "../domain.ts";
export interface Cred {
  origin: string; username: string;
  /** Usually async (a `security` run, or an HTTP call for Bitwarden). Callers always await it. */
  getSecret: () => string | Promise<string>;
  /** Set by the Keychain: throws `vault_error` when the entry belongs to another site or user since lookup. Reads no secret. */
  assertSame?: () => Promise<void>;
  /** Set by backends that know it from list metadata (Bitwarden). Absent = ask the Keychain. */
  hasTotp?: boolean;
  /** Set by backends that hold the TOTP seed with the login (Bitwarden). Absent = the Keychain `apinj-totp:` entry. */
  getTotpSeed?: () => Promise<string | null>;
  /** Issue #15: a Keychain code-only entry (comment flag `code=only`). It binds the code tools only; there is no password. */
  codeOnly?: boolean;
}
/** One Chromium-family browser whose saved logins we can read. */
export interface BrowserProfile {
  /** Display name, used in error messages. */
  name: string;
  /** Path of the `Login Data` file, relative to the home directory. */
  loginDataPath: string;
  /** macOS Keychain service holding the browser's encryption key ("<name> Safe Storage"; Helium: "Helium Storage Key"). */
  keychainService: string;
}
export const HELIUM: BrowserProfile = {
  name: "Helium",
  loginDataPath: "Library/Application Support/net.imput.helium/Default/Login Data",
  // Helium names its Keychain item "Helium Storage Key", not "Helium Safe Storage".
  keychainService: "Helium Storage Key",
};
export const VIVALDI: BrowserProfile = {
  name: "Vivaldi",
  loginDataPath: "Library/Application Support/Vivaldi/Default/Login Data",
  keychainService: "Vivaldi Safe Storage",
};
export const ARC: BrowserProfile = {
  name: "Arc",
  loginDataPath: "Library/Application Support/Arc/User Data/Default/Login Data",
  keychainService: "Arc Safe Storage",
};
async function keychainSecret(p: BrowserProfile): Promise<string> {
  try { return (await oneAtATime(p.keychainService, () => execSecurity(["find-generic-password", "-s", p.keychainService, "-w"]))).trim(); }
  catch { throw new CdpError("vault_locked", `${p.keychainService} key unreadable, grant Keychain access`); }
}
// Multi-label public suffixes, single-sourced in src/domain.ts (the list itself
// had drifted 78 entries behind the entry-point copy). Not the full PSL — the job
// here is to refuse a KEY THAT MATCHES EVERYTHING, not to be authoritative about
// registrability. `tools.ts:isValidDomain` is the first guard at the entry point;
// this is the second, INDEPENDENT one, and neither is allowed to be the only one.

const LABEL = /^(?:xn--)?[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/;

function labelsOf(s: string): string[] | null {
  const parts = s.split(".");
  return parts.every((p) => LABEL.test(p)) ? parts : null;
}

/**
 * Is `d` a plausible REGISTRABLE domain to look credentials up by?
 *
 * A bare TLD ("com") or a public suffix ("co.uk") is a key that matches every
 * saved login, which turns a metadata-only lookup into a bank-enumeration sweep.
 * Refuse both, and refuse anything that is not a syntactically clean hostname.
 */
export function isRegistrableDomain(raw: string): boolean {
  const d = raw.trim().toLowerCase();
  if (!d || d.length > 253) return false;
  const labels = labelsOf(d);
  if (!labels || labels.length < 2) return false;
  return !SUFFIXES.has(d);
}

/**
 * Host match on LABEL BOUNDARIES, never on raw suffix text. `endsWith("." + d)`
 * alone accepts nothing dangerous by itself, but `endsWith(d)` sloppiness in the
 * same shape is what makes `evilmybank.com` look like `mybank.com`, and an
 * unvalidated `d` makes `com` match the whole vault. Both are closed here.
 */
export function hostMatches(host: string, domain: string): boolean {
  const d = domain.trim().toLowerCase().replace(/\.$/, "");
  if (!isRegistrableDomain(d)) return false;
  const h = host.trim().toLowerCase().replace(/\.$/, "");
  if (!labelsOf(h)) return false;
  return h === d || h.endsWith("." + d);
}
/**
 * "The browser is not installed / has no login DB" is a MISS. "macOS refused to let us
 * read it" is a FAULT. Collapsing the second into the first reports a locked
 * vault as `not_found`, which reads like "you have no such credential" — the
 * bad-credential-looking shape invariant #3 forbids.
 *
 * Anything unrecognised is treated as denied: a false `vault_locked` is a
 * confusing message, a false `not_found` sends the user hunting for a
 * credential they already have.
 */
export function classifyCopyError(e: unknown): "missing" | "denied" {
  const err = e as { code?: string; message?: string };
  if (err?.code === "ENOENT") return "missing";
  return "denied";
}

export interface ArcIo {
  copy?: (src: string, dest: string) => void | Promise<void>;
  /** Test seam: replaces the Keychain read of the browser's encryption key. */
  keySecret?: (p: BrowserProfile) => string | Promise<string>;
}
export type BrowserIo = ArcIo;

/** Read saved logins from any Chromium-family browser described by `profile`. */
export async function chromiumLookup(profile: BrowserProfile, domain: string, io: BrowserIo = {}, opts: { name?: string } = {}): Promise<Cred | null> {
  const copy = io.copy ?? copyFile;
  const src = join(homedir(), profile.loginDataPath);
  const dir = mkdtempSync(join(tmpdir(), "apinj-"));
  const tmp = join(dir, "Login Data");
  try {
    try { await copy(src, tmp); }
    catch (e) {
      if (classifyCopyError(e) === "missing") return null; // genuine miss
      throw new CdpError("vault_locked", `${profile.name} Login Data unreadable, grant Full Disk Access`);
    }
    const db = new Database(tmp, { readonly: true });
    let rows: { origin_url: string; username_value: string; password_value: Uint8Array }[];
    try {
      rows = db.query("SELECT origin_url, username_value, password_value FROM logins").all() as { origin_url: string; username_value: string; password_value: Uint8Array }[];
    } finally {
      db.close();
    }
    // `name`, when supplied, SELECTS: only a row whose username is that name may
    // be returned. Taking the first domain hit instead would hand back a
    // different account than the caller asked to log into.
    const row = rows.find((r) => {
      if (opts.name !== undefined && r.username_value !== opts.name) return false;
      try { return hostMatches(new URL(r.origin_url).hostname, domain); } catch { return false; }
    });
    if (!row) return null;
    return { origin: new URL(row.origin_url).origin, username: row.username_value, getSecret: async () => decryptChromium(Buffer.from(row.password_value), await (io.keySecret ?? keychainSecret)(profile)) };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

export const heliumLookup = (domain: string, io: BrowserIo = {}, opts: { name?: string } = {}) => chromiumLookup(HELIUM, domain, io, opts);
export const vivaldiLookup = (domain: string, io: BrowserIo = {}, opts: { name?: string } = {}) => chromiumLookup(VIVALDI, domain, io, opts);
export const arcLookup = (domain: string, io: BrowserIo = {}, opts: { name?: string } = {}) => chromiumLookup(ARC, domain, io, opts);
