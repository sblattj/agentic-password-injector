import { parse } from "tldts";
import { normalizeSaveOrigin } from "./validate.ts";

// Sibling hosts (issue #12): a saved login may ALSO fill on an explicit, stored
// list of other hosts on the SAME registrable domain. A bank moves its sign-in
// page from `online.example.com` to `www.example.com`, or an insurer moves it to
// an `identity.` host, and a login saved in the browser keeps the old host.
//
// The rules, each one enforced here and tested in test/siblings.test.ts:
//
// - Opt-in only. No list means exactly the old behaviour: the saved origin only.
// - Exact hosts only. No wildcard, no scheme, no port, no path.
// - Same registrable domain (eTLD+1) as the saved origin, decided by the real
//   Public Suffix List (`tldts`), PRIVATE suffixes included, so `a.github.io`
//   and `b.github.io` are different sites, and `x.co.uk` / `y.co.uk` are too.
// - https only, default port only, on both sides.
// - Checked when the list is SAVED (`apinj-sibling-hosts set` refuses a bad
//   entry) and again when it is READ (an entry hand-edited with `security` that
//   breaks a rule is dropped), so neither check is the only one.

const LABEL = /^(?:xn--)?[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/;

/**
 * The registrable domain of an ASCII hostname, or null when there is none we
 * trust: an IP, a single label, a bare public suffix, or a TLD the list does
 * not know. Null fails closed: no sibling can match it.
 */
export function registrableDomain(host: string): string | null {
  const h = host.toLowerCase();
  if (!h || h.length > 253 || !h.split(".").every((l) => l.length <= 63 && LABEL.test(l))) return null;
  const p = parse(h, { allowPrivateDomains: true });
  if (p.isIp || !p.domain) return null;
  if (!p.isIcann && !p.isPrivate) return null;
  return p.domain;
}

/**
 * A list entry as typed: a bare hostname. Returns the lowercase ASCII host, or
 * null for anything else (a URL, a port, a path, a wildcard, a trailing dot,
 * non-ASCII, which must be written as its `xn--` form).
 */
export function parseSiblingHost(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const h = raw.trim().toLowerCase();
  if (!h || h.length > 253) return null;
  if (!h.split(".").every((l) => l.length > 0 && l.length <= 63 && LABEL.test(l))) return null;
  return h;
}

/** The saved origin's host, when the origin can carry a sibling list at all. */
export function listableHost(savedOrigin: string): string | null {
  const o = normalizeSaveOrigin(savedOrigin);
  if (!o) return null;
  const u = new URL(o);
  if (u.protocol !== "https:" || u.port !== "") return null;
  return registrableDomain(u.hostname) ? u.hostname : null;
}

export type SiblingCheck =
  | { ok: true; hosts: string[] }
  | { ok: false; reason: "bad_saved_origin" | "bad_sibling_host" | "other_registrable_domain"; entry?: string };

/**
 * The save-time check. Every entry must pass, or the whole list is refused and
 * the first bad entry is named (a hostname is not a secret). Duplicates and the
 * saved host itself are dropped, not refused.
 */
export function checkSiblingList(savedOrigin: string, entries: readonly unknown[]): SiblingCheck {
  const saved = listableHost(savedOrigin);
  if (!saved) return { ok: false, reason: "bad_saved_origin" };
  const site = registrableDomain(saved)!;
  const hosts: string[] = [];
  for (const e of entries) {
    const h = parseSiblingHost(e);
    if (!h) return { ok: false, reason: "bad_sibling_host", entry: String(e) };
    if (registrableDomain(h) !== site) return { ok: false, reason: "other_registrable_domain", entry: h };
    if (h !== saved && !hosts.includes(h)) hosts.push(h);
  }
  return { ok: true, hosts };
}

/**
 * The read-time filter: the origins a stored list adds, each `https://host`.
 * Bad entries are DROPPED one by one (a hand edit must not widen anything, and
 * must not take the good entries down with it).
 */
export function siblingOrigins(savedOrigin: string, entries: readonly string[]): string[] {
  const saved = listableHost(savedOrigin);
  if (!saved) return [];
  const site = registrableDomain(saved);
  const out: string[] = [];
  for (const e of entries) {
    const h = parseSiblingHost(e);
    if (!h || h === saved || registrableDomain(h) !== site) continue;
    const o = `https://${h}`;
    if (!out.includes(o)) out.push(o);
  }
  return out;
}
