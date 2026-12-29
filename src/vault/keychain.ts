import type { Cred } from "./chromium.ts";
import { CdpError } from "../cdp.ts";
import { normalizeSaveOrigin } from "../validate.ts";
import { checkSiblingList, listableHost, registrableDomain } from "../siblings.ts";
import { defaultRun, defaultRunStdin, oneAtATime, serviceOf } from "./store.ts";

// Keychain-backed credentials must carry the origin they are bound to, stored in
// the generic-password *comment* attribute (`-j`). Without it the origin gate has
// nothing to compare against and the caller-supplied domain would become the
// binding — which is no binding at all. See docs/keychain-setup.md.
//
//   security add-generic-password -s 'apinj:mybank' -a 'alice' \
//     -w 'password' -j 'https://auth.mybank.com'
//
// The same comment attribute also carries the per-entry capability flags a named
// secret needs (`sel=`, `kind=`), so that widening what may be done with a value
// is a decision a human makes with `security`, not one the caller makes at call
// time. See `parseComment` and `keychainSecret` below.

export function parseAcct(securityGOutput: string): string | null {
  const m = securityGOutput.match(/"acct"<blob>="([^"]*)"/);
  return m ? m[1] : null;
}

/**
 * Per-entry capability flags, carried in the comment attribute alongside the
 * origin. Everything not listed here parses and is ignored — an unknown flag is
 * a typo or a newer writer, and throwing would make one bad character brick an
 * otherwise valid credential.
 */
export interface CommentFlags {
  /** `sel=allow` lets a CALLER supply the CSS selector. Absent = deny. */
  sel?: string;
  /** `kind=text` lets the secret land in a non-password input. Absent = deny. */
  kind?: string;
  [k: string]: string | undefined;
}

// A flag token, `key=value`. An origin never matches it: `https://x.com` stops at
// the colon, and a URL carrying a query string still starts with a scheme.
const FLAG_TOKEN = /^([a-z][a-z0-9_-]*)=(.*)$/i;

/**
 * The entry's comment attribute, split into the bound origin and any flags.
 *
 *   -j 'https://forms.example.com'                    → { origin, flags: {} }
 *   -j 'https://forms.example.com sel=allow kind=text' → { origin, flags: {…} }
 *
 * The bare-origin form is the one every existing entry uses and MUST keep
 * parsing exactly as before; the flags are additive. Order does not matter, and
 * a comment that carries flags but no origin yields origin "" — which fails
 * closed at the call site with `no_origin_binding` rather than letting
 * `sel=allow` be mistaken for a binding.
 */
export function parseComment(securityGOutput: string): { origin: string; flags: CommentFlags } {
  const m = securityGOutput.match(/"icmt"<blob>="([^"]*)"/);
  const flags: CommentFlags = {};
  let origin = "";
  for (const tok of (m ? m[1] : "").split(/\s+/)) {
    if (!tok) continue;
    const f = tok.match(FLAG_TOKEN);
    if (f) { flags[f[1].toLowerCase()] = f[2]; continue; }
    // First bare token is the origin. A SECOND one is neither an origin nor a
    // flag, so it is dropped rather than allowed to replace the binding.
    if (!origin) origin = tok;
  }
  return { origin, flags };
}

/**
 * True only for "no such item". Anything else — access denied, user interaction
 * not allowed, a locked keychain — is a VAULT ERROR and must never be reported as
 * a missing credential (that is the bad-credential-looking shape invariant #3
 * forbids). `security` exits 44 for errSecItemNotFound.
 */
export function isItemNotFound(e: unknown): boolean {
  const err = e as { status?: number; stderr?: unknown };
  if (err?.status === 44) return true;
  if (typeof err?.status === "number") return false;
  return /could not be found/i.test(String(err?.stderr ?? ""));
}

/**
 * Runs `security`, returning null for a genuine miss and THROWING for a vault
 * fault. The thrown message is fixed text: stderr can carry a secret (`-g` prints
 * the password there, which is why no read here passes `-g`), so the captured
 * stderr must never reach an error message or a log.
 */
export type SecurityRunner = (args: string[]) => string | Promise<string>;
export interface KeychainIo { run?: SecurityRunner }

// On macOS this spawns `security`, as always; elsewhere a SecretStore answers
// the same call in the same shape (src/vault/store.ts).
const realRun: SecurityRunner = defaultRun;

async function securityRun(args: string[], run: SecurityRunner = realRun): Promise<string | null> {
  return oneAtATime(serviceOf(args), () => runOrMiss(args, run));
}

/** One `security` run, NOT queued: only for use inside a `oneAtATime` slot (a second slot for the same name would wait forever). */
async function runOrMiss(args: string[], run: SecurityRunner): Promise<string | null> {
  try { return await run(args); }
  catch (e) {
    if (isItemNotFound(e)) return null;
    throw new CdpError("vault_locked", "keychain access failed");
  }
}

// ── The entry a fill was approved for ────────────────────────────────────────
//
// A fill reads an entry twice: its attributes first (which site, which user),
// and the secret much later, past the origin gate and the consent dialog. The
// entry can come to belong to another site or user in between, and its new
// secret must not be typed on the page the old one was approved for.

/** Who an entry belongs to, as `security` printed it: the raw account and comment values. Holds no secret. */
export type EntryStamp = string;

/**
 * The raw values, not the parsed ones: two comments that parse alike still count
 * as a change. Both the rest of the line and the quoted value: a value may hold a
 * quote (the parsers stop there) or a line break (they read past it).
 */
export function entryStamp(attrs: string): EntryStamp {
  return JSON.stringify(["acct", "icmt"].flatMap((k) =>
    ["(.*)", '("[^"]*")'].map((v) => attrs.match(new RegExp(`"${k}"<blob>=${v}`))?.[1] ?? null)));
}

/** `-a <account>` when `security` can select by it: a replace can leave two users under one name for a moment. */
function accountArgs(stamp: EntryStamp): string[] {
  const m = /^"([^"]*)"$/.exec((JSON.parse(stamp) as (string | null)[])[0] ?? "");
  return m && isStorableUsername(m[1]) ? ["-a", m[1]] : [];
}

const changed = () => new CdpError("vault_error", "keychain entry changed since lookup");

/** Throws `vault_error` unless the entry still belongs to the site and user in `seen`. ATTRIBUTES ONLY. */
export async function assertSameEntry(service: string, seen: EntryStamp, io: TotpIo = {}): Promise<void> {
  const now = await securityRun(["find-generic-password", "-s", service, ...accountArgs(seen), ...kcArgs(io)], io.run);
  if (now === null || entryStamp(now) !== seen) throw changed();
}

/**
 * The secret of the entry whose attributes were `seen`. Throws `vault_error` when
 * it is gone or belongs to another site or user now; a new secret for the same
 * site and user is fine. The attributes are read AFTER the secret, so a change
 * made before or during the secret read is seen, also one made by another process.
 */
export async function readSameEntry(service: string, seen: EntryStamp, io: TotpIo = {}): Promise<string> {
  const run = io.run ?? realRun;
  const find = ["find-generic-password", "-s", service, ...accountArgs(seen)];
  return oneAtATime(service, async () => {
    const w = await runOrMiss([...find, "-w", ...kcArgs(io)], run);
    if (w === null) throw new CdpError("vault_error", "keychain entry vanished between lookup and read");
    const now = await runOrMiss([...find, ...kcArgs(io)], run);
    if (now === null || entryStamp(now) !== seen) throw changed();
    return w;
  });
}

function svc(name: string) { return `apinj:${name}`; }

/**
 * SECURITY (I2): the plaintext is read LAZILY.
 *
 * Lookup reads ATTRIBUTES only: plain `find-generic-password` prints `acct` and
 * `icmt` on stdout. Never `-g`: that DECRYPTS the item and prints the password on
 * stderr (issue #21). The password read (`-w`) happens inside `getSecret()`, i.e.
 * only on a path that has already passed the origin gate and the consent dialog. Reading it at lookup time pulled the password into process
 * memory for `list_credentials` (documented metadata-only) and for every
 * origin_mismatch / user_denied abort — decrypting a secret before the user was
 * even asked. The Arc backend was already lazy; this makes the two match.
 */
export async function keychainLookup(name: string, io: KeychainIo = {}): Promise<Cred | null> {
  const attrs = await securityRun(["find-generic-password", "-s", svc(name)], io.run);
  if (attrs === null) return null;
  const acct = parseAcct(attrs);
  // M6: the entry EXISTS but carries no account attribute. That is a
  // misconfigured entry, not an absent one, and reporting `not_found` sends the
  // user hunting for a credential they already created. Surface it as a fault.
  if (!acct) throw new CdpError("vault_error", "keychain entry is missing its account attribute");
  const { origin, flags } = parseComment(attrs);
  const seen = entryStamp(attrs);
  const assertSame = () => assertSameEntry(svc(name), seen, io);
  // Issue #15: a code-only entry holds a placeholder, not a password. It binds the
  // code tools' origin gate and nothing else; its "secret" is never read.
  if (isCodeOnly(flags)) {
    return {
      origin, username: acct, codeOnly: true, assertSame,
      getSecret: () => { throw new CdpError("no_password", "code-only entry has no password"); },
    };
  }
  // origin may be "" — the tools layer fails closed on that rather than guessing.
  return {
    origin,
    username: acct,
    assertSame,
    getSecret: async () => (await readSameEntry(svc(name), seen, io)).trim(),
  };
}

/**
 * The Bitwarden master password, under `apinj-bw:<entry>`. Its own namespace,
 * on purpose: `keychainLookup`/`keychainSecret` only ever read `apinj:<name>`,
 * so no fill tool can type this value into a page (the web vault included).
 * Read with `-w` only, at unlock time. NEVER let it cross a tool boundary.
 */
export async function keychainBwMasterPassword(entry: string, io: KeychainIo = {}): Promise<string | null> {
  const w = await securityRun(["find-generic-password", "-s", `apinj-bw:${entry}`, "-w"], io.run);
  return w === null ? null : (w.replace(/\n$/, "") || null);
}

/**
 * A NAMED SECRET: an SSN, a freeze PIN, an account number — a value that is not
 * a login credential and has no username to show in a consent dialog.
 *
 * Same `apinj:<name>` namespace as a credential, deliberately: one entry, one
 * origin binding, one place to look. The differences from `keychainLookup`:
 *
 * - No account attribute is required. A secret has no username, and demanding
 *   one would make every entry carry a decorative `-a`.
 * - The comment's FLAGS are returned. They are the only thing that can widen
 *   what `fill_secret` is allowed to do with the value, and they are set by a
 *   human at storage time — never by the caller at call time.
 *
 * The plaintext read stays LAZY (I2), for the same reason it is lazy for a
 * credential: the origin gate and the consent dialog both run before it, and an
 * `origin_mismatch` must not have decrypted anything.
 */
export interface SecretEntry {
  origin: string;
  flags: CommentFlags;
  getSecret: () => string | Promise<string>;
}

export async function keychainSecret(name: string, io: KeychainIo = {}): Promise<SecretEntry | null> {
  const attrs = await securityRun(["find-generic-password", "-s", svc(name)], io.run);
  if (attrs === null) return null;
  const { origin, flags } = parseComment(attrs);
  const seen = entryStamp(attrs);
  return { origin, flags, getSecret: async () => (await readSameEntry(svc(name), seen, io)).trim() };
}

// ── Writing a credential (`save_credential`) ─────────────────────────────────
//
// The password must never appear on argv: any local user can read another
// process's arguments with `ps`. So the write goes through `security -i`, which
// reads commands from STDIN, over a pipe.
//
// `security -i` is LINE-oriented and has its own quoting, which is why every
// value is checked here, not just at the tool entry point (the same
// belt-and-braces split as `isValidSecretName` / `safeSecretName`):
//
// - A newline or carriage return would END the command and turn the rest of the
//   value into a SECOND command. Every control character is refused.
// - Inside double quotes, `\"` is a quote and `\\` is a backslash (probed on
//   macOS: `a\b`, `a\\b`, `ab\`, `a\"b`, `it's`, `$HOME`, `{}[]|&;#!*?~%^`
//   all round-trip byte for byte).
// - The line buffer is about 4 KB. A 4000-char password was TRUNCATED to 3998
//   chars and still stored, with exit 1. `SAVE_PASSWORD_MAX` keeps the whole
//   escaped line far below that.
// - Tab and non-ASCII bytes are stored correctly, but `find-generic-password -w`
//   then prints the value as HEX, and `getSecret` above would type the hex. A
//   leading or trailing space would be lost to `getSecret`'s trim. Those values
//   are refused rather than saved in a form `login` would mangle.
// - A username with `"`, `\` or non-ASCII is stored, but `parseAcct` cannot read
//   it back (it returns a truncated name or null), so it is refused too.

/** Longest password `save_credential` accepts. Escaped, it is at most 2048 chars. */
export const SAVE_PASSWORD_MAX = 1024;
export const SAVE_USERNAME_MAX = 128;

/** Printable ASCII, no control characters. */
const PRINTABLE_ASCII = /^[\x20-\x7e]+$/;

/**
 * True when `security -i` can carry the password AND the existing read path
 * (`getSecret`) returns it unchanged. The reason it fails is never reported:
 * "too long" or "has a tab" is a fact about a secret the model must not learn.
 */
export function isStorablePassword(pw: string): boolean {
  if (typeof pw !== "string" || pw.length === 0 || pw.length > SAVE_PASSWORD_MAX) return false;
  if (!PRINTABLE_ASCII.test(pw)) return false;
  return pw === pw.trim();
}

/** Printable ASCII without `"` or `\`, 1 to 128 chars: what `parseAcct` reads back intact. */
export function isStorableUsername(u: string): boolean {
  if (typeof u !== "string" || u.length === 0 || u.length > SAVE_USERNAME_MAX) return false;
  return PRINTABLE_ASCII.test(u) && !/["\\]/.test(u);
}

/**
 * One double-quoted `security -i` argument. Throws (fixed text, no value) on a
 * control character or a non-ASCII byte, so a value that could split the
 * command line never reaches the pipe, whatever the caller validated.
 */
export function securityQuote(v: string): string {
  if (!PRINTABLE_ASCII.test(v)) throw new CdpError("vault_error", "value cannot be written safely");
  return `"${v.replace(/[\\"]/g, "\\$&")}"`;
}

/** Runs `security -i` with `input` on stdin. Output and stderr are discarded by callers. */
export type SecurityStdinRunner = (input: string) => string | Promise<string>;

const realRunStdin: SecurityStdinRunner = defaultRunStdin;

export interface KeychainWriteIo { run?: SecurityRunner; runStdin?: SecurityStdinRunner }

/**
 * Whether `apinj:<name>` exists, and under which account. ATTRIBUTES ONLY: no
 * `-g` (which prints the secret on stderr) and no `-w`. Returns null on a miss
 * and throws `vault_locked` on a fault, like every other read here.
 */
export async function keychainExisting(name: string, io: KeychainWriteIo = {}): Promise<{ account: string | null } | null> {
  const attrs = await securityRun(["find-generic-password", "-s", svc(name)], io.run);
  return attrs === null ? null : { account: parseAcct(attrs) };
}

export interface NewCredential { name: string; origin: string; username: string; password: string }

/**
 * Writes `apinj:<name>` with the account, the bound origin in the comment, and
 * the password, all over stdin. `replace` names the account of the entry being
 * replaced (from `keychainExisting`); omit it for a new entry.
 *
 * Replacing is NOT just `-U`: `-U` matches on service AND account, so with a
 * different username it adds a SECOND item under `apinj:<name>` and the stale
 * one keeps winning lookups (probed). So:
 * - same account: `add-generic-password -U` updates the password and comment in place;
 * - different account: add the new item first, then delete the old one by
 *   account, so a failed add never loses the credential that was there.
 *
 * Every failure throws `vault_error` with fixed text. Nothing from `security`'s
 * output, and nothing of the password, reaches an error.
 */
export async function keychainStore(c: NewCredential, opts: { replace?: { account: string | null } } = {}, io: KeychainWriteIo = {}): Promise<void> {
  if (!isStorablePassword(c.password) || !isStorableUsername(c.username)) {
    throw new CdpError("vault_error", "value cannot be written safely");
  }
  const runStdin = io.runStdin ?? realRunStdin;
  const run = io.run ?? realRun;
  const prev = opts.replace;
  const inPlace = prev !== undefined && prev.account === c.username;
  const line = [
    "add-generic-password",
    ...(inPlace ? ["-U"] : []),
    "-s", securityQuote(svc(c.name)),
    "-a", securityQuote(c.username),
    "-j", securityQuote(c.origin),
    "-w", securityQuote(c.password),
  ].join(" ") + "\n";
  const del = async (args: string[]) => {
    try { await run(args); }
    catch (e) { if (!isItemNotFound(e)) throw new CdpError("vault_error", "old keychain entry could not be removed"); }
  };
  await oneAtATime(svc(c.name), async () => {
    // An old entry with NO account attribute is already unusable (`keychainLookup`
    // rejects it) and cannot be selected by `-a`, so it is removed BEFORE the add:
    // deleting by service alone afterwards could hit the new item instead.
    if (prev !== undefined && !inPlace && !prev.account) await del(["delete-generic-password", "-s", svc(c.name)]);
    try {
      await runStdin(line);
    } catch {
      throw new CdpError("vault_error", "keychain write failed");
    }
    if (prev !== undefined && !inPlace && prev.account) {
      await del(["delete-generic-password", "-s", svc(c.name), "-a", prev.account]);
    }
  });
}

function totpSvc(name: string) { return `apinj-totp:${name}`; }

/**
 * Which keychain the TOTP functions talk to. Unset = the user's default search
 * list (production). The tests set it to a throwaway keychain file so they never
 * touch the login keychain; `security` takes it as the trailing positional
 * argument on both argv and `-i` lines.
 */
export interface TotpIo { run?: SecurityRunner; runStdin?: SecurityStdinRunner; keychain?: string }
const kcArgs = (io: TotpIo) => (io.keychain ? [io.keychain] : []);

/**
 * Fault vs miss (I1): these two used to be bare catch-alls, so a LOCKED keychain
 * or a denied ACL reported `has_totp:false` / `no_totp` — "you never configured
 * TOTP" — for a seed that exists. Both now route through `securityRun`, which
 * returns null ONLY for errSecItemNotFound and throws `vault_locked` otherwise.
 */
export async function keychainHasTotp(name: string, io: TotpIo = {}): Promise<boolean> {
  return (await securityRun(["find-generic-password", "-s", totpSvc(name), ...kcArgs(io)], io.run)) !== null;
}

/**
 * The `apinj-totp:` entry name that holds the seed for this fill, or null
 * (issue #27). ATTRIBUTES ONLY: nothing here reads the seed.
 *
 * The exact entry comes first and is all there is with no `name`:
 * `apinj-totp:<name>`, else `apinj-totp:<domain>`, as before. With a `name`,
 * seeds are also often saved as `<site>-<name>` (`github-alice`), because one
 * site can have several accounts. Those aliases are tried next:
 * `<site>-<name>`, `<registrable domain>-<name>`, `<domain>-<name>`, and one is
 * taken ONLY when its stored account is `name` (`-a` on the lookup): an
 * alias-shaped entry saved for another account never answers for this one.
 */
export async function keychainTotpName(domain: string, name?: string, io: TotpIo = {}): Promise<string | null> {
  const exact = name ?? domain;
  if ((await securityRun(["find-generic-password", "-s", totpSvc(exact), ...kcArgs(io)], io.run)) !== null) return exact;
  if (!name || !isStorableUsername(name)) return null;
  for (const alias of totpAliases(domain, name)) {
    if ((await securityRun(["find-generic-password", "-s", totpSvc(alias), "-a", name, ...kcArgs(io)], io.run)) !== null) return alias;
  }
  return null;
}

/** `<site>-<name>`, `<registrable domain>-<name>`, `<domain>-<name>`, deduped (issue #27). */
function totpAliases(domain: string, name: string): string[] {
  const host = domain.toLowerCase();
  const reg = registrableDomain(host);
  const site = reg ? reg.slice(0, reg.indexOf(".") === -1 ? undefined : reg.indexOf(".")) : null;
  return [...new Set([site, reg, host].filter((s): s is string => !!s).map((s) => `${s}-${name}`))];
}

/**
 * Issue #28: with NO `name`, the seed of the login the domain RESOLVED to.
 * ATTRIBUTES ONLY. The caller never named this entry, so it is held to more
 * than `keychainTotpName`: `apinj-totp:<username>` and each `<site>-<username>`
 * alias count only when the entry's stored account is `username` (`-a`) AND its
 * stored origin is on the same registrable domain as the credential's origin.
 * A same-named seed enrolled for another site or another account is skipped.
 */
export async function keychainTotpNameForLogin(domain: string, username: string, credOrigin: string, io: TotpIo = {}): Promise<string | null> {
  if (!isStorableUsername(username)) return null;
  const site = siteOf(credOrigin);
  if (!site) return null;
  for (const n of [username, ...totpAliases(domain, username)]) {
    const attrs = await securityRun(["find-generic-password", "-s", totpSvc(n), "-a", username, ...kcArgs(io)], io.run);
    if (attrs === null) continue;
    if (siteOf(parseComment(attrs).origin) === site) return n;
  }
  return null;
}

/** The registrable domain of a stored origin, or null. */
export function siteOf(origin: string): string | null {
  const o = normalizeSaveOrigin(origin);
  if (!o) return null;
  try { return registrableDomain(new URL(o).hostname); } catch { return null; }
}

/**
 * Reads the base32 TOTP seed. NEVER let the return value cross a tool boundary.
 * With `seen` (from `keychainTotpEntry`, null when there was no entry), the seed
 * comes back only if the entry is still that one; else this throws `vault_error`.
 */
export async function keychainTotpSeed(name: string, io: TotpIo = {}, seen?: EntryStamp | null): Promise<string | null> {
  if (seen) return (await readSameEntry(totpSvc(name), seen, io)).trim() || null;
  if (seen === null) {
    if (await keychainHasTotp(name, io)) throw changed();
    return null;
  }
  const w = await securityRun(["find-generic-password", "-s", totpSvc(name), "-w", ...kcArgs(io)], io.run);
  return w === null ? null : (w.trim() || null);
}

/**
 * The origins a seed may be typed into BESIDES its credential's origin (issue
 * #10). Read from the `apinj-totp:<name>` entry's comment, ATTRIBUTES ONLY (no
 * `-g`, no `-w`):
 *
 *   -j 'https://account.example.net'                                  → origin
 *   -j 'https://account.example.net fill=https://verify.example.org'  → origin + fill[]
 *
 * The bare origin is where the seed was enrolled (`save_totp` writes the tab's
 * origin there): that page already showed the seed, so typing a code back into
 * it exposes nothing new. `fill=` is a comma-separated list a human adds by
 * hand. Both are set at storage time, never by a caller at fill time, and an
 * entry with neither keeps the old behaviour: the credential's origin only.
 * Origins that do not normalise (http to a non-loopback host, junk) are dropped.
 * `account`: the entry was picked by its account, so read that one, not
 * whichever is found first under the name.
 */
export async function keychainTotpEntry(name: string, io: TotpIo = {}, account?: string): Promise<TotpEntry | null> {
  const attrs = await securityRun(["find-generic-password", "-s", totpSvc(name), ...(account !== undefined ? ["-a", account] : []), ...kcArgs(io)], io.run);
  if (attrs === null) return null;
  const { origin, flags } = parseComment(attrs);
  const fill = (flags.fill ?? "").split(",").map((o) => normalizeSaveOrigin(o)).filter((o): o is string => !!o);
  return { origin: normalizeSaveOrigin(origin) ?? "", fill, seen: entryStamp(attrs) };
}

/** `seen` says which entry this was, so the later seed read can be held to it. */
export interface TotpEntry { origin: string; fill: string[]; seen?: EntryStamp }

export interface NewTotpSeed { name: string; account: string; origin: string; seed: string; fill?: string[] }

/** Base32 alphabet, 16 to 128 chars: what `normalizeTotpSeed` produces. */
const STORABLE_SEED = /^[A-Z2-7]{16,128}$/;

/**
 * Writes `apinj-totp:<name>` over `security -i` (stdin), like `keychainStore`:
 * the seed never lands on argv. There is no replace path on purpose. Overwriting
 * a working seed locks the human out of the account, so an existing entry is
 * refused upstream (`save_totp` → `exists`) and removed only by hand.
 */
export async function keychainStoreTotp(e: NewTotpSeed, io: TotpIo = {}): Promise<void> {
  if (!STORABLE_SEED.test(e.seed) || !isStorableUsername(e.account)) {
    throw new CdpError("vault_error", "value cannot be written safely");
  }
  const comment = [e.origin, ...(e.fill?.length ? [`fill=${e.fill.join(",")}`] : [])].join(" ");
  const line = [
    "add-generic-password",
    "-s", securityQuote(totpSvc(e.name)),
    "-a", securityQuote(e.account),
    "-j", securityQuote(comment),
    "-w", securityQuote(e.seed),
    ...(io.keychain ? [securityQuote(io.keychain)] : []),
  ].join(" ") + "\n";
  try {
    await oneAtATime(totpSvc(e.name), async () => (io.runStdin ?? realRunStdin)(line));
  } catch {
    throw new CdpError("vault_error", "keychain write failed");
  }
}

// ── Sibling hosts (issue #12) ────────────────────────────────────────────────
//
// The opt-in list of other hosts a saved login may fill on, for ANY backend: a
// browser-store row has nowhere to carry it, and copying the password into the
// Keychain just to add a flag would mean a human typing it again. So the list is
// its own entry, keyed by the credential's SAVED HOST (never the caller's domain
// or entry name), and it holds no secret:
//
//   service  apinj-hosts:online.example.com
//   account  online.example.com
//   comment  https://online.example.com hosts=www.example.com,login.example.com
//   password "-"   (a placeholder: `security` needs one; it is never read)
//
// It is read ATTRIBUTES ONLY (no `-g`, no `-w`), and the comment's origin must be
// the saved origin, so an entry copied under another service name binds nothing.
// Write it with `apinj-sibling-hosts set`, which refuses a bad entry; the fill
// path re-checks every entry (src/siblings.ts) and drops a bad one.

function hostsSvc(host: string) { return `apinj-hosts:${host}`; }
const HOSTS_PLACEHOLDER = "-";

/** The stored list for `savedOrigin`, or [] when there is none. Throws `vault_locked` on a fault. */
export async function keychainSiblingHosts(savedOrigin: string, io: TotpIo = {}): Promise<string[]> {
  const host = listableHost(savedOrigin);
  if (!host) return [];
  const attrs = await securityRun(["find-generic-password", "-s", hostsSvc(host), ...kcArgs(io)], io.run);
  if (attrs === null) return [];
  const { origin, flags } = parseComment(attrs);
  if (normalizeSaveOrigin(origin) !== normalizeSaveOrigin(savedOrigin)) return [];
  return (flags.hosts ?? "").split(",").map((h) => h.trim()).filter(Boolean);
}

/**
 * Writes (or replaces, `-U`) the list for `savedOrigin` over `security -i`.
 * Re-validates with `checkSiblingList` whatever the caller did, and throws
 * `invalid_sibling_list` (naming no value) when it does not pass.
 */
export async function keychainStoreSiblingHosts(savedOrigin: string, hosts: readonly string[], io: TotpIo = {}): Promise<string[]> {
  const c = checkSiblingList(savedOrigin, hosts);
  if (!c.ok || c.hosts.length === 0) throw new CdpError("invalid_sibling_list", "sibling list refused");
  const host = listableHost(savedOrigin)!;
  const line = [
    "add-generic-password", "-U",
    "-s", securityQuote(hostsSvc(host)),
    "-a", securityQuote(host),
    "-j", securityQuote(`https://${host} hosts=${c.hosts.join(",")}`),
    "-w", securityQuote(HOSTS_PLACEHOLDER),
    ...(io.keychain ? [securityQuote(io.keychain)] : []),
  ].join(" ") + "\n";
  try { await oneAtATime(hostsSvc(host), async () => (io.runStdin ?? realRunStdin)(line)); }
  catch { throw new CdpError("vault_error", "keychain write failed"); }
  return c.hosts;
}

/** Removes the list. True when one existed. */
export async function keychainClearSiblingHosts(savedOrigin: string, io: TotpIo = {}): Promise<boolean> {
  const host = listableHost(savedOrigin);
  if (!host) return false;
  return (await securityRun(["delete-generic-password", "-s", hostsSvc(host), ...kcArgs(io)], io.run)) !== null;
}


// ── Code-only entries (issue #15) ────────────────────────────────────────────
//
// A site that signs in with an emailed or texted code has no password to save,
// but `fill_email_code` / `fill_sms_code` gate on a saved entry's BOUND origin.
// A code-only entry is that binding and nothing more:
//
//   service  apinj:<name>
//   account  <username>
//   comment  https://www.example.com code=only
//   password "-"   (a placeholder: `security` needs one; it is never read)
//
// `keychainLookup` returns it with `codeOnly: true` and a `getSecret` that
// throws `no_password` without touching the keychain, so `login`, the password
// field and `fill_secret` refuse it. It is written by the `apinj-code-only` CLI,
// never by an MCP tool: a binding the model could create would let it route the
// user's emailed codes to any origin it chose.

export const CODE_ONLY_FLAG = "code=only";
const CODE_ONLY_PLACEHOLDER = "-";

export function isCodeOnly(flags: CommentFlags): boolean {
  return flags.code === "only";
}

/** What sits under `apinj:<name>`, ATTRIBUTES ONLY (no `-g`, no `-w`). null on a miss. */
export async function keychainCodeOnlyEntry(name: string, io: TotpIo = {}): Promise<{ codeOnly: boolean; origin: string; account: string | null } | null> {
  const attrs = await securityRun(["find-generic-password", "-s", svc(name), ...kcArgs(io)], io.run);
  if (attrs === null) return null;
  const { origin, flags } = parseComment(attrs);
  return { codeOnly: isCodeOnly(flags), origin, account: parseAcct(attrs) };
}

export interface NewCodeOnly { name: string; origin: string; username: string }

/**
 * Writes `apinj:<name>` as a code-only entry. Refuses (`has_password`) when the
 * name already holds a real login: that password would need a human to retype
 * it. Replacing another code-only entry deletes it first (it holds no secret, so
 * nothing is lost if the add then fails) so one item stays under the service.
 */
export async function keychainStoreCodeOnly(e: NewCodeOnly, opts: { replace?: boolean } = {}, io: TotpIo = {}): Promise<void> {
  const origin = normalizeSaveOrigin(e.origin);
  if (!origin || !isStorableUsername(e.username)) throw new CdpError("vault_error", "value cannot be written safely");
  const prev = await keychainCodeOnlyEntry(e.name, io);
  if (prev && !prev.codeOnly) throw new CdpError("has_password", "entry holds a real login");
  if (prev && !opts.replace) throw new CdpError("exists", "entry exists");
  if (prev) await securityRun(["delete-generic-password", "-s", svc(e.name), ...kcArgs(io)], io.run);
  const line = [
    "add-generic-password",
    "-s", securityQuote(svc(e.name)),
    "-a", securityQuote(e.username),
    "-j", securityQuote(`${origin} ${CODE_ONLY_FLAG}`),
    "-w", securityQuote(CODE_ONLY_PLACEHOLDER),
    ...(io.keychain ? [securityQuote(io.keychain)] : []),
  ].join(" ") + "\n";
  try { await oneAtATime(svc(e.name), async () => (io.runStdin ?? realRunStdin)(line)); }
  catch { throw new CdpError("vault_error", "keychain write failed"); }
}

/** Removes a code-only entry. Refuses (`has_password`) a real login. True when one existed. */
export async function keychainClearCodeOnly(name: string, io: TotpIo = {}): Promise<boolean> {
  const prev = await keychainCodeOnlyEntry(name, io);
  if (!prev) return false;
  if (!prev.codeOnly) throw new CdpError("has_password", "entry holds a real login");
  return (await securityRun(["delete-generic-password", "-s", svc(name), ...kcArgs(io)], io.run)) !== null;
}
