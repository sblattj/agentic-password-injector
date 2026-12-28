// One local log row per injected fill, so a later "Save Password?" prompt (or any
// other surprise after a fill) can be matched to the fill that preceded it.
//
// A row never carries a value: no password, username, code or secret, and no
// selector or URL path. It holds the time, the page host, the kind of field, the
// tool's own process ids and whatever names the calling client gave us.
//
// Where: $APINJ_FILL_LOG if set ("off" turns it off), else
//   macOS:  ~/Library/Logs/agentic-password-injector/fills.jsonl
//   other:  ${XDG_STATE_HOME:-~/.local/state}/agentic-password-injector/fills.jsonl
// Directory 0700, file 0600, append-only JSON lines. A failed write never fails
// the fill.

import { appendFileSync, chmodSync, mkdirSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

export type FillKind = "username" | "password" | "new-password" | "code" | "secret";

export interface FillRow {
  at: string;
  host: string;
  kind: FillKind;
  /** Did the value land in the box (false = the insert was dispatched but the box stayed empty). */
  landed: boolean;
  /** The known autocomplete words the field carried before the fill, and carries now ("other" for any other text). */
  autocomplete?: { before: string; after: string };
  /** How many password-manager extension worlds were quieted (src/saveOffer.ts). */
  saveOffersQuieted: number;
  client?: { name?: string; version?: string };
  session?: string;
  lane?: string;
  pid: number;
  ppid: number;
}

let clientInfo: { name?: string; version?: string } | undefined;

/** mcp.ts sets this from the MCP `initialize` request's clientInfo. */
export function setFillClient(info: { name?: string; version?: string } | undefined): void {
  clientInfo = info ? { name: info.name, version: info.version } : undefined;
}

export function fillLogPath(env: Record<string, string | undefined> = process.env, platform = process.platform): string | null {
  const v = env.APINJ_FILL_LOG;
  if (v === "off" || v === "0") return null;
  if (v) return v;
  if (platform === "darwin") return join(homedir(), "Library", "Logs", "agentic-password-injector", "fills.jsonl");
  const state = env.XDG_STATE_HOME || join(homedir(), ".local", "state");
  return join(state, "agentic-password-injector", "fills.jsonl");
}

// The words the HTML standard gives `autocomplete`. The attribute is page text and
// may hold anything, so only these go in a row; every other word is logged as "other".
const AUTOCOMPLETE_WORDS = new Set((
  "off on shipping billing home work mobile fax pager webauthn " +
  "name honorific-prefix given-name additional-name family-name honorific-suffix nickname username new-password current-password one-time-code " +
  "organization-title organization street-address address-line1 address-line2 address-line3 address-level4 address-level3 address-level2 address-level1 " +
  "country country-name postal-code cc-name cc-given-name cc-additional-name cc-family-name cc-number cc-exp cc-exp-month cc-exp-year cc-csc cc-type " +
  "transaction-currency transaction-amount language bday bday-day bday-month bday-year sex url photo " +
  "tel tel-country-code tel-national tel-area-code tel-local tel-local-prefix tel-local-suffix tel-extension email impp"
).split(" "));

/** The known words of an autocomplete value, lower case; anything else becomes "other". */
export function autocompleteForLog(v: string): string {
  const words = v.trim().toLowerCase().split(/\s+/).filter(Boolean).map((w) => (AUTOCOMPLETE_WORDS.has(w) ? w : "other"));
  return words.length > 5 ? "other" : words.join(" ");
}

export function buildFillRow(
  p: { host: string; kind: FillKind; landed: boolean; autocomplete?: { before: string; after: string }; saveOffersQuieted: number },
  env: Record<string, string | undefined> = process.env,
  now: Date = new Date(),
): FillRow {
  const row: FillRow = {
    at: now.toISOString(),
    host: p.host,
    kind: p.kind,
    landed: p.landed,
    saveOffersQuieted: p.saveOffersQuieted,
    pid: process.pid,
    ppid: process.ppid,
  };
  if (p.autocomplete) {
    row.autocomplete = { before: autocompleteForLog(p.autocomplete.before), after: autocompleteForLog(p.autocomplete.after) };
  }
  if (clientInfo && (clientInfo.name || clientInfo.version)) row.client = clientInfo;
  if (env.CLAUDE_CODE_SESSION_ID) row.session = env.CLAUDE_CODE_SESSION_ID;
  if (env.FLEET_NAME) row.lane = env.FLEET_NAME;
  return row;
}

/** Append one row. Never throws. */
export function logFill(row: FillRow, env: Record<string, string | undefined> = process.env): void {
  const path = fillLogPath(env);
  if (!path) return;
  try {
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    appendFileSync(path, JSON.stringify(row) + "\n", { mode: 0o600 });
    try { chmodSync(path, 0o600); } catch { /* best effort */ }
  } catch { /* a log that cannot be written never fails a fill */ }
}
