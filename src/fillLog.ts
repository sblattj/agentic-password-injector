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
  /** The autocomplete value the field carried before the fill, and what it carries now. */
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
  if (p.autocomplete) row.autocomplete = p.autocomplete;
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
