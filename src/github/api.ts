// GitHub REST calls made with a token this process holds. The token travels only
// in a request header to the API host; it is never logged, returned, or put in an
// error message. Responses are reduced to metadata (login, expiry, scopes).

export type Fetch = (url: string, init: { method: string; headers: Record<string, string>; body?: string; signal?: AbortSignal }) => Promise<{
  status: number;
  headers: { get(name: string): string | null };
  json(): Promise<unknown>;
}>;

export function apiBase(host: string): string {
  const h = host.toLowerCase();
  return h === "github.com" ? "https://api.github.com" : `https://${h}/api/v3`;
}

export interface TokenUser {
  status: number;
  login?: string;
  /** From `github-authentication-token-expiration`, e.g. "2026-12-29 12:00:00 UTC". Absent for a token that never expires. */
  expires?: string;
  /** From `x-oauth-scopes` (classic tokens only), comma list. */
  scopes?: string;
}

const HEADERS = { Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "apinj-github" };

/** GET /user with `token`. Never throws with the token in the message. */
export async function getUser(token: string, host: string, f: Fetch = fetch as unknown as Fetch, timeoutMs = 20_000, base = apiBase(host)): Promise<TokenUser> {
  let r;
  try {
    r = await f(`${base}/user`, { method: "GET", headers: { ...HEADERS, Authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(timeoutMs) });
  } catch {
    return { status: 0 };
  }
  const out: TokenUser = { status: r.status };
  const exp = r.headers.get("github-authentication-token-expiration");
  if (exp) out.expires = exp;
  const sc = r.headers.get("x-oauth-scopes");
  if (sc !== null) out.scopes = sc.split(",").map((s) => s.trim()).filter(Boolean).join(",");
  if (r.status === 200) {
    const body = (await r.json().catch(() => null)) as { login?: unknown } | null;
    if (body && typeof body.login === "string") out.login = body.login;
  }
  return out;
}

/**
 * Revokes `token` through GitHub's credential-revocation endpoint (POST
 * /credentials/revoke, unauthenticated). Used ONLY for a token this run just
 * minted and must not keep (wrong identity, failed sink). Never for an older
 * token: revoking an old grant can take SSH and deploy keys with it.
 * Returns true on 202.
 */
export async function revokeToken(token: string, host: string, f: Fetch = fetch as unknown as Fetch, timeoutMs = 20_000, base = apiBase(host)): Promise<boolean> {
  try {
    const r = await f(`${base}/credentials/revoke`, {
      method: "POST", headers: { ...HEADERS, "Content-Type": "application/json" },
      body: JSON.stringify({ credentials: [token] }), signal: AbortSignal.timeout(timeoutMs),
    });
    return r.status === 202;
  } catch {
    return false;
  }
}

/** Normalises GitHub's expiry header to ISO 8601 when it parses; otherwise returns it as given. */
export function isoExpiry(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  const m = raw.match(/^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}) ([+-]\d{4}|UTC)$/);
  if (!m) return raw;
  const tz = m[3] === "UTC" ? "Z" : `${m[3].slice(0, 3)}:${m[3].slice(3)}`;
  const d = new Date(`${m[1]}T${m[2]}${tz}`);
  return Number.isNaN(d.getTime()) ? raw : d.toISOString().replace(/\.000Z$/, "Z");
}
