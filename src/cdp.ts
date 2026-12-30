import { originMatches } from "./origin.ts";
import { resolveTabRef } from "./endpoints.ts";

export class CdpError extends Error { constructor(public code: string, msg?: string) { super(msg ? `${code}: ${msg}` : code); } }
// Which browser a tab lives in is decided per call by `resolveTabRef`: a bare id
// is the CDP_BASE browser (default http://127.0.0.1:9222), `endpoint:<name>/<id>`
// is a browser named in CDP_ENDPOINTS. See endpoints.ts.
const TIMEOUT = Number(process.env.CDP_TIMEOUT_MS ?? 15000);
interface RawTarget { id: string; type: string; url: string; webSocketDebuggerUrl?: string; }

export function parseTargets(list: RawTarget[], tabId: string): { wsUrl: string; url: string } {
  const t = list.find((x) => x.id === tabId && x.webSocketDebuggerUrl);
  if (!t) throw new CdpError("tab_unavailable", `no target with id ${tabId}`);
  return { wsUrl: t.webSocketDebuggerUrl!, url: t.url };
}
/**
 * Find a tab's websocket. Throws `unknown_endpoint` / `endpoint_read_only` /
 * `endpoint_config_error` (an EndpointError) before any network call, and
 * `tab_unavailable` when the endpoint has no such target. Only the named
 * endpoint is asked: a bare id is never searched for on another browser.
 */
export async function resolveTarget(tabId: string) {
  const { endpoint, targetId } = resolveTabRef(tabId);
  const res = await fetch(`${endpoint.base}/json/list`);
  return parseTargets((await res.json()) as RawTarget[], targetId);
}
export type CdpListener = (method: string, params: any) => void;
export interface Send {
  <T = any>(method: string, params?: Record<string, unknown>): Promise<T>;
  /** Subscribe to this connection's CDP events; returns the unsubscribe. Absent on a connection with no event stream. */
  on?: (listener: CdpListener) => () => void;
  /** True once the socket has ended, and with it everything this connection had set up in the browser. */
  closed?: () => boolean;
  /** Set only on a `Send` whose page-world lookups run in a frame (src/frames.ts): the connection's own `Send`. */
  root?: Send;
  /** Set only on such a `Send`: the origin that frame, and every frame above it, must still have when typing. */
  frameOrigin?: string;
}

export interface Dispatcher { send: Send; handle: (raw: string) => void; pendingCount: () => number }

/**
 * Request/response multiplexing over one CDP socket, split out from `withConn` so
 * the timer discipline is testable without a live browser.
 *
 * SECURITY (M2): the per-command timeout MUST be cleared the moment the command
 * settles. An uncleared timer keeps its closure — and therefore the `params`
 * object, which for the insert holds the PLAINTEXT password, reachable
 * for CDP_TIMEOUT_MS (15s by default) after the caller has already run
 * `secret = ""`. Clearing on both the resolve and the reject path bounds the
 * plaintext's lifetime to the round-trip.
 */
export function createDispatcher(write: (frame: string) => void, timeoutMs: number = TIMEOUT): Dispatcher {
  let id = 0;
  const pending = new Map<number, { ok: (v: any) => void; err: (e: any) => void; timer: ReturnType<typeof setTimeout> }>();

  const settle = (n: number) => {
    const p = pending.get(n);
    if (!p) return null;
    pending.delete(n);
    clearTimeout(p.timer);
    return p;
  };

  const send: Send = (method, params = {}) => new Promise((ok, err) => {
    const myId = ++id;
    const timer = setTimeout(() => {
      if (settle(myId)) err(new CdpError("cdp_timeout", `${method} timed out`));
    }, timeoutMs);
    pending.set(myId, { ok, err, timer });
    write(JSON.stringify({ id: myId, method, params }));
  });

  const listeners = new Set<CdpListener>();
  send.on = (l) => { listeners.add(l); return () => { listeners.delete(l); }; };

  const handle = (raw: string) => {
    let m: any;
    try { m = JSON.parse(raw); } catch { return; }
    if (!m?.id) {
      if (typeof m?.method === "string") for (const l of [...listeners]) l(m.method, m.params ?? {});
      return;
    }
    const p = settle(m.id);
    if (!p) return;
    m.error ? p.err(new CdpError("cdp_error", m.error.message)) : p.ok(m.result);
  };

  return { send, handle, pendingCount: () => pending.size };
}

export async function withConn<T>(wsUrl: string, fn: (send: Send) => Promise<T>): Promise<T> {
  const ws = new WebSocket(wsUrl);
  await new Promise<void>((ok, err) => { ws.onopen = () => ok(); ws.onerror = () => err(new CdpError("tab_unavailable", "ws open failed")); });
  const { send, handle } = createDispatcher((frame) => ws.send(frame));
  ws.onmessage = (ev) => handle(ev.data as string);
  send.closed = () => ws.readyState === WebSocket.CLOSED;
  try { return await fn(send); } finally { ws.close(); }
}
/**
 * The tab's origin: the page's address, unless the browser says the document's
 * real origin is another one (a sandboxed document keeps its address but has an
 * opaque origin). Then "null", which matches no saved origin.
 */
export async function getOrigin(send: Send): Promise<string> {
  const r = await send<{ result: { value?: string } }>("Runtime.evaluate", { expression: "document.location.origin", returnByValue: true });
  const address = r.result.value ?? "";
  const t = await send<{ frameTree?: { frame?: { securityOrigin?: string } } }>("Page.getFrameTree");
  const real = t?.frameTree?.frame?.securityOrigin;
  return typeof real === "string" && originMatches(real, address) ? address : "null";
}

/**
 * The main frame's `loaderId` — a browser-side identity for the CURRENT document
 * load, read from the Page domain rather than from page-world JS.
 *
 * This is the anti-TOCTOU token (C1): a same-origin string can survive a
 * navigation, and an in-flight cross-origin navigation can land between an origin
 * re-read and the keystroke, but ANY top-level document commit mints a new
 * loaderId. Comparing it before every keystroke is what makes "the tab is still
 * the page the human authorised" a checkable claim.
 *
 * Returns "" if the browser does not answer with one; callers MUST treat an empty
 * value as unverifiable and refuse, never as "unchanged".
 */
export async function getLoaderId(send: Send): Promise<string> {
  const r = await send<{ frameTree?: { frame?: { loaderId?: string } } }>("Page.getFrameTree");
  return r?.frameTree?.frame?.loaderId ?? "";
}
