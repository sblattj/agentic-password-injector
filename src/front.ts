import { withConn, type Send } from "./cdp.ts";
import { resolveTabRef } from "./endpoints.ts";

// Issue #26: a background tab can drop the insert (Vivaldi dropped
// `Input.insertText`, used until 0.20, even with focus emulation on), so the fill
// comes back `input_dropped`. `frontTab` brings
// the fill's own tab to the front for one retry and hands back a `restore` that
// activates the tab that was in front before. It fronts only when it can name
// that tab, and only a tab that reads hidden; every wait is bounded.

/** How long the fronted tab may take to read visible before it is given straight back. */
export const FRONT_WAIT_MS = 3000;
/** How long `restore` waits for the previous tab to read visible again. */
export const RESTORE_WAIT_MS = 1000;
/** How long one other tab may take to say whether it is visible. */
export const PROBE_MS = 1500;
/** At most this many other tabs are asked, in /json/list order. */
export const PROBE_MAX = 16;

export interface FrontPage { id: string; type: string; url: string; webSocketDebuggerUrl?: string }
export interface FrontIo {
  /** The endpoint base and bare target id for a tab ref (`<id>` or `endpoint:<name>/<id>`). */
  ref: (tabId: string) => { base: string; targetId: string };
  list: (base: string) => Promise<FrontPage[]>;
  activate: (base: string, targetId: string) => Promise<void>;
  /** [visibilityState, hasFocus] of another tab, or null when it does not answer in time. */
  probe: (wsUrl: string) => Promise<[string, boolean] | null>;
  sleep: (ms: number) => Promise<void>;
  now: () => number;
}
export interface Fronted { restore: () => Promise<boolean> }

const withTimeout = <T>(p: Promise<T>, ms: number): Promise<T | null> =>
  new Promise((res) => {
    const t = setTimeout(() => res(null), ms);
    p.then((v) => { clearTimeout(t); res(v); }, () => { clearTimeout(t); res(null); });
  });

export const REAL_FRONT_IO: FrontIo = {
  ref: (tabId) => { const { endpoint, targetId } = resolveTabRef(tabId); return { base: endpoint.base, targetId }; },
  list: async (base) => {
    const r = await fetch(`${base}/json/list`, { signal: AbortSignal.timeout(3000) });
    const d = (await r.json()) as FrontPage[];
    return Array.isArray(d) ? d.filter((t) => t && t.type === "page") : [];
  },
  activate: async (base, id) => {
    const r = await fetch(`${base}/json/activate/${encodeURIComponent(id)}`, { signal: AbortSignal.timeout(3000) });
    if (!r.ok) throw new Error(`activate ${r.status}`);
  },
  probe: (ws) => withTimeout(withConn(ws, async (send) => {
    const r = await send<{ result: { value?: unknown } }>("Runtime.evaluate", {
      expression: "[document.visibilityState, document.hasFocus()]", returnByValue: true,
    });
    const v = r?.result?.value;
    return Array.isArray(v) ? [String(v[0]), v[1] === true] as [string, boolean] : null;
  }), PROBE_MS),
  sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
  now: () => Date.now(),
};

async function ownVisibility(send: Send): Promise<string | null> {
  try {
    const r = await send<{ result: { value?: unknown } }>("Runtime.evaluate", { expression: "document.visibilityState", returnByValue: true });
    return typeof r?.result?.value === "string" ? r.result.value : null;
  } catch { return null; }
}

/**
 * Front the fill's tab when it is hidden. Returns null (and changes nothing) when the tab is not hidden, when no
 * other tab reads visible (there would be nothing to give the front back to), or when anything fails. When the tab
 * does not turn visible within `FRONT_WAIT_MS`, the front is given straight back and null is returned.
 */
export async function frontTab(tabId: string, send: Send, io: FrontIo = REAL_FRONT_IO): Promise<Fronted | null> {
  if ((await ownVisibility(send)) !== "hidden") return null;
  let base: string, me: string, prev: string | null = null;
  try {
    ({ base, targetId: me } = io.ref(tabId));
    const others = (await io.list(base)).filter((t) => t.id !== me && t.webSocketDebuggerUrl).slice(0, PROBE_MAX);
    const answers = await Promise.all(others.map((t) => io.probe(t.webSocketDebuggerUrl!).catch(() => null)));
    const visible = others.filter((_, i) => answers[i]?.[0] === "visible");
    const focused = others.filter((_, i) => answers[i]?.[0] === "visible" && answers[i]?.[1] === true);
    prev = (focused[0] ?? visible[0])?.id ?? null;
    if (!prev) return null;
    await io.activate(base, me);
  } catch { return null; }

  const back = prev;
  const restore = async (): Promise<boolean> => {
    try {
      await io.activate(base, back);
      const t = (await io.list(base)).find((p) => p.id === back);
      const end = io.now() + RESTORE_WAIT_MS;
      while (t?.webSocketDebuggerUrl) {
        if ((await io.probe(t.webSocketDebuggerUrl))?.[0] === "visible") return true;
        if (io.now() >= end) return false;
        await io.sleep(50);
      }
      return false;
    } catch { return false; }
  };

  const end = io.now() + FRONT_WAIT_MS;
  for (;;) {
    if ((await ownVisibility(send)) === "visible") return { restore };
    if (io.now() >= end) { await restore(); return null; }
    await io.sleep(50);
  }
}
