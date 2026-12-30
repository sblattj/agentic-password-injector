import { expect, test } from "bun:test";
import { createDispatcher, getLoaderId, getOrigin, parseTargets, withConn } from "../src/cdp.ts";
import type { Send } from "../src/cdp.ts";

test("parseTargets finds a page by id", () => {
  const list = [{ id: "AAA", type: "page", url: "https://x.com", webSocketDebuggerUrl: "ws://a" }];
  expect(parseTargets(list, "AAA")).toEqual({ wsUrl: "ws://a", url: "https://x.com" });
});
test("parseTargets throws tab_unavailable when missing", () => {
  expect(() => parseTargets([], "AAA")).toThrow("tab_unavailable");
});

// ── M2: the per-command timeout must be CLEARED when the command settles ─────
//
// An uncleared 15s timer keeps its closure — and with it the `params` object,
// which for `Input.insertText` is the PLAINTEXT password — reachable long after
// the caller ran `secret = ""`. That turns a bounded round-trip into a 15-second
// plaintext residency for every keystroke the tool sends.

const SECRET = "hunter2-must-not-linger";

/**
 * Counts UNCLEARED timers by wrapping the globals. Must stay installed while the
 * dispatcher runs, so `restore` is explicit rather than scoped to a callback.
 */
function timerCounter() {
  const realSet = globalThis.setTimeout, realClear = globalThis.clearTimeout;
  const live = new Set<unknown>();
  (globalThis as any).setTimeout = (cb: any, ms: any, ...rest: any[]) => {
    const h = (realSet as any)(cb, ms, ...rest); live.add(h); return h;
  };
  (globalThis as any).clearTimeout = (h: any) => { live.delete(h); return (realClear as any)(h); };
  return {
    live: () => live.size,
    restore: () => {
      for (const h of live) (realClear as any)(h);
      globalThis.setTimeout = realSet; globalThis.clearTimeout = realClear;
    },
  };
}

test("M2: a resolved command leaves NO timer holding the typed plaintext", async () => {
  const frames: string[] = [];
  const t = timerCounter();
  try {
    const { send, handle } = createDispatcher((f) => frames.push(f), 15000);

    const p = send("Input.insertText", { text: SECRET });
    expect(frames.join("")).toContain(SECRET); // the command really did carry it
    expect(t.live()).toBe(1);                  // …and a timer really was armed

    handle(JSON.stringify({ id: 1, result: {} }));
    await p;

    expect(t.live()).toBe(0); // ← the timer, and its hold on the plaintext, is gone
  } finally { t.restore(); }
});

test("M2: an ERRORED command clears its timer too", async () => {
  const t = timerCounter();
  try {
    const { send, handle } = createDispatcher(() => {}, 15000);
    const p = send("Input.insertText", { text: SECRET });
    handle(JSON.stringify({ id: 1, error: { message: "boom" } }));
    await expect(p).rejects.toThrow("cdp_error");
    expect(t.live()).toBe(0);
  } finally { t.restore(); }
});

test("M2: the timeout still fires when the browser never answers", async () => {
  const { send } = createDispatcher(() => {}, 5);
  await expect(send("Runtime.evaluate", {})).rejects.toThrow("cdp_timeout");
});

test("M2: settled commands are dropped from the pending map", async () => {
  const d = createDispatcher(() => {}, 15000);
  const p = d.send("Runtime.evaluate", {});
  expect(d.pendingCount()).toBe(1);
  d.handle(JSON.stringify({ id: 1, result: { ok: true } }));
  await p;
  expect(d.pendingCount()).toBe(0);
  d.handle(JSON.stringify({ id: 1, result: {} })); // a duplicate reply is inert
  expect(d.pendingCount()).toBe(0);
});

// ── C1's token source: the main frame's loaderId, read browser-side ──────────

test("getLoaderId reads the main frame's loaderId from the Page domain", async () => {
  const calls: string[] = [];
  const send: Send = (async (method: string) => {
    calls.push(method);
    return { frameTree: { frame: { id: "F1", loaderId: "LDR-42", url: "https://x.com" } } };
  }) as Send;
  expect(await getLoaderId(send)).toBe("LDR-42");
  // Browser-side, not page-world JS: a page cannot forge what it never evaluates.
  expect(calls).toEqual(["Page.getFrameTree"]);
});

test("getLoaderId returns '' when the browser gives no answer, so callers fail closed", async () => {
  const send: Send = (async () => ({})) as Send;
  expect(await getLoaderId(send)).toBe("");
});

// ── Events: login's submit watches requests on the same connection ───────────

test("events reach listeners until they unsubscribe, and never settle a command", async () => {
  const d = createDispatcher(() => {}, 15000);
  const seen: string[] = [];
  const off = d.send.on!((method, params) => { seen.push(`${method}:${params.type ?? ""}`); });
  const p = d.send("Runtime.evaluate", {});
  d.handle(JSON.stringify({ method: "Network.requestWillBeSent", params: { type: "Fetch" } }));
  d.handle(JSON.stringify({ method: "Page.loadEventFired" }));
  expect(d.pendingCount()).toBe(1);
  d.handle(JSON.stringify({ id: 1, result: {} }));
  await p;
  off();
  d.handle(JSON.stringify({ method: "Network.requestWillBeSent", params: {} }));
  expect(seen).toEqual(["Network.requestWillBeSent:Fetch", "Page.loadEventFired:"]);
});

test("getOrigin: the address counts only when the browser says the document really has that origin", async () => {
  const at = (address: string, securityOrigin?: string) => getOrigin((async (m: string) =>
    m === "Runtime.evaluate" ? { result: { value: address } } : { frameTree: { frame: { securityOrigin } } }) as unknown as Send);
  expect(await at("https://example.test", "https://example.test")).toBe("https://example.test");
  expect(await at("http://localhost:8080", "http://localhost:8080")).toBe("http://localhost:8080");
  expect(await at("https://example.test", "://")).toBe("null");
  expect(await at("https://example.test", "https://other.test")).toBe("null");
  expect(await at("https://example.test")).toBe("null");
});

test("withConn says when its socket has ended", async () => {
  let peer: { close: () => void } | undefined;
  const s = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: (q, v) => (v.upgrade(q) ? undefined : new Response("no")), websocket: { open: (w) => { peer = w; }, message: () => {} } });
  try {
    await withConn(`ws://127.0.0.1:${s.port}`, async (send) => {
      expect(send.closed!()).toBe(false);
      peer!.close();
      for (let i = 0; i < 200 && !send.closed!(); i++) await Bun.sleep(5);
      expect(send.closed!()).toBe(true);
    });
  } finally { await s.stop(true); }
});
