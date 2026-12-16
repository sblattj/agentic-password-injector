// Issue #26: frontTab over a fake browser: which tab is given the front back, and when nothing is fronted.
import { expect, test } from "bun:test";
import type { Send } from "../src/cdp.ts";
import { frontTab, type FrontIo } from "../src/front.ts";

// ── frontTab itself, over a fake browser ─────────────────────────────────────
function browser(pages: { id: string; vis: "visible" | "hidden"; focus?: boolean }[], opts: { meVisibleAfterActivate?: boolean } = {}) {
  const calls: string[] = [];
  const state = new Map(pages.map((p) => [p.id, { ...p }]));
  const io: FrontIo = {
    ref: (t) => ({ base: "http://b", targetId: t }),
    list: async () => pages.map((p) => ({ id: p.id, type: "page", url: "https://x.com/", webSocketDebuggerUrl: `ws://${p.id}` })),
    activate: async (_b, id) => {
      calls.push(`activate:${id}`);
      for (const s of state.values()) { s.vis = "hidden"; s.focus = false; }
      const s = state.get(id)!;
      if (id !== "ME" || opts.meVisibleAfterActivate !== false) { s.vis = "visible"; s.focus = true; }
    },
    probe: async (ws) => { const s = state.get(ws.slice(5))!; return [s.vis, !!s.focus]; },
    sleep: async () => {},
    now: (() => { let t = 0; return () => (t += 100); })(),
  };
  const send = (async (m: string) => (m === "Runtime.evaluate" ? { result: { value: state.get("ME")!.vis } } : {})) as unknown as Send;
  return { io, send, calls };
}

test("frontTab: picks the focused visible tab, fronts mine, restore gives it back", async () => {
  const b = browser([{ id: "ME", vis: "hidden" }, { id: "BG", vis: "visible" }, { id: "HUMAN", vis: "visible", focus: true }]);
  const f = await frontTab("ME", b.send, b.io);
  expect(f).not.toBeNull();
  expect(b.calls).toEqual(["activate:ME"]);
  expect(await f!.restore()).toBe(true);
  expect(b.calls).toEqual(["activate:ME", "activate:HUMAN"]);
});

test("frontTab: a tab that is already visible is never fronted", async () => {
  const b = browser([{ id: "ME", vis: "visible", focus: true }, { id: "HUMAN", vis: "visible" }]);
  expect(await frontTab("ME", b.send, b.io)).toBeNull();
  expect(b.calls).toEqual([]);
});

test("frontTab: no visible tab to give back to means no front", async () => {
  const b = browser([{ id: "ME", vis: "hidden" }, { id: "OTHER", vis: "hidden" }]);
  expect(await frontTab("ME", b.send, b.io)).toBeNull();
  expect(b.calls).toEqual([]);
});

test("frontTab: a tab that never turns visible is given straight back (bounded), not left in front", async () => {
  const b = browser([{ id: "ME", vis: "hidden" }, { id: "HUMAN", vis: "visible", focus: true }], { meVisibleAfterActivate: false });
  expect(await frontTab("ME", b.send, b.io)).toBeNull();
  expect(b.calls).toEqual(["activate:ME", "activate:HUMAN"]);
});

test("frontTab: an endpoint tab ref fronts on that endpoint's base with the bare target id", async () => {
  const b = browser([{ id: "ME", vis: "hidden" }, { id: "HUMAN", vis: "visible", focus: true }]);
  const seen: string[] = [];
  const io: FrontIo = { ...b.io, ref: (t) => { seen.push(t); return { base: "http://b", targetId: t.split("/").pop()! }; }, activate: async (base, id) => { seen.push(`${base}:${id}`); await b.io.activate(base, id); } };
  const f = await frontTab("endpoint:other/ME", b.send, io);
  await f!.restore();
  expect(seen).toEqual(["endpoint:other/ME", "http://b:ME", "http://b:HUMAN"]);
});
