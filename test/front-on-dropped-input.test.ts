// Issue #26: a fill into a background tab drops its input. The fill step fronts
// its own tab, retries the guarded run once, and always gives the front back.
import { expect, test } from "bun:test";
import { CdpError, type Send } from "../src/cdp.ts";
import { gatedOnOrigin, type GateDeps } from "../src/gated.ts";

function harness(opts: { front?: "ok" | "none"; loaderAfterFront?: string } = {}) {
  const events: string[] = [];
  let loader = "L1";
  const send = (async () => ({})) as unknown as Send;
  const d: GateDeps & { front?: unknown } = {
    resolveTarget: async () => ({ wsUrl: "ws://stub", url: "https://x.com/" }),
    withConn: async (_ws, fn) => fn(send),
    getOrigin: async () => "https://x.com",
    getLoaderId: async () => loader,
    front: async (tabId: string) => {
      events.push(`front:${tabId}`);
      if (opts.front === "none") return null;
      if (opts.loaderAfterFront) loader = opts.loaderAfterFront;
      return { restore: async () => { events.push("restore"); return true; } };
    },
  };
  return { d: d as GateDeps, events };
}

test("dropped input in a hidden tab: front, retry once, land, give the front back", async () => {
  const h = harness();
  let tries = 0;
  const r = await gatedOnOrigin(h.d, "T1", "https://x.com", async () => true, async (_s, guard) => {
    await guard();
    tries++;
    h.events.push(`type#${tries}`);
    if (tries === 1) throw new CdpError("input_dropped", "nothing landed");
    return { filled: true };
  });
  expect(r).toEqual({ filled: true, fronted: true });
  expect(h.events).toEqual(["type#1", "front:T1", "type#2", "restore"]);
});

test("a retry that throws still gives the front back, and reports input_dropped", async () => {
  const h = harness();
  const r = await gatedOnOrigin(h.d, "T1", "https://x.com", async () => true, async (_s, guard) => {
    await guard();
    h.events.push("type");
    throw new CdpError("input_dropped", "nothing landed");
  });
  expect(r).toEqual({ filled: false, reason: "input_dropped" });
  expect(h.events).toEqual(["type", "front:T1", "type", "restore"]);
});

test("no tab to give the front back to: never fronted, never retried", async () => {
  const h = harness({ front: "none" });
  const r = await gatedOnOrigin(h.d, "T1", "https://x.com", async () => true, async (_s, guard) => {
    await guard();
    h.events.push("type");
    throw new CdpError("input_dropped", "nothing landed");
  });
  expect(r).toEqual({ filled: false, reason: "input_dropped" });
  expect(h.events).toEqual(["type", "front:T1"]);
});

test("the guard runs again before the retry: a document that changed is refused, front still restored", async () => {
  const h = harness({ loaderAfterFront: "L2" });
  const r = await gatedOnOrigin(h.d, "T1", "https://x.com", async () => true, async (_s, guard) => {
    await guard();
    h.events.push("type");
    throw new CdpError("input_dropped", "nothing landed");
  });
  expect(r).toEqual({ filled: false, reason: "navigated_during_consent" });
  expect(h.events).toEqual(["type", "front:T1", "restore"]);
});

test("other failures are never retried or fronted", async () => {
  const h = harness();
  const r = await gatedOnOrigin(h.d, "T1", "https://x.com", async () => true, async () => {
    throw new CdpError("focus_lost", "x");
  });
  expect(r).toEqual({ filled: false, reason: "focus_lost" });
  expect(h.events).toEqual([]);
});

