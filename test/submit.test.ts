import { expect, test } from "bun:test";
import type { Send } from "../src/cdp.ts";
import { GateAbort } from "../src/gated.ts";
import {
  REQUEST_SUBMIT_EXPR, SUBMIT_CLICK_EXPR, SUBMIT_POINT_EXPR, SUBMIT_FALLBACK_DEFAULT_MS, submitFallbackMs, submitStuckExpr, submitWithFallback,
} from "../src/submit.ts";

/**
 * A page that answers the three submit expressions. `reactsAfterChecks` is how
 * many "still stuck?" polls answer true before the page reacts to the click
 * (Infinity = a page that ignores the click, like the Okta verify button).
 */
function page(o: {
  form?: boolean; reactsAfterChecks?: number; requestSubmitOk?: boolean;
  /** Where the button's centre is; null = covered by another element (or gone). */
  point?: { x: number; y: number } | null;
  /** The page reacts to a trusted (CDP mouse) click, like a handler that checks event.isTrusted. */
  trustedReacts?: boolean;
} = {}) {
  const log: string[] = [];
  let checks = 0;
  let trusted = false;
  const send = (async (method: string, params: any) => {
    if (method === "Input.dispatchMouseEvent") {
      log.push(`${params.type}@${params.x},${params.y}`);
      if (params.type === "mouseReleased" && o.trustedReacts) trusted = true;
      return {};
    }
    if (method === "Emulation.setFocusEmulationEnabled") { log.push(`focus:${params.enabled}`); return {}; }
    if (method !== "Runtime.evaluate") return { result: {} };
    const e: string = params.expression;
    if (e === SUBMIT_POINT_EXPR) { log.push("point"); return { result: { value: o.point === undefined ? { x: 40, y: 20 } : o.point } }; }
    if (e === SUBMIT_CLICK_EXPR) { log.push("click"); return { result: { value: o.form === false ? null : "https://idp.example/login" } }; }
    if (e === REQUEST_SUBMIT_EXPR) { log.push("requestSubmit"); return { result: { value: o.requestSubmitOk ?? true } }; }
    if (e === submitStuckExpr("https://idp.example/login")) {
      checks++; log.push("check");
      return { result: { value: !trusted && checks <= (o.reactsAfterChecks ?? 0) } };
    }
    throw new Error(`unexpected expression: ${e.slice(0, 60)}`);
  }) as Send;
  const sleeps: number[] = [];
  const sleep = async (ms: number) => { sleeps.push(ms); };
  return { send, log, sleeps, sleep };
}

const okGuard = async () => {};

test("a click the page reacts to is reported as a click, no fallback", async () => {
  const p = page({ reactsAfterChecks: 0 });
  expect(await submitWithFallback(p.send, okGuard, p.sleep, 3000)).toEqual({ submitted: true, submitVia: "click" });
  expect(p.log).toEqual(["click", "check"]);
});

test("a page that reacts late (within the wait) is still a click", async () => {
  const p = page({ reactsAfterChecks: 3 });
  expect(await submitWithFallback(p.send, okGuard, p.sleep, 3000)).toEqual({ submitted: true, submitVia: "click" });
  expect(p.log).toEqual(["click", "check", "check", "check", "check"]);
});

test("a page that ignores the scripted AND the trusted click falls back to requestSubmit", async () => {
  const p = page({ reactsAfterChecks: Infinity });
  expect(await submitWithFallback(p.send, okGuard, p.sleep, 3000)).toEqual({ submitted: true, submitVia: "requestSubmit" });
  expect(p.log.filter((x) => x === "requestSubmit")).toHaveLength(1);
  expect(p.log.at(-1)).toBe("requestSubmit");
  expect(p.log).toContain("mouseReleased@40,20");
  expect(p.sleeps.reduce((a, b) => a + b, 0)).toBe(6000); // one wait after each click
});

test("a page that only accepts trusted clicks is submitted by a CDP mouse click (issue #11)", async () => {
  const p = page({ reactsAfterChecks: Infinity, trustedReacts: true });
  expect(await submitWithFallback(p.send, okGuard, p.sleep, 3000)).toEqual({ submitted: true, submitVia: "trustedClick" });
  const i = p.log.indexOf("point");
  // Focus emulation wraps the click: a background tab drops CDP mouse input without it.
  expect(p.log.slice(i, i + 6)).toEqual(["point", "focus:true", "mouseMoved@40,20", "mousePressed@40,20", "mouseReleased@40,20", "focus:false"]);
  expect(p.log).not.toContain("requestSubmit");
});

test("the trusted click re-checks the guard first; a moved page means the scripted click worked", async () => {
  const p = page({ reactsAfterChecks: Infinity, trustedReacts: true });
  let guards = 0;
  const guard = async () => { guards++; throw new GateAbort("navigated_during_consent"); };
  expect(await submitWithFallback(p.send, guard, p.sleep, 1000)).toEqual({ submitted: true, submitVia: "click" });
  expect(guards).toBe(1);
  expect(p.log).not.toContain("point");
  expect(p.log.some((x) => x.startsWith("mouse"))).toBe(false);
});

test("a covered button (the point hits something else) gets no trusted click; requestSubmit still runs", async () => {
  const p = page({ reactsAfterChecks: Infinity, trustedReacts: true, point: null });
  expect(await submitWithFallback(p.send, okGuard, p.sleep, 1000)).toEqual({ submitted: true, submitVia: "requestSubmit" });
  expect(p.log.some((x) => x.startsWith("mouse"))).toBe(false);
  expect(p.sleeps.reduce((a, b) => a + b, 0)).toBe(1000); // no second wait when no trusted click was sent
});

test("the point check only accepts the button itself or its children, after scrolling it into view", () => {
  expect(SUBMIT_POINT_EXPR).toContain("elementFromPoint");
  expect(SUBMIT_POINT_EXPR).toContain("b.contains(");
  expect(SUBMIT_POINT_EXPR).toContain("scrollIntoView");
});

test("the fallback re-checks the guard; a moved page means the click worked and nothing more fires", async () => {
  const p = page({ reactsAfterChecks: Infinity });
  let guards = 0;
  const guard = async () => { guards++; throw new GateAbort("navigated_during_consent"); };
  expect(await submitWithFallback(p.send, guard, p.sleep, 1000)).toEqual({ submitted: true, submitVia: "click" });
  expect(guards).toBe(1);
  expect(p.log).not.toContain("requestSubmit");
});

test("a non-gate error from the guard is not swallowed", async () => {
  const p = page({ reactsAfterChecks: Infinity });
  const guard = async () => { throw new Error("boom"); };
  await expect(submitWithFallback(p.send, guard, p.sleep, 500)).rejects.toThrow("boom");
});

test("requestSubmit failing in the page leaves the last click as the answer", async () => {
  const p = page({ reactsAfterChecks: Infinity, requestSubmitOk: false, point: null });
  expect(await submitWithFallback(p.send, okGuard, p.sleep, 500)).toEqual({ submitted: true, submitVia: "click" });
  const q = page({ reactsAfterChecks: Infinity, requestSubmitOk: false });
  expect(await submitWithFallback(q.send, okGuard, q.sleep, 500)).toEqual({ submitted: true, submitVia: "trustedClick" });
});

test("no form or button: not submitted, no waiting", async () => {
  const p = page({ form: false });
  expect(await submitWithFallback(p.send, okGuard, p.sleep, 3000)).toEqual({ submitted: false });
  expect(p.sleeps).toEqual([]);
});

test("wait 0 disables the fallback", async () => {
  const p = page({ reactsAfterChecks: Infinity });
  expect(await submitWithFallback(p.send, okGuard, p.sleep, 0)).toEqual({ submitted: true, submitVia: "click" });
  expect(p.log).toEqual(["click"]);
});

test("APINJ_SUBMIT_FALLBACK_MS: default, override, 0, junk, cap", () => {
  expect(submitFallbackMs({})).toBe(SUBMIT_FALLBACK_DEFAULT_MS);
  expect(submitFallbackMs({ APINJ_SUBMIT_FALLBACK_MS: "1500" })).toBe(1500);
  expect(submitFallbackMs({ APINJ_SUBMIT_FALLBACK_MS: "0" })).toBe(0);
  expect(submitFallbackMs({ APINJ_SUBMIT_FALLBACK_MS: "soon" })).toBe(SUBMIT_FALLBACK_DEFAULT_MS);
  expect(submitFallbackMs({ APINJ_SUBMIT_FALLBACK_MS: "-5" })).toBe(SUBMIT_FALLBACK_DEFAULT_MS);
  expect(submitFallbackMs({ APINJ_SUBMIT_FALLBACK_MS: "999999" })).toBe(15_000);
});

test("the stuck check embeds the URL as a JSON literal (no injection through the URL)", () => {
  const e = submitStuckExpr(`https://x/"+alert(1)+"`);
  expect(e).toContain(JSON.stringify(`https://x/"+alert(1)+"`));
});
