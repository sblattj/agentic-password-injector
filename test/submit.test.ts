import { expect, test } from "bun:test";
import type { Send } from "../src/cdp.ts";
import { GateAbort } from "../src/gated.ts";
import {
  REQUEST_SUBMIT_EXPR, SUBMIT_CLICK_EXPR, SUBMIT_FALLBACK_DEFAULT_MS, submitFallbackMs, submitStuckExpr, submitWithFallback,
} from "../src/submit.ts";

/**
 * A page that answers the three submit expressions. `reactsAfterChecks` is how
 * many "still stuck?" polls answer true before the page reacts to the click
 * (Infinity = a page that ignores the click, like the Okta verify button).
 */
function page(o: { form?: boolean; reactsAfterChecks?: number; requestSubmitOk?: boolean } = {}) {
  const log: string[] = [];
  let checks = 0;
  const send = (async (method: string, params: any) => {
    if (method !== "Runtime.evaluate") return { result: {} };
    const e: string = params.expression;
    if (e === SUBMIT_CLICK_EXPR) { log.push("click"); return { result: { value: o.form === false ? null : "https://idp.example/login" } }; }
    if (e === REQUEST_SUBMIT_EXPR) { log.push("requestSubmit"); return { result: { value: o.requestSubmitOk ?? true } }; }
    if (e === submitStuckExpr("https://idp.example/login")) {
      checks++; log.push("check");
      return { result: { value: checks <= (o.reactsAfterChecks ?? 0) } };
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

test("a click the page ignores falls back to requestSubmit once the wait is spent", async () => {
  const p = page({ reactsAfterChecks: Infinity });
  expect(await submitWithFallback(p.send, okGuard, p.sleep, 3000)).toEqual({ submitted: true, submitVia: "requestSubmit" });
  expect(p.log.filter((x) => x === "requestSubmit")).toHaveLength(1);
  expect(p.log.at(-1)).toBe("requestSubmit");
  expect(p.sleeps.reduce((a, b) => a + b, 0)).toBe(3000);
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

test("requestSubmit failing in the page leaves the click as the answer", async () => {
  const p = page({ reactsAfterChecks: Infinity, requestSubmitOk: false });
  expect(await submitWithFallback(p.send, okGuard, p.sleep, 500)).toEqual({ submitted: true, submitVia: "click" });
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
