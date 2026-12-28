import { expect, test } from "bun:test";
import { CdpError, type CdpListener, type Send } from "../src/cdp.ts";
import { GateAbort } from "../src/gated.ts";
import {
  SUBMIT_FALLBACK_DEFAULT_MS, SUBMIT_HINTS, chooseSubmit, isPasswordToggle, submitFallbackMs, submitLogin, submitPointExpr, submitStateExpr,
  type SubmitCandidate,
} from "../src/submit.ts";

const PASS = `[data-apinj="i1"]`;
const btn = (o: Partial<SubmitCandidate> & { name?: string } = {}): SubmitCandidate => {
  const { name, ...rest } = o;
  return { scope: 0, native: true, submits: true, names: name ? [name] : [], hints: "", controlsPassword: false, twoState: false, inField: false, inDocument: true, ...rest };
};
const SIGN_IN = btn({ name: "Sign in" });

// ── Picking the button ───────────────────────────────────────────────────────

const TOGGLES: [string, SubmitCandidate][] = [
  ["aria-label", btn({ name: "Show password", submits: false })],
  ["a typeless button (effective type submit)", btn({ name: "Show password" })],
  ["the one word Show", btn({ name: "Show" })],
  ["the one word Hide", btn({ name: "Hide" })],
  ["aria-controls on the password box", btn({ name: "Abc", controlsPassword: true })],
  ["aria-pressed", btn({ name: "Abc", twoState: true })],
  ["no label, in the field's wrapper", btn({ inField: true })],
  ["no label, type=button", btn({ submits: false })],
  ["only a class name", btn({ hints: "btn password-toggle" })],
  ["a title after an icon's text", btn({ names: ["o", "Toggle password visibility"] })],
];

for (const [what, toggle] of TOGGLES) {
  test(`toggle (${what}) is never picked, before or after Sign in, or alone`, () => {
    expect(isPasswordToggle(toggle)).toBe(true);
    expect(chooseSubmit([toggle, SIGN_IN], true)).toBe(1);
    expect(chooseSubmit([SIGN_IN, toggle], true)).toBe(0);
    expect(chooseSubmit([toggle], true)).toBeNull();
    expect(chooseSubmit([{ ...toggle, inDocument: false }], false)).toBeNull();
  });
}

test("a real Sign in button next to the toggle, in the field's wrapper, is still picked", () => {
  const toggle = btn({ name: "Show password", submits: false, inField: true });
  expect(chooseSubmit([toggle, btn({ name: "Sign in", inField: true })], true)).toBe(1);
  expect(chooseSubmit([toggle, btn({ name: "Log in", inField: true, submits: false })], true)).toBe(1);
});

test("a submit button with a name of its own is picked; a type=button Sign in is too", () => {
  expect(chooseSubmit([btn({ name: "Let's go" })], true)).toBe(0);
  expect(chooseSubmit([btn({ name: "Help", submits: false }), btn({ name: "Sign in", submits: false })], true)).toBe(1);
});

test("'Sign in with <provider>' loses to this form's own button", () => {
  expect(chooseSubmit([btn({ name: "Sign in with Example" }), btn({ name: "Enter" })], true)).toBe(1);
  expect(chooseSubmit([btn({ name: "Sign in with Example" }), btn({ name: "Sign in with your password" })], true)).toBe(1);
});

test("a type=button Sign in beats any other submit button", () => {
  for (const other of ["Forgot password", "Sign in with Example", "Enter", "Cancel"])
    expect(chooseSubmit([btn({ name: other }), btn({ name: "Log in", submits: false })], true)).toBe(1);
});

test("a button that is plainly something else is never picked, even alone", () => {
  for (const name of ["Sign in with Example", "Continue with Example", "Forgot password?", "Reset password", "Cancel", "Back", "Create account", "Sign up", "Continue as guest"])
    for (const submits of [true, false]) expect(chooseSubmit([btn({ name, submits })], true)).toBeNull();
  expect(chooseSubmit([btn({ name: "Continue with email" })], true)).toBe(0);
});

test("several plain buttons and none clearly the sign-in: refuse, do not guess", () => {
  expect(chooseSubmit([btn({ name: "Details", submits: false }), btn({ name: "Enter", submits: false })], true)).toBeNull();
  expect(chooseSubmit([], true)).toBeNull();
});

// ── The steps ────────────────────────────────────────────────────────────────

type Step = "click" | "trusted" | "requestSubmit";
/**
 * A page that answers the submit expressions. `on` says what a step does:
 * `moves` after that many more checks, sends a `request`, or goes `busy`.
 */
function page(o: {
  buttons?: SubmitCandidate[]; on?: Partial<Record<Step, { moves?: number; request?: any; busy?: boolean; throws?: string }>>;
  point?: { x: number; y: number } | null; noWorld?: boolean; requestSubmitOk?: boolean; events?: boolean; networkFails?: boolean;
  /** How many re-mask calls find the box readable. */
  readable?: number;
} = {}) {
  const log: string[] = [], expressions: string[] = [], sleeps: number[] = [], calls: [string, any][] = [];
  const listeners = new Set<CdpListener>();
  let movesIn = Infinity, busy = false, throws = "", readable = o.readable ?? 0;
  const took = (s: Step) => {
    log.push(s);
    const r = o.on?.[s];
    if (!r) return;
    if (r.moves !== undefined) movesIn = r.moves;
    if (r.busy) busy = true;
    if (r.throws) throws = r.throws;
    if (r.request) for (const l of listeners) l(r.request.event ?? "Network.requestWillBeSent", r.request);
  };
  const send = (async (method: string, params: any) => {
    calls.push([method, params]);
    if (method === "Network.enable" && o.networkFails) throw new CdpError("cdp_error", "no Network");
    if (method === "Input.dispatchMouseEvent") { if (params.type === "mouseReleased") took("trusted"); return {}; }
    if (method === "Page.getFrameTree") return { frameTree: { frame: { id: "TOP" } } };
    if (method === "Page.createIsolatedWorld") return o.noWorld ? {} : { executionContextId: 7 };
    if (method !== "Runtime.evaluate") return {};
    const e: string = params.expression;
    expressions.push(e);
    const value = (v: unknown) => ({ result: { value: v } });
    if (e.includes("buttons:out")) return value({ href: "https://idp.example/login", hasForm: true, buttons: o.buttons ?? [SIGN_IN] });
    if (e.includes("b.click()")) { took("click"); return value("Sign in"); }
    if (e.includes("scrollIntoView")) return value(o.point === undefined ? { x: 40, y: 20 } : o.point);
    if (e.includes("f.requestSubmit(")) { if (o.requestSubmitOk === false) return value(false); took("requestSubmit"); return value(true); }
    if (e.includes("return 'idle'")) {
      if (throws) throw new CdpError(throws as any, "x");
      return value(movesIn-- <= 0 ? "moved" : busy ? "busy" : "idle");
    }
    if (e.includes("p.type='password'")) return value(readable-- > 0);
    throw new Error(`unexpected expression: ${e.slice(0, 60)}`);
  }) as Send;
  if (o.events !== false) send.on = (l) => { listeners.add(l); return () => { listeners.delete(l); }; };
  const run = (guard: () => Promise<void> = async () => {}, waitMs = 1000) =>
    submitLogin(send, guard, async (ms) => { sleeps.push(ms); }, waitMs, PASS);
  return { run, log, expressions, sleeps, calls, listeners };
}
const no = (reason: keyof typeof SUBMIT_HINTS, submitVia?: string) =>
  ({ submitted: false, ...(submitVia ? { submitVia } : {}), reason, hint: SUBMIT_HINTS[reason] }) as any;
const POST = { requestId: "1", type: "Fetch", request: { method: "POST" } };

test("a click the page reacts to, at once or late, is a click and nothing more", async () => {
  for (const moves of [0, 3]) {
    const p = page({ on: { click: { moves } } });
    expect(await p.run()).toEqual({ submitted: true, submitVia: "click" });
    expect(p.log).toEqual(["click"]);
    expect(p.sleeps).toHaveLength(moves + 1);
  }
});

test("only a toggle on the form: nothing is clicked", async () => {
  const p = page({ buttons: [btn({ name: "Show password" })] });
  expect(await p.run()).toEqual(no("no_submit_button"));
  expect(p.log).toEqual([]);
  expect(p.sleeps).toEqual([]);
});

test("a page that only accepts trusted clicks is submitted by a CDP mouse click (issue #11)", async () => {
  const p = page({ on: { trusted: { moves: 0 } } });
  expect(await p.run()).toEqual({ submitted: true, submitVia: "trustedClick" });
  expect(p.log).toEqual(["click", "trusted"]);
  // Focus emulation wraps the click: a background tab drops CDP mouse input without it.
  const input = p.calls.filter(([m]) => /^(Input|Emulation)/.test(m)).map(([, a]) => a.type ?? a.enabled);
  expect(input).toEqual([true, "mouseMoved", "mousePressed", "mouseReleased", false]);
});

test("a page that ignores both clicks is submitted by requestSubmit, once", async () => {
  const p = page({ on: { requestSubmit: { moves: 0 } } });
  expect(await p.run()).toEqual({ submitted: true, submitVia: "requestSubmit" });
  expect(p.log).toEqual(["click", "trusted", "requestSubmit"]);
});

test("a covered button gets no trusted click; requestSubmit still runs", async () => {
  const p = page({ point: null, on: { requestSubmit: { moves: 0 } } });
  expect(await p.run()).toEqual({ submitted: true, submitVia: "requestSubmit" });
  expect(p.log).toEqual(["click", "requestSubmit"]);
});

test("the click point is read in a world of its own; without one there is no trusted click", async () => {
  const p = page({ on: { trusted: { moves: 0 } } });
  await p.run();
  expect(p.calls.find(([m]) => m === "Page.createIsolatedWorld")?.[1].frameId).toBe("TOP");
  const points = p.calls.filter(([, a]) => a?.expression?.includes("scrollIntoView"));
  expect(points.map(([, a]) => a.contextId)).toEqual([7]);
  const q = page({ noWorld: true, on: { requestSubmit: { moves: 0 } } });
  expect(await q.run()).toEqual({ submitted: true, submitVia: "requestSubmit" });
  expect(q.log).toEqual(["click", "requestSubmit"]);
});

test("a page that ignores every step is NOT submitted", async () => {
  expect(await page().run()).toEqual(no("submit_no_effect", "requestSubmit"));
  expect(await page({ requestSubmitOk: false }).run()).toEqual(no("submit_no_effect", "trustedClick"));
  expect(await page({ requestSubmitOk: false, point: null }).run()).toEqual(no("submit_no_effect", "click"));
});

const SENT: [string, any][] = [
  ["a POST", POST],
  ["a page load", { requestId: "1", type: "Document", request: { method: "GET" } }],
  ["a GET still waiting for its answer", { requestId: "1", type: "XHR", request: { method: "GET" } }],
  ["a WebSocket frame", { event: "Network.webSocketFrameSent" }],
];
for (const [what, request] of SENT) {
  test(`never submits twice: after ${what}, a page that stays put gets no second step`, async () => {
    const p = page({ on: { click: { request } } });
    expect(await p.run()).toEqual(no("submit_unconfirmed", "click"));
    expect(p.log).toEqual(["click"]);
    expect(p.sleeps.reduce((a, b) => a + b, 0)).toBe(2000); // one more wait for the answer, then stop
  });
}

test("a slow answer inside the second wait still counts as submitted", async () => {
  const p = page({ on: { click: { request: POST, moves: 6 } } });
  expect(await p.run()).toEqual({ submitted: true, submitVia: "click" });
  expect(p.log).toEqual(["click"]);
});

test("a beacon or a preflight is not a sign-in: the next step still runs", async () => {
  for (const type of ["Ping", "CSPViolationReport", "Preflight"]) {
    const p = page({ on: { click: { request: { ...POST, type } }, trusted: { moves: 0 } } });
    expect(await p.run()).toEqual({ submitted: true, submitVia: "trustedClick" });
  }
});

test("a request sent by the trusted click stops requestSubmit", async () => {
  const p = page({ on: { trusted: { request: POST } } });
  expect(await p.run()).toEqual(no("submit_unconfirmed", "trustedClick"));
  expect(p.log).toEqual(["click", "trusted"]);
});

test("a button that went busy was taken: no second step", async () => {
  const p = page({ on: { click: { busy: true } } });
  expect(await p.run()).toEqual(no("submit_unconfirmed", "click"));
  expect(p.log).toEqual(["click"]);
});

test("with no way to watch requests, nothing is ruled out: no second step", async () => {
  for (const o of [{ events: false }, { networkFails: true }]) {
    const p = page(o);
    expect(await p.run()).toEqual(no("submit_unconfirmed", "click"));
    expect(p.log).toEqual(["click"]);
  }
});

test("request bodies stay out of the events, and the watch is undone", async () => {
  const p = page({ on: { click: { moves: 0 } } });
  await p.run();
  expect(p.calls.find(([m]) => m === "Network.enable")?.[1]).toEqual({ maxPostDataSize: 0 });
  expect(p.calls.at(-1)?.[0]).toBe("Network.disable");
  expect(p.listeners.size).toBe(0);
});

test("a destroyed page context means it moved; a page that stopped answering does not", async () => {
  expect(await page({ on: { click: { throws: "cdp_error" } } }).run()).toEqual({ submitted: true, submitVia: "click" });
  const p = page({ on: { click: { throws: "cdp_timeout" } } });
  expect(await p.run()).toEqual(no("submit_unconfirmed", "click"));
  expect(p.log).toEqual(["click"]);
});

test("the guard runs before a second step; a moved page means the click worked", async () => {
  const p = page();
  expect(await p.run(async () => { throw new GateAbort("navigated_during_consent"); })).toEqual({ submitted: true, submitVia: "click" });
  expect(p.log).toEqual(["click"]);
  await expect(page().run(async () => { throw new Error("boom"); })).rejects.toThrow("boom");
});

test("a readable password box is set back and reported; one that will not stay masked is too", async () => {
  expect(await page({ readable: 1 }).run()).toEqual({ ...no("submit_no_effect", "requestSubmit"), passwordRemasked: true });
  expect(await page({ readable: Infinity }).run()).toEqual({ ...no("submit_no_effect", "requestSubmit"), passwordVisible: true });
});

test("wait 0 turns the second steps off, not the check", async () => {
  const p = page();
  expect(await p.run(undefined, 0)).toEqual(no("submit_no_effect", "click"));
  expect(p.log).toEqual(["click"]);
  expect(p.sleeps.reduce((a, b) => a + b, 0)).toBe(SUBMIT_FALLBACK_DEFAULT_MS);
  expect(await page({ on: { click: { moves: 0 } } }).run(undefined, 0)).toEqual({ submitted: true, submitVia: "click" });
});

test("no expression reads the value out, and the box is found by its stamp", async () => {
  const p = page();
  await p.run();
  expect(p.expressions.some((e) => /return p\.value|value:p\.value/.test(e))).toBe(false);
  expect(p.expressions.find((e) => e.includes("return 'idle'"))).toContain(JSON.stringify(PASS));
});

test("the point check only accepts the button itself or its children, after scrolling it into view", () => {
  const e = submitPointExpr("t-0");
  for (const s of ["elementFromPoint", "b.contains(", "scrollIntoView"]) expect(e).toContain(s);
});

test("the state check embeds the URL and the label as JSON literals (no injection)", () => {
  const evil = `https://x/"+alert(1)+"`;
  expect(submitStateExpr(PASS, "t-0", evil, "a")).toContain(JSON.stringify(evil));
  expect(submitStateExpr(PASS, "t-0", "https://x/", evil)).toContain(JSON.stringify(evil));
});

test("APINJ_SUBMIT_FALLBACK_MS: default, override, 0, junk, cap", () => {
  expect(submitFallbackMs({})).toBe(SUBMIT_FALLBACK_DEFAULT_MS);
  expect(submitFallbackMs({ APINJ_SUBMIT_FALLBACK_MS: "1500" })).toBe(1500);
  expect(submitFallbackMs({ APINJ_SUBMIT_FALLBACK_MS: "0" })).toBe(0);
  expect(submitFallbackMs({ APINJ_SUBMIT_FALLBACK_MS: "soon" })).toBe(SUBMIT_FALLBACK_DEFAULT_MS);
  expect(submitFallbackMs({ APINJ_SUBMIT_FALLBACK_MS: "-5" })).toBe(SUBMIT_FALLBACK_DEFAULT_MS);
  expect(submitFallbackMs({ APINJ_SUBMIT_FALLBACK_MS: "999999" })).toBe(15_000);
});
