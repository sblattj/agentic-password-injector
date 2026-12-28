// The pure and wire-level half of filling inside a same-origin frame. What a
// real browser does (origins, focus, a swapped frame) is test/live-frame-login.ts.
import { expect, test } from "bun:test";
import { CdpError, type Send } from "../src/cdp.ts";
import { GateAbort } from "../src/gated.ts";
import { allowedFrames, MAX_FRAMES, scanFrames, type FrameNode } from "../src/frames.ts";
import { typeIntoField } from "../src/inject.ts";
import { fillCredential, fillSecret, fillTotp, login, type Deps } from "../src/tools.ts";

const O = "https://example.test";
const SECRET = "SENTINEL-not-a-password";

const node = (id: string, url: string, childFrames: FrameNode[] = [], securityOrigin?: string): FrameNode => ({
  frame: { id, url, loaderId: `L-${id}`, securityOrigin: securityOrigin ?? (URL.canParse(url) ? new URL(url).origin : "://") },
  childFrames,
});
const ids = (t: FrameNode) => allowedFrames(t, O).map((r) => r.frameId);

test("a frame of the tab's own origin is allowed, at any depth of the same origin", () => {
  expect(ids(node("top", `${O}/`, [node("a", `${O}/form`, [node("b", `${O}/inner`)])]))).toEqual(["a", "b"]);
});

for (const [name, child] of [
  ["another origin", node("x", "https://evil.test/form")],
  ["a subdomain", node("x", "https://login.example.test/form")],
  ["another port", node("x", "https://example.test:8443/form")],
  ["another scheme", node("x", "http://example.test/form")],
  ["a sandboxed document (the browser says its origin is opaque, its address looks right)", node("x", `${O}/form`, [], "://")],
  ["an opaque origin spelled null", node("x", `${O}/form`, [], "null")],
  ["about:blank that inherits the origin", node("x", "about:blank", [], O)],
  ["srcdoc that inherits the origin", node("x", "about:srcdoc", [], O)],
  ["blob: that inherits the origin", node("x", `blob:${O}/1`, [], O)],
  ["data:", node("x", "data:text/html,x", [], "://")],
  ["a document its parent wrote, which carries the parent's address", node("x", `${O}/`)],
  ["a frame with no loaderId", { frame: { id: "x", url: `${O}/form`, securityOrigin: O } }],
  ["a frame with no origin", { frame: { id: "x", url: `${O}/form`, loaderId: "L" } }],
] as [string, FrameNode][]) {
  test(`refused: ${name}`, () => {
    expect(ids(node("top", `${O}/`, [child, node("ok", `${O}/form`)]))).toEqual(["ok"]);
  });
}

test("refused: a same-origin frame under a foreign one, and everything under a refused top document", () => {
  expect(ids(node("top", `${O}/`, [node("x", "https://evil.test/", [node("a", `${O}/form`)])]))).toEqual([]);
  expect(ids(node("top", `${O}/`, [node("x", "about:blank", [node("a", `${O}/form`)], O)]))).toEqual([]);
  expect(ids(node("top", `${O}/`, [node("a", `${O}/form`)], "://"))).toEqual([]);
  expect(allowedFrames(undefined, O)).toEqual([]);
});

/** A tab whose frame tree a test can swap out. Each frame's world has the context id 100 + its index. */
function tab(first: FrameNode, insert: () => unknown = () => ({ result: { value: "ok" } })) {
  const state = { tree: first };
  const calls: { method: string; params: any }[] = [];
  const send = (async (method: string, params: any = {}) => {
    calls.push({ method, params });
    if (method === "Page.getFrameTree") return { frameTree: state.tree };
    if (method === "Page.createIsolatedWorld") return { executionContextId: 100 };
    if (method === "Runtime.evaluate") {
      if (params.returnByValue === false) return { result: { objectId: "BOX" } };
      if (params.expression.includes("contentDocument")) return { result: { value: ["other_origin", "<b>page text</b>"] } };
      return { result: { value: "ok" } };
    }
    if (method === "Runtime.callFunctionOn") {
      if (params.functionDeclaration.includes("execCommand")) return insert();
      return { result: { value: true } };
    }
    return {};
  }) as Send;
  return { send, calls, state };
}
const oneFrame = () => node("top", `${O}/`, [node("a", `${O}/form`)]);
const noGuard = async () => {};
const sentSecret = (calls: { params: any }[]) => calls.filter((c) => JSON.stringify(c.params).includes(SECRET));

test("in a frame, lookups run in the frame's own world and the value goes only to the checked insert", async () => {
  const t = tab(oneFrame());
  const { places, refused } = await scanFrames(t.send, noGuard, O);
  expect(places.length).toBe(1);
  expect(refused).toEqual(["other_origin"]); // page-supplied words outside the fixed list are dropped
  t.calls.length = 0;
  await typeIntoField(places[0].send, "#p", SECRET, places[0].guard);
  expect(t.calls.filter((c) => c.method === "Runtime.evaluate").every((c) => c.params.contextId === 100)).toBe(true);
  expect(t.calls.some((c) => c.method === "Input.insertText")).toBe(false);
  const got = sentSecret(t.calls);
  expect(got.length).toBe(1);
  expect(got[0].params.arguments).toEqual([{ value: SECRET }, { value: O }]);
  // The frame's identity is re-read as the last thing before the value leaves.
  const at = t.calls.findIndex((c) => c === got[0]);
  expect(t.calls[at - 1].method).toBe("Page.getFrameTree");
});

for (const [name, tree] of [
  ["navigated (a new loaderId)", node("top", `${O}/`, [{ frame: { id: "a", url: `${O}/form`, loaderId: "L-2", securityOrigin: O } }])],
  ["swapped for another frame", node("top", `${O}/`, [node("b", `${O}/form`)])],
  ["now on another origin", node("top", `${O}/`, [node("a", "https://evil.test/form")])],
  ["moved under a foreign parent", node("top", `${O}/`, [node("x", "https://evil.test/", [node("a", `${O}/form`)])])],
  ["gone", node("top", `${O}/`)],
] as [string, FrameNode][]) {
  test(`a frame that is ${name} at the last check gets nothing`, async () => {
    const t = tab(oneFrame());
    const { places } = await scanFrames(t.send, noGuard, O);
    t.state.tree = tree;
    await expect(typeIntoField(places[0].send, "#p", SECRET, places[0].guard)).rejects.toThrow("frame_changed");
    expect(sentSecret(t.calls)).toEqual([]);
  });
}

test("a parent frame that reloaded counts as a change too", async () => {
  const t = tab(node("top", `${O}/`, [node("m", `${O}/mid`, [node("a", `${O}/form`)])]));
  const { places } = await scanFrames(t.send, noGuard, O);
  const next = node("top", `${O}/`, [node("m", `${O}/mid`, [node("a", `${O}/form`)])]);
  next.childFrames![0].frame.loaderId = "L-m2";
  t.state.tree = next;
  await expect(places[1].guard()).rejects.toThrow("frame_changed");
});

test("the tab's own guard still runs, first, for a fill in a frame", async () => {
  const t = tab(oneFrame());
  const { places } = await scanFrames(t.send, async () => { throw new GateAbort("navigated_during_consent"); }, O);
  await expect(places[0].guard()).rejects.toThrow("navigated_during_consent");
});

for (const [status, code] of [["focus", "focus_lost"], ["frame", "frame_changed"], [undefined, "frame_changed"]] as const) {
  test(`the insert's own answer ${status} is ${code}`, async () => {
    const t = tab(oneFrame(), () => ({ result: { value: status } }));
    const { places } = await scanFrames(t.send, noGuard, O);
    await expect(typeIntoField(places[0].send, "#p", SECRET, places[0].guard)).rejects.toThrow(code);
  });
}

test("more frames than the cap: none is offered", async () => {
  const t = tab(node("top", `${O}/`, Array.from({ length: MAX_FRAMES + 1 }, (_, i) => node(`f${i}`, `${O}/form`))));
  expect(await scanFrames(t.send, noGuard, O)).toMatchObject({ places: [], tooMany: true });
});

// ── The tools ────────────────────────────────────────────────────────────────

const topSend = (async () => ({})) as unknown as Send;
const frameSend = () => (async () => ({})) as unknown as Send;

/** Top document with nothing in it; `frames` say what each frame holds. */
function deps(frames: { send: Send; has?: boolean; throws?: boolean }[], over: Partial<Deps> = {}, refused: any[] = []) {
  const typed: { inFrame: boolean; sel: string }[] = [];
  const inFrame = (s: Send) => frames.find((f) => f.send === s);
  const d = {
    resolveCredential: async () => ({ cred: { origin: O, username: "me", getSecret: () => SECRET } }),
    resolveSecret: async () => ({ origin: O, flags: {}, getSecret: () => SECRET }),
    resolveTarget: async () => ({ wsUrl: "ws://x", url: O }),
    withConn: async (_: string, fn: any) => fn(topSend),
    getOrigin: async () => O, getLoaderId: async () => "L",
    confirmInjection: async () => true, confirmSecret: async () => true,
    detectLoginFields: async (s: Send) => {
      if (inFrame(s)?.throws) throw new CdpError("cdp_error");
      return inFrame(s)?.has ? { user: "#u", pass: "#p" } : {};
    },
    probeFields: async (s: Send) => inFrame(s)?.has
      ? [{ sel: "#p", type: "password", name: "", id: "", placeholder: "", label: "", autocomplete: "one-time-code", focused: false }] : [],
    inspectField: async (s: Send) => (inFrame(s)?.has ? { type: "password", visible: true } : null),
    typeIntoField: async (s: Send, sel: string, _v: string, guard: any) => { await guard?.(); typed.push({ inFrame: !!inFrame(s), sel }); },
    totpCode: () => "123456", keychainHasTotp: () => true, keychainTotpSeed: () => "S",
    scanFrames: async () => ({ places: frames.map((f) => ({ send: f.send, guard: noGuard })), refused }),
    ...over,
  } as unknown as Deps;
  return { d, typed };
}
const args = { tabId: "T", domain: "example.test" };

test("every filling tool reaches a box in the frame and says so", async () => {
  for (const go of [
    (d: Deps) => login(args, d),
    (d: Deps) => fillCredential({ ...args, field: "username" }, d),
    (d: Deps) => fillCredential({ ...args, field: "password" }, d),
    (d: Deps) => fillTotp(args, d),
    (d: Deps) => fillTotp({ ...args, selector: "#p" }, d),
    (d: Deps) => fillSecret({ tabId: "T", name: "pin" }, d),
  ]) {
    const { d, typed } = deps([{ send: frameSend(), has: true }]);
    expect(await go(d)).toMatchObject({ filled: true, inFrame: true });
    expect(typed.length > 0 && typed.every((t) => t.inFrame)).toBe(true);
  }
});

test("two frames that both match: refused, nothing typed", async () => {
  const { d, typed } = deps([{ send: frameSend(), has: true }, { send: frameSend(), has: true }]);
  expect(await login(args, d)).toEqual({ filled: false, reason: "ambiguous_frame" });
  expect(await fillTotp(args, d)).toEqual({ filled: false, reason: "ambiguous_frame" });
  expect(await fillSecret({ tabId: "T", name: "pin" }, d)).toEqual({ filled: false, reason: "ambiguous_frame" });
  expect(typed).toEqual([]);
});

test("a frame that broke while it was searched could be a second match: refused", async () => {
  const { d, typed } = deps([{ send: frameSend(), has: true }, { send: frameSend(), throws: true }]);
  expect(await login(args, d)).toEqual({ filled: false, reason: "frame_changed" });
  expect(typed).toEqual([]);
});

test("a field in the top document wins and no frame is looked at", async () => {
  let scans = 0;
  const { d, typed } = deps([{ send: frameSend(), has: true }], {
    detectLoginFields: async () => ({ user: "#tu", pass: "#tp" }),
    scanFrames: async () => { scans++; return { places: [], refused: [] }; },
  });
  expect(await login(args, d)).toEqual({ filled: true, submitted: false });
  expect(typed.map((t) => t.sel)).toEqual(["#tu", "#tp"]);
  expect(scans).toBe(0);
});

test("a miss names the kinds of frame that were not searched", async () => {
  const { d } = deps([], {}, ["other_origin"]);
  const r = await login(args, d);
  expect(r).toMatchObject({ filled: false, reason: "no_password_field", refusedFrames: ["other_origin"] });
  expect(r.hint).toContain("never searched or filled");
});

const box = (over: object) => ({ sel: "#b", type: "text", name: "", id: "", placeholder: "", label: "", autocomplete: "", focused: false, ...over });

test("in a frame only a box labelled for the job is picked, never a lone or a focused one", async () => {
  for (const [fields, filled] of [
    [[box({})], false],
    [[box({ focused: true }), box({ sel: "#c" })], false],
    [[box({ name: "username" }), box({ sel: "#c" })], true],
  ] as const) {
    const f = frameSend();
    const { d } = deps([{ send: f }], { probeFields: async (s: Send) => (s === f ? [...fields] : []) as any });
    expect((await fillCredential({ ...args, field: "username" }, d)).filled).toBe(filled);
    const code = fields.map((x) => (x.name ? { ...x, name: "otp" } : x));
    const t = deps([{ send: f }], { probeFields: async (s: Send) => (s === f ? code : []) as any });
    expect((await fillTotp(args, t.d)).filled).toBe(filled);
  }
});

test("boxes the page itself leaves unclear are refused, not passed on to a frame; a search box is not one", async () => {
  const f = frameSend();
  const on = (top: any[]) => deps([{ send: f }], {
    probeFields: async (s: Send) => (s === f ? [box({ name: "username", autocomplete: "one-time-code" })] : top) as any,
  }).d;
  const two = [box({ name: "first" }), box({ sel: "#c", name: "second" })];
  expect(await fillCredential({ ...args, field: "username" }, on(two))).toEqual({ filled: false, reason: "no_username_field" });
  expect(await fillTotp(args, on(two))).toEqual({ filled: false, reason: "no_otp_field" });
  const search = [box({ name: "search" }), box({ sel: "#c", name: "promo" })];
  expect(await fillCredential({ ...args, field: "username" }, on(search))).toMatchObject({ filled: true, inFrame: true });
  expect(await fillTotp(args, on(search))).toMatchObject({ filled: true, inFrame: true });
});

test("only the sign-in tools draw a hidden page's form; the code and secret tools never did", async () => {
  let drawn = 0;
  const { d } = deps([], { drawHiddenForm: async () => { drawn++; return undefined; } });
  await fillTotp(args, d);
  await fillSecret({ tabId: "T", name: "pin" }, d);
  expect(drawn).toBe(0);
  await login(args, d);
  await fillCredential({ ...args, field: "username" }, d);
  await fillCredential({ ...args, field: "password" }, d);
  expect(drawn).toBe(3);
});

test("a value that was sent before the fill stopped is named, never shown", async () => {
  const t = tab(oneFrame(), () => { throw new CdpError("cdp_error", "Execution context was destroyed"); });
  const { places } = await scanFrames(t.send, noGuard, O);
  const { d } = deps([{ send: places[0].send, has: true }], { typeIntoField });
  const r = await login(args, d);
  expect(r).toMatchObject({ filled: false, reason: "frame_changed", inFrame: true, typed: [], mayHaveTyped: "username" });
  expect(r.hint).toContain("Look at the page");
  expect(JSON.stringify(r)).not.toContain(SECRET);
});

test("the frame changing between the fill and the submit still reports the fill", async () => {
  const f = frameSend();
  let typed = 0;
  const { d } = deps([{ send: f, has: true }], {
    typeIntoField: async () => { typed++; },
    scanFrames: async () => ({ places: [{ send: f, guard: async () => { if (typed === 2) throw new GateAbort("frame_changed"); } }], refused: [] }),
  });
  expect(await login({ ...args, submit: true }, d)).toMatchObject({ filled: true, inFrame: true, submitted: false, reason: "submit_unconfirmed" });
});

for (const [err, reason] of [
  [new GateAbort("frame_changed"), "frame_changed"],
  [new CdpError("cdp_error", "Cannot find context"), "frame_changed"],
  [new CdpError("focus_lost"), "focus_lost"],
  [new GateAbort("navigated_during_consent"), "navigated_during_consent"],
  [new CdpError("cdp_timeout"), "tab_unavailable"],
] as const) {
  test(`stopped after the username by ${err.message}: says how far it got, without a value`, async () => {
    let n = 0;
    const { d } = deps([{ send: frameSend(), has: true }], { typeIntoField: async () => { if (++n === 2) throw err; } });
    const r = await login(args, d);
    expect(r).toEqual({ filled: false, reason, inFrame: true, typed: ["username"] });
    expect(JSON.stringify(r)).not.toContain(SECRET);
  });
}
