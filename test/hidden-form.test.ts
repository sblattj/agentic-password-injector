import { expect, test } from "bun:test";
import { HIDDEN_FORM_HINTS, HIDDEN_FORM_PROBE_EXPRESSION, drawHiddenForm, type HiddenFormProbe } from "../src/hiddenForm.ts";
import { fillCredential, login, type Deps } from "../src/tools.ts";
import type { Send } from "../src/cdp.ts";

// ── drawHiddenForm against a scripted page ───────────────────────────────────

/** A page whose probe answers come from `state`; focus emulation flips it and is logged. */
function page(state: HiddenFormProbe, onEmulate: (on: boolean, s: HiddenFormProbe) => void = () => {}) {
  const emulation: boolean[] = [];
  const send = (async (method: string, params: any) => {
    if (method === "Runtime.evaluate" && params.expression === HIDDEN_FORM_PROBE_EXPRESSION) return { result: { value: { ...state } } };
    if (method === "Emulation.setFocusEmulationEnabled") { emulation.push(params.enabled); onEmulate(params.enabled, state); return {}; }
    return { result: {} };
  }) as Send;
  return { send, emulation };
}
let t = 0;
const fast = { now: () => t, sleep: async (ms: number) => { t += ms; }, waitMs: 200, pollMs: 50 };

test("a visible page is left alone: no emulation, no report", async () => {
  const p = page({ visibility: "visible", controls: 0, textLength: 0 });
  expect(await drawHiddenForm(p.send, fast)).toBeUndefined();
  expect(p.emulation).toEqual([]);
});

// Issue #19: a real sign-in shell shows its header, footer, a search box and a
// menu button before the form draws. It used to be "left alone" as a content
// page, so the username box never appeared.
test("issue #19: a hidden page with site chrome (controls and text) that draws its form: drawn", async () => {
  const p = page({ visibility: "hidden", controls: 2, textLength: 5000 }, (on, s) => { if (on) s.controls = 4; });
  expect(await drawHiddenForm(p.send, fast)).toEqual({ drawn: true, hint: HIDDEN_FORM_HINTS.drawn });
  expect(p.emulation).toEqual([true, false]);
});

test("issue #19: a hidden page whose controls do not grow under emulation: not drawn, emulation off again", async () => {
  const p = page({ visibility: "hidden", controls: 3, textLength: 5000 });
  const r = await drawHiddenForm(p.send, fast);
  expect(r?.drawn).toBe(false);
  expect(r?.hint).toContain("select_page {focus:true}");
  expect(p.emulation).toEqual([true, false]);
});

test("issue #19: chrome controls that vanish while the form draws do not count as drawn unless the count grows", async () => {
  const p = page({ visibility: "hidden", controls: 3, textLength: 400 }, (on, s) => { if (on) s.controls = 3; });
  expect((await drawHiddenForm(p.send, fast))?.drawn).toBe(false);
});

test("a hidden blank page that draws under focus emulation: drawn, emulation turned on then off", async () => {
  const p = page({ visibility: "hidden", controls: 0, textLength: 0 }, (on, s) => { if (on) s.controls = 2; });
  const r = await drawHiddenForm(p.send, fast);
  expect(r).toEqual({ drawn: true, hint: HIDDEN_FORM_HINTS.drawn });
  expect(p.emulation).toEqual([true, false]);
});

test("a hidden blank page that never draws: not drawn, hint names select_page {focus:true}, emulation off again", async () => {
  const p = page({ visibility: "hidden", controls: 0, textLength: 0 });
  const r = await drawHiddenForm(p.send, fast);
  expect(r?.drawn).toBe(false);
  expect(r?.hint).toContain("select_page {focus:true}");
  expect(p.emulation).toEqual([true, false]);
});

test("a form that draws under emulation and vanishes once it is off: not drawn", async () => {
  const p = page({ visibility: "hidden", controls: 0, textLength: 0 }, (on, s) => { s.controls = on ? 2 : 0; });
  expect((await drawHiddenForm(p.send, fast))?.drawn).toBe(false);
  expect(p.emulation).toEqual([true, false]);
});

test("a failing probe never throws and does nothing", async () => {
  const send = (async () => { throw new Error("gone"); }) as Send;
  expect(await drawHiddenForm(send, fast)).toBeUndefined();
});

// ── login / fill_credential call it only on a miss ───────────────────────────

const PASSWORD = "hunter2-super-secret";
function deps(over: Partial<Deps>, drawn: boolean | undefined) {
  const typed: { sel: string; value: string }[] = [];
  let draws = 0;
  let detects = 0;
  const send = (async () => ({ result: {} })) as Send;
  const d: Deps = {
    resolveCredential: async () => ({ cred: { origin: "https://x.com", username: "alice", getSecret: () => PASSWORD }, backend: "arc" }) as any,
    resolveSecret: async () => null,
    resolveTarget: async () => ({ wsUrl: "ws://stub", url: "https://x.com/login" }),
    withConn: async (_ws, fn) => fn(send),
    getOrigin: async () => "https://x.com",
    getLoaderId: async () => "LOADER-1",
    confirmInjection: async () => true,
    confirmSecret: async () => true,
    // Blank until drawn: the fields exist only after a successful draw.
    detectLoginFields: async () => { detects++; return draws > 0 && drawn ? { user: "#u", pass: "#p" } : {}; },
    typeIntoField: async (_s, sel, value) => { typed.push({ sel, value }); },
    probeFields: async () => (draws > 0 && drawn ? [{ sel: "#u", type: "text", name: "username", id: "", placeholder: "", label: "", autocomplete: "username", focused: false }] : []),
    inspectField: async () => ({ type: "password", visible: true }),
    totpCode: () => "123456",
    keychainHasTotp: () => false,
    keychainTotpSeed: () => null,
    sleep: async () => {},
    drawHiddenForm: async () => {
      draws++;
      if (drawn === undefined) return undefined;
      return { drawn, hint: drawn ? HIDDEN_FORM_HINTS.drawn : HIDDEN_FORM_HINTS.notDrawn };
    },
    ...over,
  };
  return { d, typed, draws: () => draws, detects: () => detects };
}
const ARGS = { tabId: "T1", domain: "x.com" };

test("login on a hidden blank page that draws: detects again and fills both fields", async () => {
  const x = deps({}, true);
  expect(await login(ARGS, x.d)).toEqual({ filled: true, submitted: false });
  expect(x.draws()).toBe(1);
  expect(x.typed.map((t) => t.sel)).toEqual(["#u", "#p"]);
});

test("login on a hidden blank page that never draws: no_password_field with the hint, nothing typed", async () => {
  const x = deps({}, false);
  expect(await login(ARGS, x.d)).toEqual({ filled: false, reason: "no_password_field", hint: HIDDEN_FORM_HINTS.notDrawn });
  expect(x.typed).toEqual([]);
});

test("login on a page that is not hidden and blank: the plain reason, no hint, detection runs once", async () => {
  const x = deps({}, undefined);
  expect(await login(ARGS, x.d)).toEqual({ filled: false, reason: "no_password_field" });
  expect(x.detects()).toBe(1);
});

test("login with fields on the first try never calls drawHiddenForm", async () => {
  const x = deps({ detectLoginFields: async () => ({ user: "#u", pass: "#p" }) }, true);
  expect((await login(ARGS, x.d)).filled).toBe(true);
  expect(x.draws()).toBe(0);
});

test("an ambiguous password field refuses at once, without drawing", async () => {
  const x = deps({ detectLoginFields: async () => ({ ambiguous: true }) }, true);
  expect(await login(ARGS, x.d)).toEqual({ filled: false, reason: "ambiguous_password_field" });
  expect(x.draws()).toBe(0);
});

test("fill_credential username on a hidden blank page that draws: fills the username", async () => {
  const x = deps({}, true);
  expect(await fillCredential({ ...ARGS, field: "username" }, x.d)).toEqual({ filled: true });
  expect(x.typed).toEqual([{ sel: "#u", value: "alice" }]);
});

test("fill_credential username on a hidden blank page that never draws: no_username_field with the hint", async () => {
  const x = deps({}, false);
  expect(await fillCredential({ ...ARGS, field: "username" }, x.d)).toEqual({ filled: false, reason: "no_username_field", hint: HIDDEN_FORM_HINTS.notDrawn });
});

test("fill_credential password on a hidden blank page that draws: fills the password", async () => {
  const x = deps({}, true);
  expect(await fillCredential({ ...ARGS, field: "password" }, x.d)).toEqual({ filled: true });
  expect(x.typed).toEqual([{ sel: "#p", value: PASSWORD }]);
});
