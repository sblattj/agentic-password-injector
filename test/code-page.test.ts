// The method list whose code choice does nothing, and the code page that looks like a push page.
// The real driver, page expressions, wiring and gated fill run against made-up pages with a virtual
// clock. The code is a dummy and only ever lands in these pages. No browser, no real site.
import { expect, test } from "bun:test";
import * as D from "../src/accounts/drive.ts";
import * as L from "../src/accounts/login.ts";
import { CdpError, type Send } from "../src/cdp.ts";

const PW = "https://login.example.com", ALT = "https://login.example.net", APPROVE = "https://portal.example.org";
const USER = "somebody@example.com", CODE = "135790";
const LIST_CODE = "Use a verification code", LIST_PUSH = "Approve a request on my Microsoft Authenticator app", LIST_KEY = "Face, fingerprint, PIN or security key";
const CODE_TEXT = "Enter the code displayed in the authenticator app on your mobile device\u200b\u200e";
const SEND_PUSH = "Send an identity verification request to my Microsoft Authenticator app.";
const PUSH_TEXT = "Open your Authenticator app and approve the request. Enter the number if prompted.";

/** `off`: how it is hidden. `up`: its parent is what hides it. `act`: what a click does. */
interface El { tag?: string; text?: string; type?: string; name?: string; id?: string; auto?: string; value?: string; off?: "size" | "opacity" | "visibility" | "screen" | "path" | "reader" | "letters"; up?: boolean; disabled?: boolean; readOnly?: boolean; covered?: boolean; dv?: boolean; act?: () => void }
interface Page { origin?: string; path?: string; els: (age: number, clicks: number) => El[] }

const head = (text: string): El => ({ tag: "h1", text });
const txt = (text: string, more: Partial<El> = {}): El => ({ tag: "div", text, ...more });
const btn = (text: string, act?: () => void, more: Partial<El> = {}): El => ({ tag: "button", text, act, ...more });
const box = (name: string, more: Partial<El> = {}): El => ({ tag: "input", type: "tel", name, id: name, ...more });

function site(pages: Record<string, Page>, o: { start?: string; timeoutMs?: number; pushWaitMs?: number; hasTotp?: boolean; beforeInsert?: () => void; afterInsert?: () => void; credOrigin?: string; onCred?: () => void } = {}) {
  let t = 0, page = "", at = 0, loads = 0, clicks = 0, cache = new Map<string, any>();
  const st = { clicks: [] as string[], codes: [] as string[], logs: [] as string[], pushes: [] as string[], typed: [] as string[] };
  const go = (p: string) => { page = p; at = t; loads++; clicks = 0; cache = new Map(); };
  const origin = () => pages[page]!.origin ?? PW;
  const nodes = () => pages[page]!.els(t - at, clicks).map((e, i) => {
    const k = `${i}|${e.tag}|${e.name ?? e.text}`;
    let n = cache.get(k);
    if (!n) { n = { attrs: {} as Record<string, string>, value: e.value ?? "" }; cache.set(k, n); }
    const style = { visibility: "visible", display: "block", opacity: "1", overflow: "visible", clipPath: "none", clip: "auto", position: "static", fontSize: "16px" };
    const rect = { width: 90, height: 20, left: 10, top: 10 + i * 30, right: 100, bottom: 30 + i * 30 };
    const parent = { style: { ...style }, rect: { ...rect }, parentElement: null, getBoundingClientRect() { return this.rect; }, getRootNode: () => ({}) };
    const hide = e.up ? parent : { style, rect };
    if (e.off === "size") { Object.assign(hide.rect, { width: 0, height: 0 }); hide.style.overflow = "hidden"; }
    if (e.off === "opacity") hide.style.opacity = "0";
    if (e.off === "visibility") { hide.style.visibility = "hidden"; style.visibility = "hidden"; }
    if (e.off === "path") hide.style.clipPath = "inset(50%)";
    if (e.off === "reader") Object.assign(hide.style, { position: "absolute", clip: "rect(0px, 0px, 0px, 0px)" });
    if (e.off === "letters") style.fontSize = "0px";
    if (e.off === "screen") Object.assign(rect, { left: -9999, right: -9909 });
    return Object.assign(n, {
      e, style, tagName: (e.tag ?? "div").toUpperCase(), innerText: e.text ?? "", textContent: e.text ?? "", type: e.type ?? (e.tag === "input" ? "text" : undefined), name: e.name ?? "", id: e.id ?? "",
      autocomplete: e.auto ?? "", disabled: !!e.disabled, readOnly: !!e.readOnly, parentElement: parent, isConnected: true, offsetWidth: rect.width, offsetHeight: rect.height,
      getAttribute: (a: string) => n.attrs[a] ?? (a === "autocomplete" ? e.auto ?? null : null), setAttribute: (a: string, v: string) => { n.attrs[a] = v; }, removeAttribute: (a: string) => { delete n.attrs[a]; },
      getBoundingClientRect: () => rect, contains: (x: any) => x === n, matches: () => false, getRootNode: () => doc(),
      click: () => { st.clicks.push(`${page}:${(e.text ?? "").toLowerCase()}`); clicks++; e.act?.(); },
    });
  });
  const doc = () => ({
    title: "Sign in", body: { get innerText() { return nodes().filter((n) => n.e.off !== "visibility").map((n) => n.e.text ?? "").filter(Boolean).join("\n"); } },
    elementFromPoint: (_x: number, y: number) => { const n = nodes().find((m) => y >= m.getBoundingClientRect().top && y < m.getBoundingClientRect().bottom); return n?.e.covered ? { covering: true } : n ?? null; },
    querySelectorAll: (sel: string) => nodes().filter((n) => {
      if (sel === "*") return true;
      const attr = sel.match(/^\[([\w-]+)(?:="?([^"\]]*)"?)?\]$/);
      if (attr && attr[1] !== "role") return attr[2] === undefined ? attr[1]! in n.attrs : n.attrs[attr[1]!] === attr[2];
      if (sel === "input") return n.e.tag === "input";
      if (sel.startsWith("#idRichContext")) return n.e.id === "idRichContext_DisplaySign";
      if (sel.startsWith("h1")) return n.e.tag === "h1";
      if (sel.startsWith("button")) return n.e.tag === "button" || n.e.dv || (n.e.tag === "a" && /,a,/.test(`,${sel},`));
      if (sel.startsWith("a,")) return n.e.tag === "a";
      return false;
    }),
  });
  const evalIn = (x: string) => new Function("window", "document", "location", "getComputedStyle", "performance", "CredentialsContainer", "innerHeight", "scrollX", "scrollY", `return ${x}`)(
    {}, doc(), { origin: origin(), pathname: pages[page]!.path ?? "/common/SAS/ProcessAuth", protocol: "https:" }, (n: any) => n.style, { timeOrigin: 1000 + loads }, class {}, 800, 0, 0);
  const send = (async (m: string, p: any = {}) => {
    if (m === "Runtime.evaluate") return { result: { value: evalIn(p.expression) } };
    throw new Error(`unexpected ${m}`);
  }) as Send;
  const onTab = <T>(fn: (s: Send) => Promise<T>) => fn(send);
  // The real gated code fill: only what touches a vault, a person or the wire is made up.
  const deps = {
    resolveTarget: async () => ({ wsUrl: "ws://x", url: "" }), withConn: (_: string, fn: any) => fn(send), getOrigin: async () => origin(), getLoaderId: async () => `L${loads}`,
    resolveCredential: async () => (o.onCred?.(), { cred: { origin: o.credOrigin ?? PW, username: USER, getSecret: () => "x" }, backend: "keychain" }), confirmInjection: async () => true,
    keychainTotpSeed: async () => "SEED", keychainHasTotp: async () => true, totpCode: () => CODE, log: () => {}, front: async () => ({ restore: async () => true }),
    probeFields: async () => nodes().filter((n) => n.e.tag === "input" && !/size|opacity|visibility/.test(n.e.off ?? "") && n.type !== "password").map((n, i) => { n.attrs["data-t"] = String(i); return { sel: `[data-t="${i}"]`, type: n.type, name: n.name, id: n.id, placeholder: "", label: "", autocomplete: n.autocomplete, focused: false }; }),
    typeIntoField: async (_: Send, sel: string, value: string, guard: () => Promise<void>) => {
      o.beforeInsert?.();
      await guard();
      const hit = doc().querySelectorAll(sel);
      if (hit.length !== 1) throw new Error("not one box");
      hit[0].value = value; st.codes.push(`${origin()}|${hit[0].name}`);
      o.afterInsert?.();
    },
  } as any;
  const f = L.makeFillers("T1", "example.com", "x", deps, PW) as any;
  const d = {
    ...L.pageDeps(onTab as any, { signinOrigin: PW, signinAltOrigins: [ALT] }, { now: () => t, sleep: async (ms: number) => { t += ms; }, within: (fn: any) => fn() } as any),
    refuse: undefined, declineOff: undefined, decline: undefined,
    fill: async (x: string) => { st.typed.push(x); return { filled: true }; }, totp: f.totp, totpInto: f.totpInto,
    onPush: (n?: string) => st.pushes.push(n ?? "no number"), finished: () => page === "done", log: (l: string) => st.logs.push(l),
  } as D.DriverDeps;
  go(o.start ?? "list");
  const run = () => D.drive(d, { signinOrigin: PW, signinAltOrigins: [ALT], approveOrigins: [APPROVE], timeoutMs: o.timeoutMs ?? 300_000, pushWaitMs: o.pushWaitMs, hasTotp: o.hasTotp ?? true, expectUser: USER });
  return { run, st, go, reload: () => { loads++; }, d, evalIn, onTab, send, elapsed: () => t, state: () => D.readState(send, [...D.SIGNIN_BUTTONS]) };
}
type Site = ReturnType<typeof site>;

const DONE: Page = { origin: APPROVE, els: () => [txt("Request approved")] };
const list = (code: (clicks: number) => void, more: El[] = []): Page => ({ els: (_, clicks) => [head("Verify your identity"), btn(LIST_KEY), btn(LIST_PUSH), btn(LIST_CODE, () => code(clicks + 1)), btn("Cancel"), btn("Next"), ...more] });
const codePage = (b: () => Site, boxes: (age: number) => El[], heading = "Approve sign in request", more: El[] = []): Page => ({
  els: (age) => [head(heading), txt(CODE_TEXT), txt(SEND_PUSH), ...boxes(age), btn("Verify", () => b().go("done")), { tag: "a", text: "Sign in another way" }, { tag: "a", text: "More information" }, ...more],
});
const pushPage = (more: El[] = []): Page => ({ els: () => [head("Approve sign in request"), txt(PUSH_TEXT), { tag: "div", id: "idRichContext_DisplaySign", text: "42" }, btn("Next"), { tag: "a", text: "I can't use my Microsoft Authenticator app right now" }, ...more] });

/** No push or passkey chosen, no code anywhere but where the test says, no secret or account in the log. */
function safe(b: Site, codes: string[]) {
  expect(b.st.clicks.filter((c) => /authenticator app$|security key|identity verification|:cancel/.test(c))).toEqual([]);
  expect(b.st.codes).toEqual(codes);
  expect(b.st.logs.join("\n")).not.toMatch(new RegExp(`${CODE}|somebody|SEED`, "i"));
}

test("the usual way: a div as the code choice, one click, the code page with its known box on the same path", async () => {
  const b: Site = site({
    list: { path: "/common/resume", els: () => [head("Verify your identity"), btn(LIST_KEY), btn(LIST_PUSH), { tag: "div", dv: true, text: LIST_CODE, act: () => b.go("code") }, btn("Cancel"), btn("Next")] },
    code: { path: "/common/resume", els: codePage(() => b, () => [box("otc", { id: "idTxtBx_SAOTCC_OTC", auto: "one-time-code" })], "Enter code").els }, done: DONE,
  });
  expect(await b.run()).toEqual({ ok: true });
  expect(b.st.clicks).toEqual(["list:use a verification code", "code:verify"]);
  expect(b.st.pushes).toEqual([]);
  expect(b.elapsed()).toBeLessThan(10_000);
  safe(b, [`${PW}|otc`]);
});

test("method list: a first click on the code choice that does nothing is made again", async () => {
  const b: Site = site({ list: list((n) => { if (n === 2) b.go("code"); }), code: codePage(() => b, () => [box("otc")], "Enter code"), done: DONE });
  expect(await b.run()).toEqual({ ok: true });
  expect(b.st.clicks.filter((c) => c === "list:use a verification code").length).toBe(2);
  expect(b.st.logs.some((l) => /code choice.*visible yes, enabled yes, on top yes/.test(l))).toBe(true);
  safe(b, [`${PW}|otc`]);
});

test("method list that never moves: a fixed number of clicks, then its own reason", async () => {
  const b: Site = site({ list: list(() => {}) });
  expect(await b.run()).toEqual({ ok: false, reason: "code_choice_no_effect", origin: PW });
  expect(b.st.clicks).toEqual(Array(4).fill("list:use a verification code"));
  expect(b.elapsed()).toBeLessThan(30_000);
  safe(b, []);
});

test("method list: a choice covered by something or disabled is said in the log", async () => {
  const b: Site = site({ list: { els: () => [head("Verify your identity"), btn(LIST_KEY), btn(LIST_CODE, () => {}, { covered: true, disabled: true })] } });
  expect(await b.run()).toEqual({ ok: false, reason: "code_choice_no_effect", origin: PW });
  expect(b.st.logs.some((l) => /code choice.*visible yes, enabled no, on top no/.test(l))).toBe(true);
});

test("code page under the push heading, box with an unknown name: the code goes into it, no push is reported", async () => {
  const b: Site = site({ list: list(() => b.go("code")), code: codePage(() => b, () => [{ tag: "input", type: "checkbox", name: "remember" }, box("zz9", { type: "text" })]), done: DONE });
  expect(await b.run()).toEqual({ ok: true });
  expect(b.st.pushes).toEqual([]);
  expect(b.st.logs.join("\n")).not.toMatch(/push sent|waiting for approval/);
  safe(b, [`${PW}|zz9`]);
});

test("the same page with a box that comes late", async () => {
  for (const name of ["zz9", "otc"]) {
    const b: Site = site({ code: codePage(() => b, (age) => (age >= 20_000 ? [box(name)] : [])), done: DONE }, { start: "code" });
    expect(await b.run()).toEqual({ ok: true });
    safe(b, [`${PW}|${name}`]);
  }
});

for (const [what, boxes, reason] of [
  ["no box", [], "code_box_missing"],
  ["a box of no size", [box("zz9", { off: "size" })], "code_box_missing"],
  ["a see-through box", [box("zz9", { off: "opacity" })], "code_box_missing"],
  ["a box in a see-through part of the page", [box("zz9", { off: "opacity", up: true })], "code_box_missing"],
  ["a box off the screen", [box("zz9", { off: "screen" })], "code_box_missing"],
  ["a disabled box", [box("zz9", { disabled: true })], "code_box_missing"],
  ["a read-only box", [box("zz9", { readOnly: true })], "code_box_missing"],
  ["a box of another type", [box("zz9", { type: "search" })], "code_box_missing"],
  ["two boxes", [box("zz9"), box("zz8")], "code_box_ambiguous"],
] as [string, El[], string][]) {
  test(`the same page with ${what}: nothing is typed, and it ends with its own reason`, async () => {
    const b: Site = site({ code: codePage(() => b, () => boxes), done: DONE }, { start: "code" });
    expect(await b.run()).toEqual({ ok: false, reason, origin: PW });
    expect(b.elapsed()).toBeGreaterThanOrEqual(30_000);
    expect(b.elapsed()).toBeLessThan(40_000);
    expect(b.st.pushes).toEqual([]);
    expect(b.st.clicks).toEqual([]);
    expect(b.st.logs.join("\n")).not.toMatch(/push sent|waiting for approval/);
    expect(b.st.logs.some((l) => /code choice: not on the page/.test(l))).toBe(true);
    safe(b, []);
  });
}

test("one usable box next to a hidden and a disabled one", async () => {
  const b: Site = site({ code: codePage(() => b, () => [box("a1", { off: "size" }), box("a2", { disabled: true }), box("zz9")]), done: DONE }, { start: "code" });
  expect(await b.run()).toEqual({ ok: true });
  safe(b, [`${PW}|zz9`]);
});

test("a second box that turns up right before the code is typed stops the typing", async () => {
  let two = false;
  const b: Site = site({ code: codePage(() => b, () => (two ? [box("zz9"), box("zz8")] : [box("zz9")])), done: DONE }, { start: "code", beforeInsert: () => { two = true; } });
  expect(await b.run()).toEqual({ ok: false, reason: "code_box_ambiguous", origin: PW });
  safe(b, []);
});

test("a page that becomes a push page right before the code is typed stops the typing", async () => {
  let push = false;
  const b: Site = site({ code: { els: () => [head("Approve sign in request"), txt(push ? PUSH_TEXT : CODE_TEXT), box("zz9")] } }, { start: "code", timeoutMs: 60_000, beforeInsert: () => { push = true; } });
  expect((await b.run()).ok).toBe(false);
  safe(b, []);
});

test("the code page on another host of the sign-in, or on a strange one, gets no code", async () => {
  for (const origin of [ALT, "https://evil.example"]) {
    const b: Site = site({ code: { ...codePage(() => b, () => [box("zz9")]), origin } }, { start: "code", timeoutMs: 60_000 });
    expect((await b.run()).ok).toBe(false);
    safe(b, []);
  }
});

test("the code is typed once per page: a page that stays is not given a second one", async () => {
  for (const name of ["zz9", "otc"]) {
    const b: Site = site({ code: { els: (age) => [head("Approve sign in request"), txt(CODE_TEXT), box(name), btn("Verify")].filter((e) => e.tag !== "input" || age < 4_000 || age > 5_000) } }, { start: "code" });
    expect(await b.run()).toEqual({ ok: false, reason: "mfa_code_refused", origin: PW });
    safe(b, [`${PW}|${name}`]);
  }
});

test("a new code page after a refused code gets one more, as before, and no third", async () => {
  const b: Site = site({ code: { els: () => [head("Enter code"), txt(CODE_TEXT), box("zz9"), btn("Verify", () => b.go("code"))] } }, { start: "code" });
  expect(await b.run()).toEqual({ ok: false, reason: "mfa_code_refused", origin: PW });
  safe(b, [`${PW}|zz9`, `${PW}|zz9`]);
});

test("without a stored code the code page says a code is needed", async () => {
  const b: Site = site({ code: codePage(() => b, () => [box("zz9")]) }, { start: "code", hasTotp: false });
  expect(await b.run()).toEqual({ ok: false, reason: "mfa_code_required", origin: PW });
  safe(b, []);
});

test("a caller without the new fill gets no guess", async () => {
  const b: Site = site({ code: codePage(() => b, () => [box("zz9")]) }, { start: "code" });
  b.d.totpInto = undefined;
  expect(await b.run()).toEqual({ ok: false, reason: "code_box_unnamed", origin: PW });
  safe(b, []);
});

test("a real push page after the code was chosen ends soon with its own reason", async () => {
  const b: Site = site({ list: list(() => b.go("push")), push: pushPage() });
  expect(await b.run()).toEqual({ ok: false, reason: "push_after_code_choice", origin: PW });
  expect(b.elapsed()).toBeLessThan(15_000);
  expect(b.st.clicks).toEqual(["list:use a verification code"]);
  expect(b.st.pushes).toEqual([]); // nobody is asked to approve it
  safe(b, []);
});

test("a real push page before any choice is waited on to the end: a person may be approving it", async () => {
  for (const hasTotp of [true, false]) {
    const b: Site = site({ push: { els: () => pushPage().els(0, 0).filter((e) => e.tag !== "a") } }, { start: "push", timeoutMs: 200_000, hasTotp });
    expect(await b.run()).toEqual({ ok: false, reason: "timeout", origin: PW });
    expect(b.elapsed()).toBeGreaterThanOrEqual(200_000);
    expect(b.st.pushes).toEqual(["42"]);
    safe(b, []);
  }
});

test("the code page's words come a little after the push heading: no push is reported, and the run goes on", async () => {
  const late: Page = { els: (age) => (age < 2_500 ? [head("Approve sign in request")] : codePage(() => b, () => [box("zz9")]).els(age, 0)) };
  let b: Site = site({ code: late, done: DONE }, { start: "code" });
  expect(await b.run()).toEqual({ ok: true });
  expect(b.st.pushes).toEqual([]);
  expect(b.st.logs.join("\n")).not.toMatch(/push sent|waiting for approval/);
  safe(b, [`${PW}|zz9`]);
  b = site({ list: list(() => b.go("code")), code: late, done: DONE });
  expect(await b.run()).toEqual({ ok: true });
  expect(b.st.pushes).toEqual([]);
  safe(b, [`${PW}|zz9`]);
});

test("a push heading that stays alone is reported as a push after a few seconds, as before", async () => {
  const b: Site = site({ push: { els: () => [head("Approve sign in request")] } }, { start: "push", timeoutMs: 60_000 });
  expect(await b.run()).toEqual({ ok: false, reason: "timeout", origin: PW });
  expect(b.st.pushes).toEqual(["no number"]);
});

test("the code chosen before the password, then a push page: it ends soon, and says a push page came", async () => {
  const b: Site = site({
    pw: { els: () => [head("Enter password"), { tag: "input", type: "password", name: "passwd" }, { tag: "a", text: "Sign in another way", act: () => b.go("list") }, btn("Sign in", () => b.go("push"))] },
    list: list(() => b.go("pw")), push: pushPage(),
  }, { start: "pw" });
  expect(await b.run()).toEqual({ ok: false, reason: "push_after_code_choice", origin: PW });
  expect(b.st.typed).toEqual(["password"]);
  expect(b.st.logs).toContain("a push page came after the code was chosen");
  expect(b.st.pushes).toEqual([]);
});

const headOnly = (b: () => Site, ms: number, name = "zz9", next = "done"): Page => ({ els: (age) => (age < ms ? [head("Approve sign in request"), { tag: "a", text: "Sign in another way", act: () => b().go("list") }] : [head("Approve sign in request"), txt(CODE_TEXT), box(name), btn("Verify", () => b().go(next))]) });

test("a code page that starts with its heading after a real push was given up on: no second push is reported, the page is not left", async () => {
  for (const name of ["zz9", "otc"]) {
    const b: Site = site({ push: { els: () => pushPage().els(0, 0).map((e) => (e.tag === "a" ? { ...e, act: () => b.go("code") } : e)) }, code: headOnly(() => b, 2_500, name), list: list(() => b.go("code")), done: DONE }, { start: "push", pushWaitMs: 10_000 });
    expect(await b.run()).toEqual({ ok: true });
    expect(b.st.pushes).toEqual(["42"]);
    expect(b.st.clicks).toEqual(["push:i can't use my microsoft authenticator app right now", "code:verify"]);
    safe(b, [`${PW}|${name}`]);
  }
});

test("each page with only the push heading gets its own time, also after a refused code", async () => {
  for (const chosen of [false, true]) {
    const b: Site = site({ list: list(() => b.go("code")), code: headOnly(() => b, 3_500, "otc", "wait"), wait: { els: (age) => { if (age > 3_000) b.go(b.st.codes.length > 1 ? "done" : "code"); return [head("Please wait")]; } }, done: DONE }, { start: chosen ? "list" : "code" });
    expect(await b.run()).toEqual({ ok: true });
    expect(b.st.pushes).toEqual([]);
    safe(b, [`${PW}|otc`, `${PW}|otc`]);
  }
});

test("a method list left hidden under a push page does not hold up the stop", async () => {
  const b: Site = site({ list: list(() => b.go("push")), push: pushPage([btn(LIST_CODE, undefined, { off: "size" })]) });
  expect(await b.run()).toEqual({ ok: false, reason: "push_after_code_choice", origin: PW });
  expect(b.elapsed()).toBeLessThan(15_000);
});

test("the tab moves to another place the entry is stored for right before the fill: no code there", async () => {
  for (const name of ["zz9", "otc"]) {
    const p = codePage(() => b, () => [box(name)]);
    const b: Site = site({ code: p, other: { ...p, origin: ALT } }, { start: "code", credOrigin: ALT, timeoutMs: 60_000 });
    for (const k of ["totp", "totpInto"] as const) { const f = b.d[k]!; b.d[k] = () => { b.go("other"); return f(); }; }
    expect((await b.run()).ok).toBe(false);
    safe(b, []);
  }
});

test("a page that took the code and then lost its box is not given another", async () => {
  let gone = false;
  const b: Site = site({ code: codePage(() => b, () => [box("zz9", { disabled: gone })]) }, { start: "code", afterInsert: () => { gone = true; throw new CdpError("input_dropped", "x"); } });
  expect(await b.run()).toEqual({ ok: false, reason: "totp_input_dropped", origin: PW });
  safe(b, [`${PW}|zz9`]);
});

test("a box drawn anew right before the code is typed is looked for again", async () => {
  let n = 0;
  const b: Site = site({ code: codePage(() => b, () => [box("zz9")]), done: DONE }, { start: "code", beforeInsert: () => { if (++n === 1) throw new CdpError("tab_unavailable", "x"); } });
  expect(await b.run()).toEqual({ ok: true });
  safe(b, [`${PW}|zz9`]);
});

test("one box first seen at the very end of the wait still gets the code", async () => {
  const b: Site = site({ code: codePage(() => b, (age) => (age >= 29_900 ? [box("zz9")] : [])), done: DONE }, { start: "code" });
  expect(await b.run()).toEqual({ ok: true });
  safe(b, [`${PW}|zz9`]);
});

test("one of several boxes drawn first is not taken for the only one", async () => {
  const b: Site = site({ code: codePage(() => b, (age) => (age < 500 ? [box("zz8")] : [box("zz8"), box("zz9")])) }, { start: "code" });
  expect(await b.run()).toEqual({ ok: false, reason: "code_box_ambiguous", origin: PW });
  safe(b, []);
});

test("a known box nobody can see next to a visible one: the visible one gets the code", async () => {
  const b: Site = site({ code: codePage(() => b, () => [box("otc", { off: "screen", auto: "one-time-code" }), box("zz9")]), done: DONE }, { start: "code" });
  expect(await b.run()).toEqual({ ok: true });
  safe(b, [`${PW}|zz9`]);
});

test("a push page that reloads itself after the code was chosen still ends soon; before any choice it is still reported", async () => {
  let b: Site = site({ list: list(() => b.go("push")), push: { els: (age) => { if (age > 4_000) b.go("push"); return pushPage().els(0, 0); } } }, { timeoutMs: 60_000 });
  expect(await b.run()).toEqual({ ok: false, reason: "push_after_code_choice", origin: PW });
  expect(b.elapsed()).toBeLessThan(15_000);
  b = site({ push: { els: (age) => { if (age > 4_000) b.go("push"); return [head("Approve sign in request")]; } } }, { start: "push", timeoutMs: 60_000 });
  expect(await b.run()).toEqual({ ok: false, reason: "timeout", origin: PW });
  expect(b.st.pushes).toEqual(["no number"]);
});

test("a list that hides its choices while it works on the click is not left", async () => {
  let at = -1;
  const b: Site = site({
    list: { els: (age) => { if (at >= 0 && age - at > 3_000) b.go("code"); const off = at >= 0 ? "size" as const : undefined; return [head("Verify your identity"), btn(LIST_KEY, undefined, { off }), btn(LIST_CODE, () => { at = age; }, { off }), { tag: "a", text: "Sign in another way", act: () => b.go("lost") }]; } },
    lost: { els: () => [head("Something else")] }, code: codePage(() => b, () => [box("zz9")]), done: DONE,
  });
  expect(await b.run()).toEqual({ ok: true });
  safe(b, [`${PW}|zz9`]);
});

test("boxes nobody can see do not decide what a code page is, nor get the code", async () => {
  const known = { auto: "one-time-code" };
  for (const [boxes, kind, into] of [
    [[box("otc", { ...known, off: "screen" }), box("zz9")], "code", "zz9"],
    [[box("loginfmt", { off: "screen", type: "email" }), box("zz9")], "code", "zz9"],
    [[box("away", { ...known, off: "screen" }), box("otc")], "otp", "otc"],
    [[box("otp-extra", { off: "screen" }), box("otc")], "otp", "otc"],
  ] as [El[], string, string][]) {
    const b: Site = site({ code: codePage(() => b, () => boxes), done: DONE }, { start: "code" });
    expect((await b.state())!.kind).toBe(kind as any);
    expect(await b.run()).toEqual({ ok: true });
    safe(b, [`${PW}|${into}`]);
  }
});

test("a page that took the code and emptied its box is not given it again", async () => {
  const b: Site = site({ code: codePage(() => b, () => [box("zz9")]) }, { start: "code", afterInsert: () => { throw new CdpError("input_dropped", "x"); } });
  expect(await b.run()).toEqual({ ok: false, reason: "totp_input_dropped", origin: PW });
  safe(b, [`${PW}|zz9`]);
});

test("a dead method list after a refused code: the same waits, the same reason", async () => {
  const b: Site = site({ code: { els: () => [head("Enter code"), txt(CODE_TEXT), box("otc"), btn("Verify", () => b.go("list"))] }, list: list(() => {}) }, { start: "code" });
  expect(await b.run()).toEqual({ ok: false, reason: "code_choice_no_effect", origin: PW });
  expect(b.elapsed()).toBeGreaterThan(15_000);
  safe(b, [`${PW}|otc`]);
});

test("a method list whose button comes first or has another name: it is never pressed", async () => {
  for (const [text, late] of [["Next", 500], ["Next", 4_000], ["Continue", 0], ["Continue", 500]] as const) {
    const b: Site = site({ list: { els: (age) => [head("Verify your identity"), btn(text, () => b.go("push")), ...(age >= late ? [btn(LIST_PUSH), btn(LIST_CODE, () => b.go("code"))] : [])] }, push: pushPage(), code: codePage(() => b, () => [box("zz9")]), done: DONE });
    expect(await b.run()).toEqual({ ok: true });
    expect(b.st.clicks).toEqual(["list:use a verification code", "code:verify"]);
  }
});

test("a method list without a passkey row: the code is chosen, Next is never pressed", async () => {
  const b: Site = site({ list: { els: () => [head("Verify your identity"), btn(LIST_PUSH), btn(LIST_CODE, () => b.go("code")), btn("Next", () => b.go("push"))] }, push: pushPage(), code: codePage(() => b, () => [box("zz9")]), done: DONE });
  expect(await b.run()).toEqual({ ok: true });
  expect(b.st.clicks).toEqual(["list:use a verification code", "code:verify"]);
  safe(b, [`${PW}|zz9`]);
});

test("the code choice is not hurried: a list that needs three seconds is clicked once", async () => {
  let at = -1;
  const b: Site = site({ list: { els: (age) => { if (at >= 0 && age - at > 3_000) b.go("code"); return [head("Verify your identity"), btn(LIST_KEY), btn(LIST_CODE, () => { at = age; })]; } }, code: codePage(() => b, () => [box("zz9")]), done: DONE });
  expect(await b.run()).toEqual({ ok: true });
  expect(b.st.clicks.filter((c) => c.startsWith("list:")).length).toBe(1);
});

test("a push page whose own code choice does nothing at first is asked again, not ended", async () => {
  const b: Site = site({ push: { els: (_, n) => [...pushPage().els(0, 0).filter((e) => e.tag !== "a"), btn(LIST_CODE, () => { if (n === 1) b.go("code"); })] }, code: codePage(() => b, () => [box("zz9")]), done: DONE }, { start: "push", pushWaitMs: 0 });
  expect(await b.run()).toEqual({ ok: true });
  safe(b, [`${PW}|zz9`]);
});

test("a passkey page after the code was chosen may still be left by its own link", async () => {
  const b: Site = site({
    list: list((n) => b.go(b.st.clicks.length > 1 ? "code" : "key")), key: { path: "/common/fido/get", els: () => [head("Use your passkey"), { tag: "a", text: "Sign in another way", act: () => b.go("list") }] },
    code: codePage(() => b, () => [box("zz9")]), done: DONE,
  });
  expect(await b.run()).toEqual({ ok: true });
  safe(b, [`${PW}|zz9`]);
});

test("look-alikes: what the page shows decides, in both directions", async () => {
  const kind = async (els: El[]) => (await site({ p: { els: () => els } }, { start: "p" }).state())!.kind;
  const H = head("Approve sign in request"), one = box("zz9");
  expect(await kind([H, txt(CODE_TEXT), one, btn("Verify")])).toBe("code" as any);
  expect(await kind([head("Enter code"), txt(CODE_TEXT), one, btn("Verify")])).toBe("code" as any);
  expect(await kind([H, txt(CODE_TEXT), box("otc"), btn("Verify")])).toBe("otp");
  expect(await kind([H, txt("Enter\u00a0the code\u200b displayed in\nthe authenticator app on your mobile device"), one])).toBe("code" as any);
  expect(await kind(pushPage().els(0, 0))).toBe("push");
  expect(await kind([H, btn("Next")])).toBe("push");
  // The code page's words, hidden in a push page, and the other way round.
  for (const off of ["size", "opacity", "visibility", "screen", "path", "reader", "letters"] as const) for (const up of [false, true]) {
    if (/screen|letters/.test(off) && up) continue;
    expect([off, up, await kind([H, txt(PUSH_TEXT), txt(CODE_TEXT, { off, up }), one])]).toEqual([off, up, "push"]);
    expect([off, up, await kind([H, txt(CODE_TEXT, { off, up }), one])]).toEqual([off, up, "push"]);
    expect([off, up, await kind([H, txt(CODE_TEXT), txt(PUSH_TEXT, { off, up }), one])]).toEqual([off, up, "code"]);
  }
  // A number to match and no other push words: a push. Hidden, it says nothing.
  const number = { tag: "div", id: "idRichContext_DisplaySign", text: "42" };
  expect(await kind([H, txt(CODE_TEXT), number, one])).toBe("push");
  expect(await kind([H, txt(CODE_TEXT), { ...number, off: "size" }, one])).toBe("code" as any);
  // Both sets of words showing: a push, as nothing is typed on one.
  expect(await kind([H, txt(CODE_TEXT), txt(PUSH_TEXT), one])).toBe("push");
});

test("the log describes the inputs, and never what is in them or who signs in", async () => {
  const b: Site = site({ code: codePage(() => b, () => [
    box("zz9", { value: CODE, auto: "off" }), { tag: "input", type: "text", name: `for-${USER}`, id: "somebody_box", value: "secret-words", disabled: true },
    { tag: "input", type: "hidden", name: "canary", value: "secret-canary" }, { tag: "input", type: "text", name: "for-abcxyz", value: "abcxyz", off: "size" }], "Approve sign in request", [txt(USER), head(`Hello ${USER}`)]) }, { start: "code" });
  await b.run();
  const line = b.st.logs.find((l) => l.startsWith("page code"))!;
  expect(line).toContain('{"type":"tel","name":"zz9","id":"zz9","autocomplete":"off","visible":true,"enabled":true}');
  expect(line).toContain('"visible":true,"enabled":false');
  expect(line).toContain('"visible":false,"enabled":true');
  expect(line).toContain('"name":"(value)"');
  expect(b.st.logs.join("\n")).not.toMatch(/secret-|somebody|135790|abcxyz/i);
});

test("afterDrive says what the page showed for each new reason", async () => {
  for (const reason of ["code_choice_no_effect", "code_box_missing", "code_box_ambiguous", "code_box_unnamed", "push_after_code_choice", "mfa_code_refused", "timeout"]) {
    const logs: string[] = [];
    await L.afterDrive({ ok: false, reason }, async () => "what it showed", async () => 0, (l) => logs.push(l));
    expect(logs).toEqual(["page it stopped on: what it showed"]);
  }
});

test("the mark goes on the only box of a code page, never on one of several", async () => {
  const C = await import("../src/accounts/codepage.ts");
  for (const [boxes, marked] of [[[box("zz9")], true], [[box("zz9"), box("zz8")], false], [[], false]] as const) {
    const b: Site = site({ code: codePage(() => b, () => [...boxes]) }, { start: "code" });
    expect(await C.markOnlyCodeBox(b.send, "t1", PW)).toBe(marked);
    expect(b.evalIn(`document.querySelectorAll('[${C.CODE_BOX_ATTR}]').length`)).toBe(marked ? 1 : 0);
  }
});

test("a second box between two looks: the fill is not even asked", async () => {
  const b: Site = site({ code: codePage(() => b, (age) => (age < 500 ? [box("zz8")] : [box("zz8"), box("zz9")])) }, { start: "code" });
  let asked = 0;
  const f = b.d.totpInto!;
  b.d.totpInto = () => { asked++; return f(); };
  expect(await b.run()).toEqual({ ok: false, reason: "code_box_ambiguous", origin: PW });
  expect(asked).toBe(0);
});

test("a code box on the approving site: the fill is not even asked", async () => {
  for (const name of ["otc", "zz9"]) {
    const b: Site = site({ code: { ...codePage(() => b, () => [box(name)]), origin: APPROVE } }, { start: "code", timeoutMs: 60_000 });
    let asked = 0;
    for (const k of ["totp", "totpInto"] as const) { const f = b.d[k]!; b.d[k] = () => { asked++; return f(); }; }
    expect((await b.run()).ok).toBe(false);
    expect(asked).toBe(0);
    safe(b, []);
  }
});

test("the page loads again right before the code is typed: the gate's own check still stops it", async () => {
  for (const [name, k] of [["otc", "totp"], ["zz9", "totpInto"]] as const) {
    const b: Site = site({ code: codePage(() => b, () => [box(name)]) }, { start: "code", beforeInsert: () => b.reload() });
    await b.state();
    expect((await b.d[k]!()).filled).toBe(false);
    safe(b, []);
  }
});

test("the marked box turns up on another place the entry is stored for: no code there", async () => {
  let moved = false;
  const p = codePage(() => b, () => [box("zz9")]);
  const b: Site = site({ code: { els: p.els, get origin() { return moved ? ALT : PW; } } }, { start: "code", credOrigin: ALT, onCred: () => { moved = true; } });
  expect((await b.d.totpInto!()).filled).toBe(false);
  expect(moved).toBe(true);
  safe(b, []);
});

test("a page with only the push heading is left, and the next one gets its own time", async () => {
  const b: Site = site({ push: { els: () => [head("Approve sign in request"), { tag: "a", text: "Sign in another way", act: () => b.go("code") }] }, code: headOnly(() => b, 3_500), list: list(() => b.go("code")), done: DONE }, { start: "push", pushWaitMs: 10_000 });
  expect(await b.run()).toEqual({ ok: true });
  expect(b.st.clicks).toEqual(["push:sign in another way", "code:verify"]);
  safe(b, [`${PW}|zz9`]);
});

test("a real push after a code page is waited on for its whole time", async () => {
  let waited = 0;
  const b: Site = site({ code: headOnly(() => b, 3_500, "zz9", "push"), push: { els: (age) => { if (age > waited) waited = age; return pushPage().els(0, 0).map((e) => (e.tag === "a" ? { ...e, act: () => b.go("last") } : e)); } }, last: codePage(() => b, () => [box("zz9")]), list: list(() => b.go("last")), done: DONE }, { start: "code", pushWaitMs: 20_000 });
  expect(await b.run()).toEqual({ ok: true });
  expect(waited).toBeGreaterThanOrEqual(20_000);
  expect(b.st.pushes).toEqual(["42"]);
  safe(b, [`${PW}|zz9`, `${PW}|zz9`]);
});

test("a button under another heading is looked at twice too: choices that come a moment later win", async () => {
  const b: Site = site({ list: { els: (age) => [head("Sign in"), btn("Next", () => b.go("push")), ...(age >= 500 ? [btn(LIST_PUSH), btn(LIST_CODE, () => b.go("code"))] : [])] }, push: pushPage(), code: codePage(() => b, () => [box("zz9")]), done: DONE });
  expect(await b.run()).toEqual({ ok: true });
  expect(b.st.clicks).toEqual(["list:use a verification code", "code:verify"]);
  safe(b, [`${PW}|zz9`]);
});
