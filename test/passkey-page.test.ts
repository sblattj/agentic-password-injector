// The passkey page that waits for a security window nobody answers, in a fresh browser.
// The real driver, the real page expressions and the real wiring of accounts/login.ts run
// against a small fake browser: made-up pages, a virtual clock, and a navigator.credentials
// whose own get() never settles. On a version without the fix the same tests drive the old wiring.
import { expect, test } from "bun:test";
import * as D from "../src/accounts/drive.ts";
import * as L from "../src/accounts/login.ts";
import type { Send } from "../src/cdp.ts";

const PW = "https://login.example.com", IDP = "https://login.example.net", APPROVE = "https://portal.example.org";
const USER = "me@example.com";

interface El { text?: string; id?: string; type?: string; name?: string; aria?: string; go?: string; testId?: string }
interface Doc { page: string; at: number; asked?: "pending" | "refused" | "used"; win: any; CC: any }
interface PageDef {
  origin: string; path: string; body: string;
  /** Asks for a passkey on load, or `create`s one. */
  asks?: "get" | "create";
  els: (d: Doc, now: number) => El[];
}

const link = (text: string, go: string): El => ({ text, go });
const password: PageDef = { origin: PW, path: "/common/login", body: "Enter password", els: () => [{ type: "password", name: "passwd" }, { text: "Sign in", go: "signedin" }] };
const username: PageDef = { origin: PW, path: "/common/login", body: "Sign in", els: () => [{ type: "email", name: "loginfmt" }, { text: "Next", go: "passkey" }] };
const signedin: PageDef = { origin: PW, path: "/common/kmsi", body: "Stay signed in?", els: () => [{ text: "Yes", go: "approved" }] };
const approved: PageDef = { origin: APPROVE, path: "/", body: "Request approved", els: () => [] };
const methods: PageDef = { origin: IDP, path: "/common/resume", body: "Choose a way to sign in", els: () => [link("Face, fingerprint, PIN or security key", "bad:passkey"), link("Use my password", "password")] };
const WAITING = "Signing in with your passkey\nYour device is opening a security window.";
const refusedAfter = (ms: number, els: El[]) => (d: Doc, now: number) => (d.asked === "refused" && now - d.at >= ms ? els : []);
const passkey: PageDef = { origin: IDP, path: "/common/fido/get", body: WAITING, asks: "get", els: refusedAfter(0, [link("Sign in another way", "methods")]) };

function browser(over: Record<string, PageDef> = {}, o: { start?: string; breakSend?: (method: string, expr: string, n: number) => boolean } = {}) {
  const pages: Record<string, PageDef> = { username, passkey, methods, password, signedin, approved, ...over };
  let t = 0, scripts: { id: string; source: string }[] = [], ids = 0, sends = 0;
  const timers: { at: number; fn: () => void }[] = [];
  const st = { created: 0, used: 0, reloads: 0, clicks: [] as string[], typed: [] as string[], logs: [] as string[], armedWhenTyped: [] as boolean[], armedOn: new Set<string>(), reloadedAfterTyping: 0 };
  let doc: Doc;
  const evalIn = (expr: string) => {
    const p = pages[doc.page]!;
    const nodes = p.els(doc, t).map((e) => ({
      tagName: "X", innerText: e.text ?? "", type: e.type, name: e.name, id: e.id, value: "",
      getAttribute: (k: string) => (k === "aria-label" ? e.aria ?? null : k === "data-test-id" ? e.testId ?? null : null),
      getBoundingClientRect: () => ({ width: 9, height: 9 }), e,
      click: () => { st.clicks.push(`${doc.page}:${(e.text ?? e.aria ?? "").toLowerCase()}`); if (e.go) load(e.go); },
    }));
    const document = {
      body: { innerText: p.body },
      querySelectorAll: (sel: string) => sel === "input" ? nodes.filter((n) => n.type)
        : sel.startsWith("button") || sel.startsWith("[role=button]") ? nodes.filter((n) => !n.type)
        : sel === "#idBtn_Back" ? nodes.filter((n) => n.id === "idBtn_Back") : sel === "[data-test-id]" ? nodes.filter((n) => n.e.testId) : [],
    };
    return new Function("window", "document", "location", "CredentialsContainer", "setTimeout", "DOMException", `return ${expr}`)(
      doc.win, document, { origin: p.origin, pathname: p.path }, doc.CC, (fn: () => void, ms: number) => { timers.push({ at: t + ms, fn }); }, DOMException);
  };
  const armed = () => { const C = doc.CC.prototype; return C.get !== C.nativeGet || C.create !== C.nativeCreate || Object.getOwnPropertyNames(doc.win).some((k) => k.startsWith("__apinj")); };
  function load(page: string) {
    if (!pages[page]) throw new Error(`went to ${page}`);
    class CC {}
    const P: any = CC.prototype;
    P.nativeGet = function () { return new Promise(() => {}); }; // the security window that never opens
    P.nativeCreate = function () { st.created++; return Promise.resolve({}); };
    Object.defineProperty(P, "get", { value: P.nativeGet, configurable: true, writable: true, enumerable: true });
    Object.defineProperty(P, "create", { value: P.nativeCreate, configurable: true, writable: true, enumerable: true });
    const win: any = {}; win.top = win;
    doc = { page, at: t, win, CC };
    for (const s of scripts) evalIn(s.source);
    if (armed()) st.armedOn.add(pages[page]!.origin);
    const asks = pages[page]!.asks;
    if (asks) {
      const mine = doc; mine.asked = "pending";
      (new (CC as any)())[asks]({ publicKey: {} }).then(() => { mine.asked = "used"; st.used++; }, () => { mine.asked = "refused"; });
    }
  }
  load(o.start ?? "username");
  const conn = () => {
    const own: string[] = [];
    const send = (async (method: string, params: any = {}) => {
      if (o.breakSend?.(method, params.expression ?? "", ++sends)) throw new Error("connection lost");
      if (method === "Runtime.evaluate") return { result: { value: evalIn(params.expression) } };
      if (method === "Page.addScriptToEvaluateOnNewDocument") { const id = `S${++ids}`; scripts.push({ id, source: params.source }); own.push(id); return { identifier: id }; }
      if (method === "Page.removeScriptToEvaluateOnNewDocument") { scripts = scripts.filter((s) => s.id !== params.identifier); return {}; }
      if (method === "Page.reload") { st.reloads++; if (st.typed.some((x) => x !== "username")) st.reloadedAfterTyping++; load(doc.page); return {}; }
      if (method === "Page.enable") return {};
      throw new Error(`unexpected ${method}`);
    }) as Send;
    return { send, close: () => { scripts = scripts.filter((s) => !own.includes(s.id)); } };
  };
  const onTab = async <T>(fn: (send: Send) => Promise<T>): Promise<T> => { const c = conn(); try { return await fn(c.send); } finally { c.close(); } };
  const clock = {
    now: () => t,
    sleep: async (ms: number) => {
      t += ms;
      for (const x of timers.splice(0)) x.at <= t ? x.fn() : timers.push(x);
      for (let i = 0; i < 5; i++) await Promise.resolve();
    },
  };
  const type = (what: string) => async () => { st.typed.push(what); st.armedWhenTyped.push(armed()); return { filled: true }; };
  const BUTTONS = [...new Set([...D.SIGNIN_BUTTONS, ...D.APPROVE_BUTTONS])];
  // What login.ts passed to the driver before the fix.
  const old = () => ({
    state: () => onTab((s) => D.readState(s, BUTTONS)), click: (x: string) => onTab((s) => D.clickButton(s, x)),
    back: () => onTab((s) => D.clickBack(s)), pick: (u: string) => onTab((s) => D.pickAccount(s, u)), ...clock,
  });
  const make = (L as Record<string, any>).pageDeps as ((...a: unknown[]) => any) | undefined;
  const d: D.DriverDeps = {
    ...(make ? make(onTab, [PW, IDP], clock) : old()),
    fill: (f) => type(f)(), totp: type("totp"), finished: () => doc.page === "approved", log: (l) => st.logs.push(l),
  };
  const run = (hasTotp = false) => D.drive(d, { signinOrigin: PW, signinAltOrigins: [IDP], approveOrigins: [APPROVE], timeoutMs: 300_000, hasTotp, expectUser: USER });
  return { run, d, st, armed, scripts: () => scripts.length, elapsed: () => t, page: () => doc.page, onTab, clock, evalIn, ask: (k: "get" | "create", a: unknown) => (new doc.CC() as any)[k](a) };
}

/** Nothing left armed, no passkey used or made, no secret sent twice, nothing refused outside the IdP. */
function clean(b: ReturnType<typeof browser>) {
  expect({ armed: b.armed(), scripts: b.scripts(), armedWhenTyped: b.st.armedWhenTyped.includes(true), created: b.st.created, used: b.st.used, reloadedAfterTyping: b.st.reloadedAfterTyping })
    .toEqual({ armed: false, scripts: 0, armedWhenTyped: false, created: 0, used: 0, reloadedAfterTyping: 0 });
  expect(b.st.typed.filter((x) => x === "password").length).toBeLessThanOrEqual(1);
  expect([...b.st.armedOn].every((x) => x === PW || x === IDP)).toBe(true);
}

for (const hasTotp of [false, true]) {
  test(`a passkey page that waits forever is declined, then the password is typed (stored code: ${hasTotp})`, async () => {
    const b = browser();
    expect(await b.run(hasTotp)).toEqual({ ok: true });
    expect(b.st.typed).toEqual(["username", "password"]);
    expect(b.st.reloads).toBe(1);
    clean(b);
  });
}

test("the same page, known only by its text", async () => {
  const b = browser({ passkey: { ...passkey, path: "/common/login" } });
  expect(await b.run()).toEqual({ ok: true });
  clean(b);
});

test("buttons that come late, after the request failed, are waited for", async () => {
  const b = browser({ passkey: { ...passkey, els: refusedAfter(12_000, [link("Other ways to sign in", "methods")]) } });
  expect(await b.run()).toEqual({ ok: true });
  expect(b.st.reloads).toBe(1);
  clean(b);
});

test("the bridge page with no Back but another way to sign in", async () => {
  const b = browser({ passkey: { ...passkey, path: "/organizations/bridge/fido" } });
  expect(await b.run()).toEqual({ ok: true });
  clean(b);
});

test("the bridge page that offers another way at once is not loaded again", async () => {
  const b = browser({ passkey: { ...passkey, path: "/organizations/bridge/fido", els: () => [link("Sign in another way", "methods")] } });
  expect(await b.run()).toEqual({ ok: true });
  expect(b.st.reloads).toBe(0);
  clean(b);
});

test("a method list without its usual heading still leads to the password, with or without a decline", async () => {
  const plain: PageDef = { ...methods, body: "Other ways to sign in", els: () => [link("Face, fingerprint, PIN or security key", "bad:passkey"), link("Send a code", "bad:code"), link("Use your password", "password")] };
  for (const hasTotp of [false, true]) for (const els of [passkey.els, () => [link("Sign in another way", "methods")]]) {
    const b = browser({ methods: plain, passkey: { ...passkey, els } });
    expect(await b.run(hasTotp)).toEqual({ ok: true });
    expect(b.st.clicks).toEqual(["username:next", "passkey:sign in another way", "methods:use your password", "password:sign in", "signedin:yes"]);
    clean(b);
  }
});

test("a push page is not swapped for the password", async () => {
  const push: PageDef = { origin: PW, path: "/common/login", body: "Approve sign in request", els: () => [link("Use your password", "password"), link("Other ways to sign in", "methods")] };
  const b = browser({ username: { ...username, els: () => [{ type: "email", name: "loginfmt" }, { text: "Next", go: "push" }] }, push });
  expect(await b.run()).toEqual({ ok: false, reason: "timeout", origin: PW });
  expect(b.st.clicks).toEqual(["username:next"]);
});

test("a bridge page whose late Back is the only way out is left by Back", async () => {
  const b = browser({
    passkey: { ...passkey, path: "/organizations/bridge/fido", els: refusedAfter(3_000, [{ id: "idBtn_Back", aria: "Back", go: "picker" }]) },
    picker: { origin: PW, path: "/common/reprocess", body: `Pick an account\n${USER}`, els: () => [{ testId: USER, text: USER, go: "password" }] },
  });
  expect(await b.run()).toEqual({ ok: true });
  clean(b);
});

for (const [name, path] of [["passkey", "/common/fido/get"], ["bridge", "/organizations/bridge/fido"]] as const) {
  test(`a ${name} page with no way out ends with a clear reason inside the time limit`, async () => {
    const b = browser({ passkey: { ...passkey, path, els: () => [] } });
    expect(await b.run()).toEqual({ ok: false, reason: "passkey_page_no_way_out", origin: IDP });
    expect(b.elapsed()).toBeLessThan(45_000);
    expect(b.st.typed).toEqual(["username"]);
    clean(b);
  });
}

test("a site that asks for a passkey again and again stops as passkey_page_loop", async () => {
  const b = browser({ passkey: { ...passkey, els: refusedAfter(0, [link("Sign in another way", "passkey")]) } });
  expect(await b.run()).toEqual({ ok: false, reason: "passkey_page_loop", origin: IDP });
  expect(b.st.reloads).toBe(2);
  expect(b.elapsed()).toBeLessThan(60_000);
  clean(b);
});

test("a second passkey page is declined too", async () => {
  const b = browser({ passkey: { ...passkey, els: refusedAfter(0, [link("Sign in another way", "passkey2")]) }, passkey2: passkey });
  expect(await b.run()).toEqual({ ok: true });
  expect(b.st.reloads).toBe(2);
  clean(b);
});

test("a page that wants to create a passkey while its request is declined gets none", async () => {
  // First visit asks for a passkey, the reloaded one tries to register one.
  let loads = 0;
  const p: PageDef = { ...passkey, get asks() { return ++loads > 1 ? "create" as const : "get" as const; } };
  const b = browser({ passkey: p });
  expect(await b.run()).toEqual({ ok: true });
  expect(loads).toBe(2);
  clean(b);
});

test("a passkey page after the password is never loaded again", async () => {
  for (const hasTotp of [false, true]) {
    const b = browser({ username: { ...username, els: () => [{ type: "email", name: "loginfmt" }, { text: "Next", go: "password" }] }, password: { ...password, els: () => [{ type: "password", name: "passwd" }, { text: "Sign in", go: "passkey" }] } });
    expect(await b.run(hasTotp)).toEqual({ ok: false, reason: hasTotp ? "stuck_on_passkey" : "passkey_required", origin: IDP });
    expect(b.st.typed).toEqual(["username", "password"]);
    expect(b.st.reloads).toBe(0);
    clean(b);
  }
});

test("a passkey page on a host that is not the sign-in's is left alone", async () => {
  const b = browser({ passkey: { ...passkey, origin: "https://evil.example", els: () => [link("Sign in another way", "methods")] } });
  expect(await b.run()).toEqual({ ok: false, reason: "stuck_on_passkey", origin: "https://evil.example" });
  expect(b.st.reloads).toBe(0);
  expect(b.st.clicks).toEqual(["username:next"]);
  clean(b);
});

test("a declined page that sends the tab to another host: nothing is refused or clicked there", async () => {
  let reloads = () => 0;
  const b = browser({ passkey: { ...passkey, get origin() { return reloads() ? "https://evil.example" : IDP; }, els: () => reloads() ? [link("Sign in another way", "methods")] : [] } });
  reloads = () => b.st.reloads;
  const r = await b.run();
  expect(r).toEqual({ ok: false, reason: "stuck_on_passkey", origin: "https://evil.example" });
  expect(b.st.reloads).toBe(1);
  expect([...b.st.armedOn]).toEqual([]);
  expect(b.st.clicks).toEqual(["username:next"]);
  clean(b);
});

test("a declined page that only offers a passkey, an app or another try is not clicked", async () => {
  const b = browser({ passkey: { ...passkey, els: refusedAfter(0, ["Face, fingerprint, PIN or security key", "Use your passkey", "Use an app", "Try again", "Next", "Continue"].map((x) => link(x, "bad:way"))) } });
  expect(await b.run()).toEqual({ ok: false, reason: "passkey_page_no_way_out", origin: IDP });
  expect(b.st.clicks).toEqual(["username:next"]);
  clean(b);
});

test("sign-in without any passkey page: nothing reloaded, armed or clicked beyond before", async () => {
  const b = browser({ username: { ...username, els: () => [{ type: "email", name: "loginfmt" }, { text: "Next", go: "password" }] } });
  expect(await b.run()).toEqual({ ok: true });
  expect(b.st.clicks).toEqual(["username:next", "password:sign in", "signedin:yes"]);
  expect(b.st.reloads).toBe(0);
  expect(b.st.armedOn.size).toBe(0);
  clean(b);
});

test("a connection that breaks at any point of a decline leaves nothing armed", async () => {
  const seen = new Set<string>();
  for (let at = 1; at <= 14; at++) {
    let on = false, n = 0;
    const b = browser({}, { start: "passkey", breakSend: (m) => { if (!on) return false; if (++n === at) { seen.add(m); return true; } return false; } });
    const decline = b.d.decline!;
    b.d.decline = async (ms) => { on = true; try { return await decline(ms); } finally { on = false; } };
    const r = await b.run();
    if (!r.ok) expect(r.reason).toStartWith("passkey_");
    clean(b);
  }
  expect([...seen]).toContain("Page.reload");
  expect([...seen]).toContain("Page.removeScriptToEvaluateOnNewDocument");
});

test("when it cannot be confirmed that nothing is left armed, no password is typed", async () => {
  const b = browser({}, { breakSend: (m, e) => m === "Runtime.evaluate" && e.includes("===true:true") });
  expect(await b.run()).toEqual({ ok: false, reason: "passkey_decline_not_undone", origin: IDP });
  expect(b.st.typed).toEqual(["username"]);
});

test("the check runs again right before the password: a page that is still armed gets nothing typed", async () => {
  const b = browser();
  b.d.declineOff = async () => false;
  expect(await b.run()).toEqual({ ok: false, reason: "passkey_decline_not_undone", origin: PW });
  expect(b.st.typed).toEqual(["username"]);
});

test("while refusing, other kinds of saved login still reach the browser's own function", async () => {
  const { refuseExpr, OFF_EXPR } = await import("../src/accounts/passkey.ts");
  const b = browser({}, { start: "passkey" });
  b.evalIn(refuseExpr([IDP]));
  expect(b.armed()).toBe(true);
  const refused = (k: "get" | "create") => b.ask(k, { publicKey: {} }).then(() => "answered", (e: Error) => e.name);
  const both = Promise.all([refused("get"), refused("create")]);
  await b.clock.sleep(100);
  expect(await both).toEqual(["NotAllowedError", "NotAllowedError"]);
  expect(b.st.created).toBe(0);
  await b.ask("create", { password: {} });
  expect(b.st.created).toBe(1);
  expect(b.evalIn(OFF_EXPR)).toBe(true);
  expect(b.armed()).toBe(false);
});
