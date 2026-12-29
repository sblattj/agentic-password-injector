// The passkey page that waits for a security window nobody answers, in a fresh browser.
// The real driver, the real page expressions and the real wiring of accounts/login.ts run
// against a small fake browser: made-up pages, a virtual clock, and a navigator.credentials
// whose own get() never settles. A reload can land late, and a tab can stop answering. On a version without the fix the same tests drive the old wiring.
import { expect, test } from "bun:test";
import * as D from "../src/accounts/drive.ts";
import * as L from "../src/accounts/login.ts";
import { CdpError, type Send } from "../src/cdp.ts";

const PW = "https://login.example.com", IDP = "https://login.example.net", APPROVE = "https://portal.example.org";
const USER = "me@example.com";

interface El { text?: string; id?: string; type?: string; name?: string; aria?: string; go?: string; testId?: string; hidden?: boolean }
interface Doc { page: string; at: number; loader: string; asked?: "pending" | "refused" | "used"; win: any; CC: any }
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

function browser(over: Record<string, PageDef> = {}, o: { start?: string; breakSend?: (method: string, expr: string, n: number) => boolean | Error; reloadMs?: number; wedged?: (method: string) => boolean; timeoutMs?: number; moves?: { at: string; to: string }; loaderId?: (id: string) => string; refuseReload?: boolean } = {}) {
  const pages: Record<string, PageDef> = { username, passkey, methods, password, signedin, approved, ...over };
  let t = 0, scripts: { id: string; source: string }[] = [], ids = 0, sends = 0, loads = 0, cap = Infinity;
  const timers: { at: number; fn: () => void }[] = [];
  const st = { created: 0, used: 0, reloads: 0, clicks: [] as string[], wrong: [] as string[], typed: [] as string[], logs: [] as string[], armedWhenTyped: [] as boolean[], armedOn: new Set<string>(), reloadedAfterTyping: 0, endedAfter: 0 };
  let doc: Doc;
  const evalIn = (expr: string) => {
    const p = pages[doc.page]!;
    const nodes = p.els(doc, t).map((e) => ({
      tagName: "X", innerText: e.text ?? "", type: e.type, name: e.name, id: e.id, value: "",
      getAttribute: (k: string) => (k === "aria-label" ? e.aria ?? null : k === "data-test-id" ? e.testId ?? null : null),
      getBoundingClientRect: () => (e.hidden ? { width: 0, height: 0 } : { width: 9, height: 9 }), e,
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
    if (!pages[page]) { st.wrong.push(page); throw new Error(`went to ${page}`); } // the driver swallows click errors: `clean` looks at this
    class CC {}
    const P: any = CC.prototype;
    P.nativeGet = function () { return new Promise(() => {}); }; // the security window that never opens
    P.nativeCreate = function () { st.created++; return Promise.resolve({}); };
    Object.defineProperty(P, "get", { value: P.nativeGet, configurable: true, writable: true, enumerable: true });
    Object.defineProperty(P, "create", { value: P.nativeCreate, configurable: true, writable: true, enumerable: true });
    const win: any = {}; win.top = win;
    doc = { page, at: t, win, CC, loader: `L${++loads}` };
    for (const s of scripts) evalIn(s.source);
    if (armed()) st.armedOn.add(pages[page]!.origin);
    const asks = pages[page]!.asks;
    if (asks) {
      const mine = doc; mine.asked = "pending";
      (new (CC as any)())[asks]({ publicKey: {} }).then(() => { mine.asked = "used"; st.used++; }, () => { mine.asked = "refused"; });
    }
  }
  load(o.start ?? "username");
  const moveNow = () => { if (o.moves) { const { to } = o.moves; o.moves = undefined; load(to); } };
  const conn = () => {
    const own: string[] = [];
    const send = (async (method: string, params: any = {}) => {
      const broken = o.breakSend?.(method, params.expression ?? "", ++sends);
      if (broken) throw broken === true ? new Error("connection lost") : broken;
      if (o.wedged?.(method)) { t = Math.min(t + 15_000, Math.max(t, cap)); throw new Error("cdp_timeout"); }
      if (o.moves?.at === method) moveNow();
      if (method === "Page.getFrameTree") return { frameTree: { frame: { loaderId: o.loaderId ? o.loaderId(doc.loader) : doc.loader } } };
      if (method === "Page.reload" && (o.refuseReload || (params.loaderId && params.loaderId !== doc.loader))) throw new CdpError("cdp_error", "the loader does not match");
      if (method === "Runtime.evaluate") return { result: { value: evalIn(params.expression) } };
      if (method === "Page.addScriptToEvaluateOnNewDocument") { const id = `S${++ids}`; scripts.push({ id, source: params.source }); own.push(id); return { identifier: id }; }
      if (method === "Page.removeScriptToEvaluateOnNewDocument") { scripts = scripts.filter((s) => s.id !== params.identifier); return {}; }
      if (method === "Page.reload") {
        st.reloads++;
        const land = () => { if (st.typed.some((x) => x !== "username")) st.reloadedAfterTyping++; load(doc.page); };
        o.reloadMs ? timers.push({ at: t + o.reloadMs, fn: land }) : land();
        return {};
      }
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
    // Only a tab that stopped answering uses time up here, and then no more than allowed.
    within: async <T>(fn: () => Promise<T>, ms: number): Promise<T> => {
      if (ms <= 0) throw new Error("out of time");
      const was = cap; cap = Math.min(cap, t + ms);
      try { return await fn(); } finally { cap = was; }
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
    ...(make ? make(onTab, { signinOrigin: PW, signinAltOrigins: [IDP] }, clock) : old()),
    fill: (f) => type(f)(), totp: type("totp"), finished: () => doc.page === "approved", log: (l) => st.logs.push(l),
  };
  const run = (hasTotp = false) => D.drive(d, { signinOrigin: PW, signinAltOrigins: [IDP], approveOrigins: [APPROVE], timeoutMs: o.timeoutMs ?? 300_000, hasTotp, expectUser: USER });
  return { run, d, st, armed, moveNow, scripts: () => scripts.length, elapsed: () => t, page: () => doc.page, onTab, clock, evalIn, ask: (k: "get" | "create", a: unknown) => (new doc.CC() as any)[k](a) };
}

/** Nothing left armed, no passkey used or made, no secret sent twice, nothing refused outside the IdP. */
function clean(b: ReturnType<typeof browser>) {
  expect(b.st.wrong).toEqual([]);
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
  expect(b.elapsed()).toBeLessThan(20_000); // not waited on for a way out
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
  for (let at = 1; at <= 20; at++) {
    let on = false, n = 0;
    const b = browser({}, { start: "passkey", breakSend: (m) => { if (!on) return false; if (++n === at) { seen.add(m); return true; } return false; } });
    const decline = b.d.decline!;
    b.d.decline = async (ms, ways) => { on = true; try { return await decline(ms, ways); } finally { on = false; } };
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

const toCode = (from: PageDef): PageDef => ({ ...from, els: () => [{ type: "tel", name: "otc" }, { text: "Verify", go: "approved" }] });
const otp: PageDef = toCode({ origin: PW, path: "/common/login", body: "Enter code", els: () => [] });
const push: PageDef = { origin: PW, path: "/common/login", body: "Approve sign in request", els: () => [link("Use your password", "password"), link("I can't use my Microsoft Authenticator app right now", "otp")] };

test("a reload that lands late: a password box that shows up before it is not typed into", async () => {
  // The old document turns into a password view by itself, just as the reload is on its way.
  let reloads = () => 0, first: Doc | undefined;
  const b = browser({ passkey: { ...passkey, origin: PW, els: (d) => (first ??= d) !== d ? refusedAfter(0, [link("Sign in another way", "methods")])(d, d.at) : reloads() ? [{ type: "password", name: "passwd" }, { text: "Sign in", go: "signedin" }] : [] } }, { reloadMs: 1_500 });
  reloads = () => b.st.reloads;
  expect(await b.run()).toEqual({ ok: true });
  expect(b.st.typed).toEqual(["username", "password"]);
  expect(b.st.clicks).toContain("methods:use my password");
  clean(b);
});

test("a tab that stops answering at any point: the run ends in time, and nothing is typed while a page may be armed", async () => {
  let decided = 0, late = 0;
  for (const hasTotp of [false, true]) for (let at = 1; at <= 70; at++) {
    let n = 0;
    const b = browser({ passkey: { ...passkey, els: refusedAfter(3_000, [link("Sign in another way", "methods")]) } }, { timeoutMs: 60_000, wedged: () => ++n >= at });
    const r = await b.run(hasTotp);
    if (!r.ok && r.reason.startsWith("passkey_")) decided++;
    late = Math.max(late, b.elapsed() - 60_000);
    expect(b.st.armedWhenTyped).not.toContain(true);
    if (b.armed()) expect(r).toMatchObject({ ok: false, reason: "passkey_decline_not_undone" });
  }
  expect(decided).toBeGreaterThan(5);
  // One round of the driver's own calls (15s each) was the overrun before there was a decline.
  expect(late).toBeLessThanOrEqual(60_000);
});

test("a tab that stops answering during a decline costs at most its wait plus the undo time", async () => {
  for (let at = 1; at <= 40; at++) {
    let n = 0;
    const b = browser({ passkey: { ...passkey, els: () => [] } }, { start: "passkey", wedged: () => ++n >= at });
    const t0 = b.elapsed();
    await b.d.decline!(8_000, ["sign in another way"]);
    expect(b.elapsed() - t0).toBeLessThanOrEqual(8_000 + D.UNDO_MS + 250);
  }
});

test("with no time left for a decline and its undo, the page is not loaded again", async () => {
  const b = browser({}, { start: "passkey", timeoutMs: 18_000 });
  expect(await b.run()).toEqual({ ok: false, reason: "timeout", origin: IDP });
  expect(b.st.reloads).toBe(0);
  const c = browser({ passkey: { ...passkey, els: () => [] } }, { start: "passkey", timeoutMs: 21_000 });
  expect((await c.run()).ok).toBe(false);
  expect(c.st.reloads).toBe(1);
  expect(c.elapsed()).toBeLessThanOrEqual(21_000);
  clean(c);
});

test("one lost answer after the reload does not use up the wait", async () => {
  let n = 0, reloaded = false;
  const b = browser({}, { start: "passkey", wedged: (m) => { if (m === "Page.reload") reloaded = true; return reloaded && m === "Page.getFrameTree" && ++n === 1; } });
  expect(await b.d.decline!(8_000, ["sign in another way"])).toEqual({ ok: true });
  expect(n).toBeGreaterThan(1);
  clean(b);
});

test("the real clock gives up on a call that never answers, and does not start one without time", async () => {
  const { realClock } = await import("../src/accounts/passkey.ts");
  let started = 0;
  const never = () => { started++; return new Promise<never>(() => {}); };
  await expect(realClock.within(never, 20)).rejects.toThrow("out of time");
  await expect(realClock.within(never, 0)).rejects.toThrow("out of time");
  expect(started).toBe(1);
  expect(await realClock.within(async () => 7, 1_000)).toBe(7);
});

test("a copy of the refusing function that the page kept stops refusing once it is undone", async () => {
  const { refuseExpr, OFF_EXPR } = await import("../src/accounts/passkey.ts");
  const b = browser({}, { start: "passkey" });
  b.evalIn(refuseExpr([IDP]));
  const kept = b.evalIn("CredentialsContainer.prototype.create");
  expect(b.evalIn(OFF_EXPR)).toBe(true);
  await kept({ publicKey: {} });
  expect(b.st.created).toBe(1); // reached the browser's own
});

test("only the top page refuses, never a frame in it", async () => {
  const { refuseExpr } = await import("../src/accounts/passkey.ts");
  const b = browser({}, { start: "passkey" });
  b.evalIn("(window.top={},0)");
  b.evalIn(refuseExpr([IDP]));
  expect(b.armed()).toBe(false);
});

test("a tab that moved to another host just before the decline is not loaded again", async () => {
  let origin = IDP;
  const b = browser({ passkey: { ...passkey, get origin() { return origin; } } }, { start: "passkey" });
  const decline = b.d.decline!;
  b.d.decline = async (ms, ways) => { origin = "https://evil.example"; return decline(ms, ways); };
  expect((await b.run()).ok).toBe(false);
  expect(b.st.reloads).toBe(0);
});

test("a passkey page after a code is never loaded again", async () => {
  const b = browser({ otp: { ...otp, els: () => [{ type: "tel", name: "otc" }, { text: "Verify", go: "passkey" }] } }, { start: "otp" });
  expect(await b.run(true)).toEqual({ ok: false, reason: "stuck_on_passkey", origin: IDP });
  expect(b.st.typed).toEqual(["totp"]);
  expect(b.st.reloads).toBe(0);
});

test("the check runs again right before a code too", async () => {
  const b = browser({ methods: { ...methods, body: "Other", els: () => [link("Use a verification code", "otp")] }, otp });
  b.d.declineOff = async () => false;
  expect(await b.run(true)).toEqual({ ok: false, reason: "passkey_decline_not_undone", origin: PW });
  expect(b.st.typed).toEqual(["username"]);
});

test("a push page that follows a passkey page goes to a code after the wait, not to the password", async () => {
  const b = browser({ passkey: { ...passkey, els: refusedAfter(0, [link("Sign in another way", "push")]) }, push, otp });
  expect(await b.run(true)).toEqual({ ok: true });
  expect(b.st.clicks).toContain("push:i can't use my microsoft authenticator app right now");
  expect(b.st.typed).toEqual(["username", "totp"]);
  clean(b);
});

test("a push page that follows a passkey page and only offers the password is waited out", async () => {
  const b = browser({ passkey: { ...passkey, els: refusedAfter(0, [link("Sign in another way", "push")]) }, push: { ...push, els: () => [link("Use your password", "password"), link("Use another way", "methods")] } });
  expect(await b.run(true)).toEqual({ ok: false, reason: "timeout", origin: PW });
  expect(b.st.clicks).toEqual(["username:next", "passkey:sign in another way"]);
  clean(b);
});

test("a second-factor page the driver does not know is still left for a code after a passkey page", async () => {
  const b = browser({
    passkey: { ...passkey, els: () => [link("Sign in another way", "password")] },
    password: { ...password, els: () => [{ type: "password", name: "passwd" }, { text: "Sign in", go: "second" }] },
    second: { origin: PW, path: "/common/x", body: "Check your phone", els: () => [link("I can't use my Microsoft Authenticator app right now", "otp")] }, otp,
  });
  expect(await b.run(true)).toEqual({ ok: true });
  expect(b.st.typed).toEqual(["username", "password", "totp"]);
  clean(b);
});

test("a bridge page whose Back comes late is left by Back, not by its other link", async () => {
  const b = browser({
    passkey: { ...passkey, path: "/organizations/bridge/fido", els: (d, now) => [link("Sign in another way", "bad:deadend"), ...(now - d.at >= 4_000 ? [{ id: "idBtn_Back", aria: "Back", go: "password" }] : [])] },
  });
  expect(await b.run(true)).toEqual({ ok: true });
  expect(b.st.reloads).toBe(0);
  clean(b);
});

test("on a declined bridge page a better way than Back is waited for a little", async () => {
  const b = browser({ passkey: { ...passkey, path: "/organizations/bridge/fido", els: (d, now) => d.asked !== "refused" ? [] : [{ id: "idBtn_Back", aria: "Back", go: "bad:loop" }, ...(now - d.at >= 3_000 ? [link("Sign in another way", "methods")] : [])] } });
  expect(await b.run()).toEqual({ ok: true });
  clean(b);
});

test("a way out the driver would not take without a stored code does not count as one", async () => {
  const b = browser({ passkey: { ...passkey, els: refusedAfter(0, [link("Use a verification code", "otp")]) }, otp });
  expect(await b.run()).toEqual({ ok: false, reason: "passkey_page_no_way_out", origin: IDP });
  expect(b.st.reloads).toBe(1);
  clean(b);
});

test("a declined page that leads straight to the approval page: its button is pressed", async () => {
  const b = browser({ passkey: { ...passkey, els: refusedAfter(0, [link("Sign in another way", "confirm")]) }, confirm: { origin: APPROVE, path: "/", body: "Allow?", els: () => [{ text: "Confirm and continue", go: "approved" }] } });
  expect(await b.run()).toEqual({ ok: true });
  clean(b);
});

test("a password page reached by its own link is typed into, without asking for another way first", async () => {
  const b = browser({ methods: { ...methods, body: "Other ways to sign in" }, password: { ...password, els: () => [...password.els({} as Doc, 0), link("Other ways to sign in", "methods")] } });
  expect(await b.run(true)).toEqual({ ok: true });
  expect(b.st.clicks).not.toContain("password:other ways to sign in");
  clean(b);
});

for (const at of ["Page.enable", "Page.addScriptToEvaluateOnNewDocument", "Page.reload"]) {
  test(`a tab that moves on by itself just before the reload (${at}) is not loaded again, and the sign-in goes on there`, async () => {
    const box = () => [{ type: "password", name: "passwd" }, { text: "Sign in", go: "signedin" }];
    const b = browser({ next: { ...passkey, origin: PW, els: (d, now) => now - d.at >= 500 ? box() : [] } }, { reloadMs: 1_500, moves: { at, to: "next" } });
    expect(await b.run()).toEqual({ ok: true });
    expect(b.st.reloads).toBe(0);
    expect(b.st.typed).toEqual(["username", "password"]);
    clean(b);
  });
}

test("a reload that lands on another host ends the decline at once", async () => {
  let reloads = () => 0;
  const b = browser({ passkey: { ...passkey, get origin() { return reloads() ? "https://evil.example" : IDP; }, els: () => [] } }, { start: "passkey" });
  reloads = () => b.st.reloads;
  expect(await b.d.decline!(8_000, ["sign in another way"])).toEqual({ ok: true });
  expect(b.elapsed()).toBeLessThan(1_000);
  clean(b);
});

test("a reload the browser refuses although the tab did not move is a failure", async () => {
  const b = browser({}, { start: "passkey", refuseReload: true });
  expect(await b.d.decline!(8_000, ["sign in another way"])).toEqual({ ok: false, reason: "passkey_decline_failed" });
  clean(b);
});

test("a refused reload is a failure when the page has no identity to compare", async () => {
  let asked = false;
  const b = browser({}, { start: "passkey", refuseReload: true, loaderId: (id) => (asked ? "" : id), breakSend: (m) => { asked ||= m === "Page.reload"; return false; } });
  expect(await b.d.decline!(8_000, ["sign in another way"])).toEqual({ ok: false, reason: "passkey_decline_failed" });
  clean(b);
});

test("a reload that was not answered is a failure even when the tab has moved: it may still land", async () => {
  const b = browser({}, { start: "passkey", moves: { at: "Page.reload", to: "password" }, breakSend: (m) => m === "Page.reload" && (b.moveNow(), new CdpError("cdp_timeout", "Page.reload timed out")) });
  expect(await b.d.decline!(8_000, ["sign in another way"])).toEqual({ ok: false, reason: "passkey_decline_failed" });
  expect(b.page()).toBe("password");
});

test("a page that is not a passkey page any more is not loaded again", async () => {
  const b = browser({}, { start: "password" });
  expect(await b.d.decline!(8_000, ["sign in another way"])).toEqual({ ok: true });
  expect(b.st.reloads).toBe(0);
});

test("without a page identity from the browser nothing is loaded again, and no page counts as loaded", async () => {
  const b = browser({}, { start: "passkey", loaderId: () => "" });
  expect(await b.d.decline!(8_000, ["sign in another way"])).toEqual({ ok: false, reason: "passkey_decline_failed" });
  expect(b.st.reloads).toBe(0);
  const c = browser({}, { start: "passkey", loaderId: (id) => (id === "L1" ? id : "") });
  expect(await c.d.decline!(8_000, ["sign in another way"])).toEqual({ ok: false, reason: "passkey_page_no_way_out" });
  clean(c);
});

test("a page that may still refuse passkeys: the browser is closed at once, nothing is looked at or waited for", async () => {
  if (!(L as Record<string, unknown>).afterDrive) throw new Error("no afterDrive");
  const did: string[] = [];
  const end = (reason: string) => L.afterDrive({ ok: false, reason }, async () => { did.push("described"); return "x"; }, async () => { did.push("waited"); return 0; }, () => did.push("logged"));
  await end("passkey_decline_not_undone");
  expect(did).toEqual([]);
  await end("passkey_page_no_way_out");
  expect(did).toEqual(["described", "logged", "waited"]);
});

// Real timers, 100 times as fast: here a limit leaves the call behind unanswered.
const fast = async () => {
  const { realClock, declinePasskey } = await import("../src/accounts/passkey.ts");
  const clock = { now: () => performance.now() * 100, sleep: (ms: number) => Bun.sleep(ms / 100), within: <T>(fn: () => Promise<T>, ms: number) => realClock.within(fn, ms / 100) };
  return { clock, declinePasskey };
};

test("a connection that never opens ends the decline in time", async () => {
  const { clock, declinePasskey } = await fast();
  const t0 = performance.now();
  expect(await declinePasskey(() => new Promise<never>(() => {}), [IDP], 8_000, [], clock)).toEqual({ ok: false, reason: "passkey_decline_not_undone" });
  expect(performance.now() - t0).toBeLessThan(2_000);
}, 5_000);

test("after a call that never answers, nothing more is sent but the removal and the undo", async () => {
  const { clock, declinePasskey } = await fast();
  for (const stuck of ["Page.enable", "Page.reload", "Page.removeScriptToEvaluateOnNewDocument"]) {
    const b = browser({}, { start: "passkey" });
    const sent: string[] = [];
    let hung = false;
    const onTab = <T>(fn: (send: Send) => Promise<T>) => b.onTab((send) => fn(((m: string, p: any) => {
      sent.push(hung && String(p?.expression).includes("===true:true") ? "undo" : m);
      if (m === stuck) { hung = true; return new Promise(() => {}); }
      return send(m, p);
    }) as Send));
    const r = await declinePasskey(onTab, [IDP], 30_000, ["sign in another way"], clock);
    if (stuck !== "Page.removeScriptToEvaluateOnNewDocument") expect(r.ok).toBe(false);
    await Bun.sleep(100);
    const after = sent.slice(sent.indexOf(stuck) + 1);
    expect(after.filter((m) => m !== "undo" && m !== "Page.removeScriptToEvaluateOnNewDocument")).toEqual([]);
    expect(after).toContain("undo");
    expect(b.scripts()).toBe(0);
    expect(b.armed()).toBe(false);
  }
}, 20_000);

test("the way out picked is the best one that can be seen", async () => {
  const b = browser({ passkey: { ...passkey, els: () => [link("Sign in another way", "x"), { ...link("Use a verification code", "x"), hidden: true }, link("Use my password", "x")] } }, { start: "passkey" });
  expect(b.evalIn(D.findButtonExpr(["use a verification code", "use my password", "sign in another way"]))).toBe("use my password");
  expect(b.evalIn(D.findButtonExpr(["use a verification code"]))).toBe("");
});

test("a bridge page after the password is only left by Back, as before", async () => {
  const b = browser({
    username: { ...username, els: () => [{ type: "email", name: "loginfmt" }, { text: "Next", go: "password" }] },
    password: { ...password, els: () => [{ type: "password", name: "passwd" }, { text: "Sign in", go: "bridge" }] },
    bridge: { ...passkey, path: "/organizations/bridge/fido", els: () => [link("Sign in another way", "methods")] },
  });
  expect(await b.run(true)).toEqual({ ok: false, reason: "passkey_bridge_no_back", origin: IDP });
  expect(b.st.clicks).toEqual(["username:next", "password:sign in"]);
  clean(b);
});

test("a page with only Next between the passkey page and the password is not pressed through", async () => {
  const b = browser({ passkey: { ...passkey, els: refusedAfter(0, [link("Sign in another way", "between")]) }, between: { origin: PW, path: "/common/x", body: "Set up something", els: () => [link("Next", "password")] } });
  expect(await b.run()).toEqual({ ok: false, reason: "stuck_on_button", origin: PW });
  expect(b.st.clicks).toEqual(["username:next", "passkey:sign in another way"]);
  clean(b);
});

test("a sign-in by code only, after a passkey page, still answers Stay signed in", async () => {
  for (const els of [passkey.els, () => [link("Sign in another way", "otp")]]) {
    const b = browser({ passkey: { ...passkey, els: (d, now) => els(d, now).map((e) => ({ ...e, go: "otp" })) }, otp: { ...otp, els: () => [{ type: "tel", name: "otc" }, { text: "Verify", go: "signedin" }] } });
    expect(await b.run(true)).toEqual({ ok: true });
    expect(b.st.typed).toEqual(["username", "totp"]);
    clean(b);
  }
});
