// Issue #23: the iCloud Passwords extension must not be left armed to offer a save
// of what the injector typed.
import { expect, test } from "bun:test";
import vm from "node:vm";
import { typeIntoField } from "../src/inject.ts";
import { ICLOUD_PASSWORDS_EXTENSION_ORIGIN, QUIET_EXPR, openSaveOfferQuieter } from "../src/saveOffer.ts";
import type { CdpListener, Send } from "../src/cdp.ts";

const SECRET = "hunter2-do-not-offer-to-save";
interface Call { method: string; params: any }

/** A tab whose connection HAS an event stream, replaying contexts on Runtime.enable. */
function mkEventSend(opts: { contexts?: { id: number; origin: string }[]; quietAnswer?: unknown; quietThrows?: boolean } = {}) {
  const calls: Call[] = [];
  const listeners = new Set<CdpListener>();
  const contexts = opts.contexts ?? [
    { id: 1, origin: "http://localhost:47823" },
    { id: 7, origin: ICLOUD_PASSWORDS_EXTENSION_ORIGIN },
    { id: 9, origin: "chrome-extension://someotherextensionidaaaaaaaaaaaaa" },
  ];
  const send = (async (method: string, params: any = {}) => {
    calls.push({ method, params });
    if (method === "Runtime.enable") {
      for (const c of contexts) for (const l of [...listeners]) l("Runtime.executionContextCreated", { context: c });
      return {};
    }
    if (method === "Runtime.evaluate" && params.contextId !== undefined) {
      if (opts.quietThrows) throw new Error("context gone");
      return { result: { value: opts.quietAnswer ?? "quiet" } };
    }
    if (method === "Runtime.evaluate") return { result: { objectId: "OBJ-1" } };
    if (method === "Runtime.callFunctionOn") {
      const f = String(params.functionDeclaration);
      if (f.includes("execCommand")) return { result: { value: "ok" } };
      if (f.includes("this.value.length")) return { result: { value: true } };
      if (f.includes("document.activeElement")) return { result: { value: true } };
      return { result: { value: undefined } };
    }
    return { result: {} };
  }) as Send;
  send.on = (l) => { listeners.add(l); return () => { listeners.delete(l); }; };
  return { send, calls, listeners };
}

const isInsert = (c: Call) => String(c.params.functionDeclaration ?? "").includes("execCommand");
const quietCalls = (calls: Call[]) => calls.filter((c) => c.method === "Runtime.evaluate" && c.params.contextId !== undefined);

test("#23: quiets ONLY the iCloud Passwords worlds, never the page or another extension", async () => {
  const { send, calls } = mkEventSend();
  const q = await openSaveOfferQuieter(send, {});
  expect(await q.apply()).toBe(1);
  q.close();
  expect(quietCalls(calls).map((c) => c.params.contextId)).toEqual([7]);
  expect(quietCalls(calls)[0].params.expression).toBe(QUIET_EXPR);
});

test("#23: typeIntoField quiets before focus and after the insert; the guard is still the last step before the keystroke", async () => {
  const { send, calls, listeners } = mkEventSend();
  let atGuard: string[] = [];
  await typeIntoField(send, "#pw", SECRET, async () => { atGuard = calls.map((c) => (c.params.contextId ? "quiet" : c.method)); });
  const order = calls.map((c) => (c.params.contextId ? "quiet" : isInsert(c) ? "insert" : c.method));
  expect(order).toEqual([
    "Runtime.enable", "quiet",
    "Runtime.evaluate", "Runtime.callFunctionOn", "Runtime.callFunctionOn",
    "insert", "Runtime.callFunctionOn",
    "quiet",
  ]);
  expect(atGuard[atGuard.length - 1]).toBe("Runtime.callFunctionOn"); // the focus verification, then the guard, then insert
  expect(JSON.stringify(quietCalls(calls))).not.toContain(SECRET);
  expect(listeners.size).toBe(1); // one connection-scoped context listener
});

test("#23: a connection with no event stream sends nothing extra (the pinned call order holds)", async () => {
  const calls: Call[] = [];
  const send = (async (method: string, params: any = {}) => { calls.push({ method, params }); return { result: {} }; }) as Send;
  const q = await openSaveOfferQuieter(send, {});
  expect(await q.apply()).toBe(0);
  expect(calls).toEqual([]);
});

test("#23: APINJ_ALLOW_SAVE_OFFERS=1 leaves the extension alone", async () => {
  const { send, calls } = mkEventSend();
  const q = await openSaveOfferQuieter(send, { APINJ_ALLOW_SAVE_OFFERS: "1" });
  expect(await q.apply()).toBe(0);
  expect(calls).toEqual([]);
});

test("#23: a failing quiet step never stops the fill", async () => {
  const { send, calls } = mkEventSend({ quietThrows: true });
  await typeIntoField(send, "#pw", SECRET);
  expect(calls.filter(isInsert).map((c) => c.params.arguments[0].value)).toEqual([SECRET]);
});

test("#23: no extension world on the tab = enable only, no evaluate", async () => {
  const { send, calls } = mkEventSend({ contexts: [{ id: 1, origin: "http://localhost:47823" }] });
  await typeIntoField(send, "#pw", SECRET);
  expect(quietCalls(calls)).toEqual([]);
  expect(calls.filter(isInsert).length).toBe(1);
});

// The expression itself, run against the extension's own variable shapes (top-level
// `let`s in a classic script, as content_script.js 3.4.1 declares them).
function extWorld(decls: string) {
  const ctx = vm.createContext({ setTimeout });
  vm.runInContext(decls, ctx);
  return ctx;
}

test("#23: QUIET_EXPR turns the save flag off and lines the known pair up with the tracked one", async () => {
  const ctx = extWorld(
    "let g_shouldAttemptToSavePasswords=!0;var g_currentPassword='typed',g_selectedPassword=null,g_currentUserName='',g_selectedUserName=null;",
  );
  expect(vm.runInContext(QUIET_EXPR, ctx)).toBe("quiet");
  expect(vm.runInContext("g_shouldAttemptToSavePasswords", ctx)).toBe(false);
  expect(vm.runInContext("g_currentPassword===g_selectedPassword&&g_currentUserName===g_selectedUserName", ctx)).toBe(true);
  // A later re-arm of the flag plus a late input event: the delayed align catches it.
  vm.runInContext("g_shouldAttemptToSavePasswords=!0;g_currentPassword='typed-late'", ctx);
  await Bun.sleep(350);
  expect(vm.runInContext("g_currentPassword===g_selectedPassword", ctx)).toBe(true);
});

test("#23: QUIET_EXPR pins the pair to the boxes it follows when its tracking lags (login form, live-observed)", () => {
  const ctx = extWorld(
    "let g_shouldAttemptToSavePasswords=!0;var g_currentPassword='',g_selectedPassword=null,g_currentUserName='',g_selectedUserName=null;" +
    "var g_passwordControls={ForPageWideFill:{value:'typed-pw'}},g_usernameControls={ForPageWideFill:{value:'me@example.test'}};",
  );
  expect(vm.runInContext(QUIET_EXPR, ctx)).toBe("quiet");
  expect(vm.runInContext("[g_currentPassword===g_selectedPassword,g_selectedPassword==='typed-pw',g_currentUserName===g_selectedUserName,g_selectedUserName==='me@example.test'].every(Boolean)", ctx)).toBe(true);
  // The change event the blur fires later writes the same value: still nothing new to offer.
  vm.runInContext("g_currentPassword=g_passwordControls.ForPageWideFill.value", ctx);
  expect(vm.runInContext("g_currentPassword===g_selectedPassword", ctx)).toBe(true);
});

test("#23: QUIET_EXPR on a world without the extension's variables answers 'absent' and throws nothing", () => {
  const ctx = extWorld("var unrelated=1;");
  expect(vm.runInContext(QUIET_EXPR, ctx)).toBe("absent");
  expect(vm.runInContext("typeof g_selectedPassword", ctx)).toBe("undefined");
});

test("#23: a second fill on the SAME connection still quiets (Chrome replays contexts only on the first Runtime.enable)", async () => {
  const { send, calls, listeners } = mkEventSend();
  // Model Chrome: replay only on the first enable.
  let enabled = 0;
  const base = send;
  const once = (async (m: string, p: any = {}) => {
    if (m === "Runtime.enable" && enabled++ > 0) { calls.push({ method: m, params: p }); return {}; }
    return base(m, p);
  }) as Send;
  once.on = base.on;
  await typeIntoField(once, "#u", "me@example.test", undefined, {});
  await typeIntoField(once, "#pw", SECRET, undefined, {});
  expect(calls.filter((c) => c.method === "Runtime.enable").length).toBe(1);
  expect(quietCalls(calls).length).toBe(4); // before + after, for each of the two fills
  expect(listeners.size).toBe(1);
});
