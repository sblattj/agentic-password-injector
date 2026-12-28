// Q1032 on issue #23: mark the field before a fill, and log one value-free row per fill.
import { afterAll, beforeEach, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, statSync, existsSync } from "node:fs";
import { tmpdir, homedir } from "node:os";
import { join } from "node:path";
import { MARK_FIELD, typeIntoField } from "../src/inject.ts";
import { buildFillRow, fillLogPath, setFillClient } from "../src/fillLog.ts";
import type { Send } from "../src/cdp.ts";

const SECRET = "hunter2-never-in-the-log";
const DIR = mkdtempSync(join(tmpdir(), "apinj-filllog-"));
const LOG = join(DIR, "sub", "fills.jsonl");
const prev = process.env.APINJ_FILL_LOG;
process.env.APINJ_FILL_LOG = LOG;
afterAll(() => {
  if (prev === undefined) delete process.env.APINJ_FILL_LOG; else process.env.APINJ_FILL_LOG = prev;
  rmSync(DIR, { recursive: true, force: true });
});
beforeEach(() => rmSync(join(DIR, "sub"), { recursive: true, force: true }));

/** A fake element the page function runs against. */
function el(type: string, ac: string | null, host = "accounts.example.test") {
  const attrs = new Map<string, string>();
  if (ac !== null) attrs.set("autocomplete", ac);
  return {
    type,
    ownerDocument: { location: { host } },
    getAttribute: (k: string) => attrs.get(k) ?? null,
    setAttribute: (k: string, v: string) => { attrs.set(k, v); },
    attrs,
  };
}
const runMark = (e: ReturnType<typeof el>, kind: string) => (new Function(`return (${MARK_FIELD})`)() as Function).call(e, kind);

test("MARK_FIELD: a password box with no autocomplete gets off (never new-password)", () => {
  const e = el("password", null);
  expect(runMark(e, "password")).toEqual({ host: "accounts.example.test", pw: true, before: "", after: "off" });
  expect(e.attrs.get("autocomplete")).toBe("off");
});

test("MARK_FIELD: current-password and username boxes are marked off", () => {
  const p = el("password", "current-password");
  expect(runMark(p, "password").after).toBe("off");
  const u = el("email", "username");
  expect(runMark(u, "username")).toMatchObject({ pw: false, before: "username", after: "off" });
});

test("MARK_FIELD: the page's own off / new-password / one-time-code is left alone, and codes are never touched", () => {
  for (const ac of ["off", "new-password", "one-time-code", " New-Password "]) {
    const e = el("password", ac);
    expect(runMark(e, "password")).toMatchObject({ before: ac, after: ac });
  }
  const c = el("text", "username");
  expect(runMark(c, "code")).toMatchObject({ before: "username", after: "username" });
  expect(c.attrs.get("autocomplete")).toBe("username");
});

interface Call { method: string; params: any }
function mkSend(mark: Record<string, unknown> | "throw", opts: { lands?: boolean } = {}) {
  const calls: Call[] = [];
  const send = (async (method: string, params: any = {}) => {
    calls.push({ method, params });
    if (method === "Runtime.evaluate") return { result: { objectId: "OBJ-1" } };
    if (method === "Runtime.callFunctionOn") {
      const f = String(params.functionDeclaration);
      if (f.includes("execCommand")) return { result: { value: "ok" } };
      if (f === MARK_FIELD) { if (mark === "throw") throw new Error("gone"); return { result: { value: mark } }; }
      if (f.includes("this.value.length")) return { result: { value: opts.lands ?? true } };
      if (f.includes("document.activeElement")) return { result: { value: true } };
      return { result: { value: undefined } };
    }
    return { result: {} };
  }) as Send;
  return { send, calls };
}
const isInsert = (c: Call) => String(c.params.functionDeclaration ?? "").includes("execCommand");
const rows = () => (existsSync(LOG) ? readFileSync(LOG, "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l)) : []);

test("a password fill writes one row: host, kind, autocomplete, landed; never the value; file 0600", async () => {
  const { send, calls } = mkSend({ host: "accounts.example.test", pw: true, before: "", after: "off" });
  await typeIntoField(send, "#pw", SECRET, undefined, { kind: "password" });
  const methods = calls.map((c) => (c.params.functionDeclaration === MARK_FIELD ? "mark" : isInsert(c) ? "insert" : c.method));
  expect(methods.indexOf("mark")).toBe(1); // right after resolve, before focus
  expect(methods.indexOf("mark")).toBeLessThan(methods.indexOf("insert"));
  const r = rows();
  expect(r.length).toBe(1);
  expect(r[0]).toMatchObject({ host: "accounts.example.test", kind: "password", landed: true, autocomplete: { before: "", after: "off" }, pid: process.pid });
  expect(readFileSync(LOG, "utf8")).not.toContain(SECRET);
  expect(readFileSync(LOG, "utf8")).not.toContain("#pw");
  expect(statSync(LOG).mode & 0o777).toBe(0o600);
});

test("a box the page marked new-password is logged as new-password", async () => {
  const { send } = mkSend({ host: "example.test", pw: true, before: "new-password", after: "new-password" });
  await typeIntoField(send, "#np", SECRET, undefined, { kind: "password" });
  expect(rows()[0].kind).toBe("new-password");
});

test("nothing typed = no row (the guard refused); a dropped insert is logged landed:false", async () => {
  const a = mkSend({ host: "example.test", pw: true, before: "", after: "off" });
  await expect(typeIntoField(a.send, "#pw", SECRET, async () => { throw new Error("gate"); }, { kind: "password" })).rejects.toThrow();
  expect(rows()).toEqual([]);
  const b = mkSend({ host: "example.test", pw: true, before: "", after: "off" }, { lands: false });
  await expect(typeIntoField(b.send, "#pw", SECRET, undefined, { kind: "password" })).rejects.toThrow();
  expect(rows().map((r) => r.landed)).toEqual([false]);
});

test("a failing mark never stops the fill", async () => {
  const { send, calls } = mkSend("throw");
  await typeIntoField(send, "#u", "me@example.test", undefined, { kind: "username" });
  expect(calls.filter(isInsert).length).toBe(1);
  expect(rows()[0]).toMatchObject({ kind: "username", host: "" });
});

test("no kind = no mark and no row (the pinned call order of older callers holds)", async () => {
  const { send, calls } = mkSend({ host: "x", pw: true, before: "", after: "off" });
  await typeIntoField(send, "#pw", SECRET);
  expect(calls.some((c) => c.params.functionDeclaration === MARK_FIELD)).toBe(false);
  expect(rows()).toEqual([]);
});

test("fillLogPath: env override, off, macOS default, XDG elsewhere", () => {
  expect(fillLogPath({ APINJ_FILL_LOG: "/x/y.jsonl" })).toBe("/x/y.jsonl");
  expect(fillLogPath({ APINJ_FILL_LOG: "off" })).toBeNull();
  expect(fillLogPath({}, "darwin")).toBe(join(homedir(), "Library", "Logs", "agentic-password-injector", "fills.jsonl"));
  expect(fillLogPath({ XDG_STATE_HOME: "/s" }, "linux")).toBe("/s/agentic-password-injector/fills.jsonl");
});

test("buildFillRow names the client, session and lane when known", () => {
  setFillClient({ name: "claude-code", version: "9.9.9" });
  const r = buildFillRow({ host: "h", kind: "code", landed: true, saveOffersQuieted: 0 }, { CLAUDE_CODE_SESSION_ID: "sess-1", FLEET_NAME: "lane-a" }, new Date(0));
  expect(r).toMatchObject({ at: "1970-01-01T00:00:00.000Z", client: { name: "claude-code", version: "9.9.9" }, session: "sess-1", lane: "lane-a" });
  setFillClient(undefined);
  expect(buildFillRow({ host: "h", kind: "code", landed: true, saveOffersQuieted: 0 }, {}).client).toBeUndefined();
});

test("buildFillRow logs only standard autocomplete words", () => {
  const ac = (before: string, after = "off") =>
    buildFillRow({ host: "h", kind: "password", landed: true, autocomplete: { before, after }, saveOffersQuieted: 0 }, {});
  expect(ac("section-a Shipping username webauthn").autocomplete).toEqual({ before: "other shipping username webauthn", after: "off" });
  expect(ac("").autocomplete).toEqual({ before: "", after: "off" });
  for (const r of [ac(SECRET), ac(`username ${SECRET}`), ac("off", SECRET), ac(`section-${SECRET}`)]) expect(JSON.stringify(r)).not.toContain(SECRET);
});
