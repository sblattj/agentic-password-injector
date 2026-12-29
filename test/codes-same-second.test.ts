// A mailbox can keep only a whole-second time for a message. A code sent right
// after the request then looks older than the request.
// Everything here is made up: a fake mailbox server, a stub page, a fake clock.
import { afterAll, beforeEach, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CdpError, type Send } from "../src/cdp.ts";
import type { FillResult } from "../src/gated.ts";
import { gmailSource } from "../src/codes/gmail.ts";
import { messagesSource } from "../src/codes/messages.ts";
import { REAL_CODE_DEPS, fillEmailCode, fillSmsCode, type CodeDeps, type Deps } from "../src/tools.ts";

const dir = mkdtempSync(join(tmpdir(), "apinj-same-second-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

const ORIGIN = "https://login.example.com";
const SECOND = 1_800_000_000_000; // a whole second
const SINCE = SECOND + 136; // the click, 136 ms into it
const ARGS = { tabId: "T", domain: "example.com", since: SINCE };
const NO = (detail: NonNullable<FillResult["detail"]>) => ({ filled: false, reason: "no_code", detail });

interface Mail { at: number; text: string; arrives?: number; broken?: boolean }
const mail = (at: number, code: string, arrives?: number): Mail => ({ at, text: `Your verification code is ${code}.`, arrives });

const tokenFile = join(dir, "token.json");
writeFileSync(tokenFile, JSON.stringify({ token: "fake-access", expiry: "2099-01-01T00:00:00Z" }));

let typed: string[] = [];
let slept = 0;
beforeEach(() => { typed = []; slept = 0; });

/** One server process: a mailbox (which honours `after:`), a page with a code box, a clock starting at `start`. */
function world(box: Mail[], opts: { start?: number; fields?: () => boolean; type?: (value: string) => Promise<void>; readMs?: number } = {}) {
  let t = opts.start ?? SINCE + 1_500;
  const f = (async (input: RequestInfo | URL) => {
    const url = new URL(String(input));
    const q = url.searchParams.get("q");
    if (q !== null) {
      const after = Number(/after:(\d+)/.exec(q)![1]) * 1000;
      const hits = box.map((m, i) => ({ m, id: String(i) }))
        .filter(({ m }) => (m.arrives ?? 0) <= t && m.at > after)
        .sort((a, b) => b.m.at - a.m.at);
      return Response.json({ messages: hits.map(({ id }) => ({ id })) });
    }
    const m = box[Number(url.pathname.split("/").pop())]!;
    t += opts.readMs ?? 0;
    if (m.broken) return new Response("{}", { status: 404 });
    return Response.json({
      internalDate: String(m.at),
      payload: {
        mimeType: "text/plain",
        headers: [{ name: "Subject", value: "Sign in" }, { name: "From", value: "noreply@example.com" }],
        body: { data: Buffer.from(m.text).toString("base64url") },
      },
    });
  }) as unknown as typeof fetch;
  const send: Send = (async () => ({ result: {} })) as Send;
  const d: Deps = {
    resolveCredential: async () => ({ cred: { origin: ORIGIN, username: "agent", getSecret: () => "pw" }, backend: "keychain" }),
    resolveSecret: async () => null,
    resolveTarget: async () => ({ wsUrl: "ws://stub", url: ORIGIN }),
    withConn: async (_ws, fn) => fn(send),
    getOrigin: async () => ORIGIN,
    getLoaderId: async () => "L1",
    confirmInjection: async () => false,
    confirmSecret: async () => false,
    detectLoginFields: async () => ({}),
    typeIntoField: async (_s, _sel, value) => { typed.push(value); await opts.type?.(value); },
    probeFields: async (_s, attr, token) => opts.fields && !opts.fields() ? [] : [
      { sel: `[${attr}="${token}-0"]`, type: "text", name: "otp", id: "", placeholder: "", label: "", autocomplete: "one-time-code", focused: false },
    ],
    inspectField: async () => ({ type: "text", visible: true }),
    totpCode: () => "000000",
    keychainHasTotp: () => false,
    keychainTotpSeed: () => null,
  };
  const c: CodeDeps = {
    sms: () => { throw new Error("unused"); },
    email: () => gmailSource({ tokenFile, fetch: f, now: () => t }),
    sleep: async (ms) => { slept += ms; t += ms; },
    now: () => t,
    confirm: async () => true,
    usedCodes: new Map(),
  };
  return { d, c, fill: (over: Record<string, unknown> = {}) => fillEmailCode({ ...ARGS, ...over }, d, c) };
}

test("control: a code stamped after the request is filled at once", async () => {
  expect(await world([mail(SECOND + 1_000, "111222")]).fill()).toEqual({ filled: true });
  expect(typed).toEqual(["111222"]);
  expect(slept).toBe(0);
});

test("a code stamped at the start of the request's own second is filled", async () => {
  expect(await world([mail(SECOND, "111222")]).fill()).toEqual({ filled: true });
  expect(typed).toEqual(["111222"]);
});

test("a stamp in the request's second but with milliseconds before it is an earlier message", async () => {
  expect(await world([mail(SINCE - 1, "111222")]).fill()).toEqual(NO("message_just_before_since"));
  expect(typed).toEqual([]);
});

test("the second before the request's own is never filled, only reported", async () => {
  for (const at of [SECOND - 1, SECOND - 1_000, SECOND - 3_000]) {
    expect(await world([mail(at, "111222")]).fill()).toEqual(NO("message_just_before_since"));
  }
  expect(typed).toEqual([]);
});

test("a since that is itself a whole second gets no slack", async () => {
  expect(await world([mail(SECOND - 1_000, "111222")]).fill({ since: SECOND })).toEqual(NO("message_just_before_since"));
  expect(typed).toEqual([]);
});

test("nothing came, or only something long before: no_message", async () => {
  expect(await world([]).fill()).toEqual(NO("no_message"));
  expect(await world([mail(SECOND - 60_000, "111222")]).fill()).toEqual(NO("no_message"));
});

test("two codes 3 s apart: the newest is filled", async () => {
  expect(await world([mail(SECOND - 3_000, "111111"), mail(SECOND, "222222")]).fill()).toEqual({ filled: true });
  expect(typed).toEqual(["222222"]);
});

test("the earlier request's code waits in the mailbox: the new one is waited for and filled", async () => {
  const w = world([mail(SECOND - 3_000, "111111"), mail(SECOND + 6_000, "222222", SECOND + 7_000)]);
  expect(await w.fill()).toEqual({ filled: true });
  expect(typed).toEqual(["222222"]);
});

test("a code on the same-second stamp gives a newer one a few seconds to show up", async () => {
  const w = world([mail(SECOND, "111111"), mail(SECOND + 2_000, "222222", SECOND + 3_000)]);
  expect(await w.fill()).toEqual({ filled: true });
  expect(typed).toEqual(["222222"]);
});

test("a used code on the same-second stamp is not filled again, nor is anything older", async () => {
  const w = world([mail(SECOND, "111111")]);
  expect(await w.fill()).toEqual({ filled: true });
  expect(await w.fill()).toEqual(NO("message_just_before_since"));
  expect(typed).toEqual(["111111"]);
});

test("a code filled under an earlier since is not filled again as a same-second code", async () => {
  const w = world([mail(SECOND, "111111")]);
  expect(await w.fill({ since: SECOND - 5_000 })).toEqual({ filled: true });
  expect(await w.fill()).toEqual(NO("message_just_before_since"));
  expect(typed).toEqual(["111111"]);
});

test("a code found while the page had no box yet is not used up", async () => {
  let ready = false;
  const w = world([mail(SECOND, "111111")], { fields: () => ready });
  expect((await w.fill()).filled).toBe(false);
  ready = true;
  expect(await w.fill()).toEqual({ filled: true });
});

test("sms: a row that holds whole seconds gets the same rule", async () => {
  const p = join(dir, "chat.db");
  const db = new Database(p);
  db.run("CREATE TABLE handle (ROWID INTEGER PRIMARY KEY, id TEXT)");
  db.run("CREATE TABLE message (ROWID INTEGER PRIMARY KEY, text TEXT, attributedBody BLOB, date INTEGER, is_from_me INTEGER, handle_id INTEGER)");
  const ins = db.prepare("INSERT INTO message (text, date, is_from_me) VALUES (?,?,0)");
  ins.run("Your verification code is 111111", SECOND / 1000 - 978307200 - 3);
  ins.run("Your verification code is 222222", SECOND / 1000 - 978307200);
  db.close();
  const w = world([]);
  expect(await fillSmsCode(ARGS, w.d, { ...w.c, sms: () => messagesSource({ dbPath: p }) })).toEqual({ filled: true });
  expect(typed).toEqual(["222222"]);
});

test("mail from before the request cannot break or slow the fill", async () => {
  const w = world([{ ...mail(SECOND - 5_000, "111111"), broken: true }, mail(SECOND + 1_000, "222222")], { readMs: 500 });
  const t0 = w.c.now();
  expect(await w.fill()).toEqual({ filled: true });
  expect(typed).toEqual(["222222"]);
  expect(w.c.now() - t0).toBe(500); // one message read
});

test("the look at earlier mail failing only costs the detail word", async () => {
  expect(await world([{ ...mail(SECOND - 5_000, "111111"), broken: true }]).fill()).toEqual(NO("no_message"));
});

test("the hold lasts 4 s, and never past the call's own wait", async () => {
  await world([mail(SECOND, "111111")]).fill();
  expect(slept).toBe(4_000);
  slept = 0;
  expect(await world([mail(SECOND, "111111")]).fill({ timeoutMs: 1_000 })).toEqual({ filled: true });
  expect(slept).toBe(1_000);
});

test("a slow mailbox read does not count as watching", async () => {
  const w = world([mail(SECOND, "111111"), mail(SECOND + 5_000, "222222", SINCE + 1_500 + 5_000)], { readMs: 2_100 });
  expect(await w.fill()).toEqual({ filled: true });
  expect(typed).toEqual(["222222"]);
});

test("a step that failed after the code went in still uses the code up", async () => {
  const boom = async () => { throw Object.assign(new CdpError("cdp_error", "gone"), { maybeTyped: true }); };
  const w = world([mail(SECOND, "111111")], { type: boom });
  expect((await w.fill()).filled).toBe(false);
  expect(await w.fill()).toEqual(NO("message_just_before_since"));
  expect(typed).toEqual(["111111"]);
});

test("a step that found the box empty afterwards does not use the code up", async () => {
  let n = 0;
  const w = world([mail(SECOND, "111111")], { type: async () => {
    if (++n === 1) throw Object.assign(new CdpError("input_dropped", "empty"), { maybeTyped: true });
  } });
  expect((await w.fill()).filled).toBe(false);
  expect(await w.fill()).toEqual({ filled: true });
});

test("another copy of a used code is not filled", async () => {
  const w = world([{ at: SECOND, text: "Fwd: your verification code is 111111" }, mail(SECOND + 100, "111111")]);
  expect(await w.fill({ since: SECOND + 50 })).toEqual({ filled: true });
  expect(await w.fill()).toEqual(NO("message_just_before_since"));
  expect(typed).toEqual(["111111"]);
});

test("nothing older than a used code is filled", async () => {
  const w = world([mail(SECOND, "111111"), mail(SECOND + 100, "222222")]);
  expect(await w.fill({ since: SECOND + 50 })).toEqual({ filled: true });
  expect(await w.fill()).toEqual(NO("message_just_before_since"));
  expect(typed).toEqual(["222222"]);
  // the same, with both on one stamp (the mailbox lists the newer one first)
  const v = world([mail(SECOND, "444444"), mail(SECOND, "333333")]);
  expect(await v.fill()).toEqual({ filled: true });
  expect(await v.fill()).toEqual(NO("message_just_before_since"));
  expect(typed).toEqual(["222222", "444444"]);
});

test("two calls at once type a same-second code once", async () => {
  const w = world([mail(SECOND, "111111")], { type: () => new Promise((r) => setTimeout(r, 20)) });
  const got = await Promise.all([w.fill(), w.fill()]);
  expect(got.filter((r) => r.filled)).toHaveLength(1);
  expect(typed).toEqual(["111111"]);
});

test("a code stamped after the request can be typed again, with no wait", async () => {
  const w = world([mail(SECOND + 1_000, "111111")]);
  expect(await w.fill()).toEqual({ filled: true });
  expect(await w.fill()).toEqual({ filled: true });
  expect(slept).toBe(0);
});

test("the report looks 10 s back, not further", async () => {
  expect(await world([mail(SECOND - 10_000, "111222")]).fill()).toEqual(NO("message_just_before_since"));
  expect(await world([mail(SECOND - 11_000, "111222")]).fill()).toEqual(NO("no_message"));
});

test("the real server keeps the memory of used codes", () => {
  expect(REAL_CODE_DEPS.usedCodes).toBeInstanceOf(Map);
});

test("sms: two rows with the same time, the one stored last is the newest", async () => {
  const p = join(dir, "tie.db");
  const db = new Database(p);
  db.run("CREATE TABLE handle (ROWID INTEGER PRIMARY KEY, id TEXT)");
  db.run("CREATE TABLE message (ROWID INTEGER PRIMARY KEY, text TEXT, attributedBody BLOB, date INTEGER, is_from_me INTEGER, handle_id INTEGER)");
  const ins = db.prepare("INSERT INTO message (text, date, is_from_me) VALUES (?,?,0)");
  for (const code of ["111111", "222222"]) ins.run(`Your verification code is ${code}`, SECOND / 1000 - 978307200 + 1);
  db.close();
  const w = world([]);
  expect(await fillSmsCode(ARGS, w.d, { ...w.c, sms: () => messagesSource({ dbPath: p }) })).toEqual({ filled: true });
  expect(typed).toEqual(["222222"]);
});

test("a call that fails does not erase the mark of a call that typed the code", async () => {
  const usedCodes: CodeDeps["usedCodes"] = new Map();
  let noBox: () => void = () => {};
  const gate = new Promise<void>((r) => { noBox = r; });
  // A finds the code first, then its page turns out to have no box, after B has typed the same code.
  const a = world([mail(SECOND, "111111")], { fields: () => false });
  const b = world([mail(SECOND, "111111")]);
  a.c.usedCodes = b.c.usedCodes = usedCodes;
  const probe = a.d.probeFields;
  a.d.probeFields = async (...args) => { await gate; return probe(...args); };
  const failing = a.fill();
  while (!usedCodes.size) await new Promise((r) => setTimeout(r, 1));
  expect(await b.fill({ since: SECOND })).toEqual({ filled: true });
  noBox();
  expect((await failing).filled).toBe(false);
  expect(await b.fill()).toEqual(NO("message_just_before_since"));
  expect(typed).toEqual(["111111"]);
});

test("a later failed try does not forget a code typed before", async () => {
  let ready = true;
  const w = world([mail(SECOND, "111111")], { fields: () => ready });
  expect(await w.fill()).toEqual({ filled: true });
  ready = false;
  expect((await w.fill({ since: SECOND })).filled).toBe(false);
  ready = true;
  expect(await w.fill()).toEqual(NO("message_just_before_since"));
});

test("the look at earlier mail is given up after 2 s, and skipped when the call is already that late", async () => {
  const w = world([]);
  let reads = 0;
  let readMs = 0;
  w.c.email = () => ({ kind: "email", fetchSince: async (from) => {
    reads++;
    await w.c.sleep(readMs);
    return from < SECOND ? new Promise(() => {}) : [];
  } });
  const t0 = performance.now();
  expect(await w.fill({ timeoutMs: 0 })).toEqual(NO("no_message"));
  expect(performance.now() - t0).toBeWithin(1_900, 3_000);
  expect(reads).toBe(2);
  reads = 0;
  readMs = 2_000;
  expect(await w.fill({ timeoutMs: 0 })).toEqual(NO("no_message"));
  expect(reads).toBe(1);
});

test("a call that fails does not hide a call that is still typing", async () => {
  const usedCodes: CodeDeps["usedCodes"] = new Map();
  let failA: () => void = () => {}, finishB: () => void = () => {};
  const gateA = new Promise<void>((r) => { failA = r; }), gateB = new Promise<void>((r) => { finishB = r; });
  const a = world([mail(SECOND, "111111")], { fields: () => false });
  const b = world([mail(SECOND, "111111")], { type: () => gateB });
  const late = world([mail(SECOND, "111111")]);
  a.c.usedCodes = b.c.usedCodes = late.c.usedCodes = usedCodes;
  const probe = a.d.probeFields;
  a.d.probeFields = async (...args) => { await gateA; return probe(...args); };
  const failing = a.fill();
  while (!usedCodes.size) await new Promise((r) => setTimeout(r, 1));
  const typing = b.fill({ since: SECOND });
  while (!typed.length) await new Promise((r) => setTimeout(r, 1));
  failA();
  expect((await failing).filled).toBe(false);
  expect(await late.fill()).toEqual(NO("message_just_before_since"));
  finishB();
  expect(await typing).toEqual({ filled: true });
  expect(typed).toEqual(["111111"]);
});

test("a code another call typed while this one was preparing the box is not typed again", async () => {
  const usedCodes: CodeDeps["usedCodes"] = new Map();
  let ready: () => void = () => {}, started = false;
  const gate = new Promise<void>((r) => { ready = r; });
  const a = world([mail(SECOND, "111111")]);
  const b = world([mail(SECOND, "111111")]);
  a.c.usedCodes = b.c.usedCodes = usedCodes;
  // Like the real one: page round trips, then the guard, then the insert.
  a.d.typeIntoField = async (_s, _sel, value, guard) => { started = true; await gate; await guard!(); typed.push(value); };
  const slack = a.fill();
  while (!started) await new Promise((r) => setTimeout(r, 1));
  expect(await b.fill({ since: SECOND })).toEqual({ filled: true });
  ready();
  expect(await slack).toEqual(NO("message_just_before_since"));
  expect(typed).toEqual(["111111"]);
  expect([...usedCodes.values()]).toEqual([Infinity]);
});

test("a code another call typed, or is typing, while this one looked for the box is not typed again", async () => {
  for (const finished of [true, false]) {
    typed = [];
    const usedCodes: CodeDeps["usedCodes"] = new Map();
    let boxA: () => void = () => {}, finishB: () => void = () => {};
    const gateA = new Promise<void>((r) => { boxA = r; }), gateB = new Promise<void>((r) => { finishB = r; });
    const a = world([mail(SECOND, "111111")]);
    const b = world([mail(SECOND, "111111")], { type: () => gateB });
    a.c.usedCodes = b.c.usedCodes = usedCodes;
    const probe = a.d.probeFields;
    a.d.probeFields = async (...args) => { await gateA; return probe(...args); };
    const slack = a.fill();
    while (!usedCodes.size) await new Promise((r) => setTimeout(r, 1));
    const other = b.fill({ since: SECOND });
    while (!typed.length) await new Promise((r) => setTimeout(r, 1));
    if (finished) { finishB(); await other; }
    boxA();
    expect(await slack).toEqual(NO("message_just_before_since"));
    finishB();
    expect(await other).toEqual({ filled: true });
    expect(typed).toEqual(["111111"]);
  }
});
