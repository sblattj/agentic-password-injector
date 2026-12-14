import { expect, test } from "bun:test";
import { lstatSync, mkdtempSync, readFileSync, readlinkSync, statSync } from "node:fs";
import { tmpdir, homedir } from "node:os";
import { join } from "node:path";
import { ConfigError, linkKeychains, load, pick, save, toggleTarget, validate, type Registry } from "../src/accounts/config.ts";
import { loginArgs, parseDeviceFlow, parseUsage, parseWhoami } from "../src/accounts/kiro.ts";
import { MAX_BRIDGE_BACKS, MAX_BRIDGE_VISITS, MAX_PICKS, NUDGE_ORIGINS, PUSH_WAIT_MS, clickExpr, drive, pickExpr, stateExpr, type DriverDeps, type PageState } from "../src/accounts/drive.ts";
import { homeConflict, loginAccount, pushWaitMs, reportNumber } from "../src/accounts/login.ts";
import { bestOf } from "../src/accounts/cli.ts";

// ── parsers, against the real kiro-cli 3.5.0 output shapes ──────────────────

test("parseWhoami: logged in vs not", () => {
  const w = parseWhoami("Logged in with IAM Identity Center (https://d-0000000000.awsapps.com/start)\nEmail: a@example.com\n\nProfile:\nKiroProfile-us-east-1\narn:aws:x\n");
  expect(w).toEqual({ loggedIn: true, method: "IAM Identity Center", email: "a@example.com", profile: "KiroProfile-us-east-1" });
  expect(parseWhoami("Not logged in\n")).toEqual({ loggedIn: false });
  expect(parseWhoami("")).toEqual({ loggedIn: false });
});

test("parseUsage: credits line, plan and reset date, with ANSI and thousands separators", () => {
  const u = parseUsage("\x1b[1mEstimated Usage | resets on 2026-12-01 | KIRO POWER\x1b[0m\nCredits (7,752.82 of 10,000 covered in plan), 77.5%\nOverages: Disabled\n");
  expect(u).toEqual({ used: 7752.82, limit: 10000, left: 2247.18, resets: "2026-12-01", plan: "KIRO POWER" });
  expect(parseUsage("the model answered in prose")).toBeNull();
});

test("parseDeviceFlow: URL with user_code and the code", () => {
  const f = parseDeviceFlow("\nConfirm the following code in the browser\nCode: ABCD-EFGH\n\nOpen this URL: https://d-0000000000.awsapps.com/start/#/device?user_code=ABCD-EFGH\n▰▱ Logging in...");
  expect(f).toEqual({ url: "https://d-0000000000.awsapps.com/start/#/device?user_code=ABCD-EFGH", code: "ABCD-EFGH" });
  expect(parseDeviceFlow("Logging in...")).toBeNull();
});

test("loginArgs: pro needs start URL and region, always device flow", () => {
  expect(loginArgs({ license: "pro", startUrl: "https://s.example/start", region: "us-east-2" }))
    .toEqual(["login", "--license", "pro", "--use-device-flow", "--identity-provider", "https://s.example/start", "--region", "us-east-2"]);
  expect(() => loginArgs({ license: "pro" })).toThrow();
  expect(loginArgs({ license: "free" })).toEqual(["login", "--license", "free", "--use-device-flow"]);
});

// ── registry ─────────────────────────────────────────────────────────────────

const reg = (): Registry => ({
  version: 1, active: "me",
  accounts: {
    me: { tool: "kiro", home: homedir(), pinned: true, login: { license: "pro", credential: "kiro-me", signinOrigin: "https://login.example.com" } },
    svc: { tool: "kiro", home: "/tmp/apinj-test/svc/home", login: { license: "pro", credential: "kiro-svc", signinOrigin: "https://login.example.com" } },
  },
});

test("registry: save is 0600 and round-trips; bad shapes refused", () => {
  const p = join(mkdtempSync(join(tmpdir(), "apinj-acc-")), "accounts.json");
  save(reg(), p);
  expect(statSync(p).mode & 0o777).toBe(0o600);
  expect(load(p)).toEqual(reg());
  expect(JSON.parse(readFileSync(p, "utf8")).accounts.svc.home).toBe("/tmp/apinj-test/svc/home");
  expect(() => validate({ version: 2, accounts: {} })).toThrow(ConfigError);
  expect(() => validate({ version: 1, accounts: { "Bad Name": { tool: "kiro", home: "/x" } } })).toThrow(ConfigError);
  expect(() => validate({ version: 1, active: "nobody", accounts: {} })).toThrow(ConfigError);
});

test("pick: explicit name, then APINJ_ACCOUNT, then active", () => {
  const r = reg();
  expect(pick(r, "svc", {})[0]).toBe("svc");
  expect(pick(r, undefined, { APINJ_ACCOUNT: "svc" })[0]).toBe("svc");
  expect(pick(r, undefined, {})[0]).toBe("me");
  expect(() => pick(r, "ghost", {})).toThrow(ConfigError);
});

test("bare swap toggles between exactly two accounts", () => {
  expect(toggleTarget(reg())).toBe("svc");
  expect(toggleTarget({ ...reg(), active: "svc" })).toBe("me");
  const three = reg(); three.accounts.x = { tool: "kiro", home: "/tmp/x" };
  expect(() => toggleTarget(three)).toThrow(ConfigError);
});

test("bestOf: most credits left among logged-in accounts", () => {
  expect(bestOf([
    { name: "me", loggedIn: true, usage: { used: 7752, limit: 10000, left: 2248 } },
    { name: "svc", loggedIn: true, usage: { used: 100, limit: 10000, left: 9900 } },
    { name: "off", loggedIn: false, usage: null },
  ])).toBe("svc");
  expect(bestOf([{ name: "off", loggedIn: false, usage: null }])).toBeNull();
});

// ── the pinned account is never touched ─────────────────────────────────────

test("homeConflict: a non-pinned account may not use the real HOME or a pinned HOME", () => {
  const r = reg();
  expect(homeConflict(r, "svc")).toBeNull();
  r.accounts.svc!.home = homedir();
  expect(homeConflict(r, "svc")).toContain("real HOME");
  const r2 = reg(); r2.accounts.me!.home = "/tmp/apinj-test/me"; r2.accounts.svc!.home = "/tmp/apinj-test/me";
  expect(homeConflict(r2, "svc")).toContain("pinned account 'me'");
});

test("loginAccount refuses a pinned account before running anything", async () => {
  let ran = 0;
  const res = await loginAccount(reg(), "me", { log: () => {}, run: () => { ran++; return { status: 0, out: "" }; } });
  expect(res.ok).toBe(false);
  expect((res as any).reason).toContain("pinned_account");
  expect(ran).toBe(0);
});

// ── the page driver ──────────────────────────────────────────────────────────

const SIGNIN = "https://login.example.com", APPROVE = "https://d-0000000000.awsapps.com";

function fakePage(script: PageState[], over: Partial<DriverDeps> = {}) {
  let i = 0, t = 0;
  const calls: string[] = [];
  let done = false;
  const d: DriverDeps = {
    state: async () => script[Math.min(i, script.length - 1)]!,
    fill: async (f) => { calls.push(`fill:${f}`); i++; return { filled: true }; },
    totp: async () => { calls.push("totp"); i++; return { filled: true }; },
    click: async (text) => {
      calls.push(`click:${text}`);
      const s = script[Math.min(i, script.length - 1)]!;
      if (s.kind === "button" && s.button === text) { i++; if (text === "allow access") done = true; }
      return true;
    },
    sleep: async (ms) => { t += ms; },
    now: () => t,
    finished: () => done,
    ...over,
  };
  return { d, calls };
}

test("drive: username, password, approve, allow, in order, password typed once", async () => {
  const { d, calls } = fakePage([
    { origin: SIGNIN, kind: "username" },
    { origin: SIGNIN, kind: "password" },
    { origin: SIGNIN, kind: "button", button: "yes" },
    { origin: APPROVE, kind: "button", button: "confirm and continue" },
    { origin: APPROVE, kind: "button", button: "allow access" },
    { origin: APPROVE, kind: "approved" },
  ]);
  const r = await drive(d, { signinOrigin: SIGNIN, approveOrigins: [APPROVE], timeoutMs: 60_000, hasTotp: false });
  expect(r).toEqual({ ok: true });
  expect(calls.filter((c) => c.startsWith("fill"))).toEqual(["fill:username", "fill:password"]);
  expect(calls).toContain("click:confirm and continue");
  expect(calls).toContain("click:allow access");
});

test("drive: an account picker is answered with the expected user's tile, never another", async () => {
  const picked: string[] = [];
  let i = 0, t = 0, done = false;
  const script: PageState[] = [
    { origin: SIGNIN, kind: "picker" },
    { origin: SIGNIN, kind: "password", identity: "me@example.com" },
    { origin: APPROVE, kind: "button", button: "allow access" },
  ];
  const d: DriverDeps = {
    state: async () => script[Math.min(i, script.length - 1)]!,
    fill: async () => { i++; return { filled: true }; },
    totp: async () => ({ filled: true }),
    click: async (text) => { if (text === "allow access") { done = true; } return true; },
    pick: async (u) => { picked.push(u); i++; return "tile"; },
    sleep: async (ms) => { t += ms; }, now: () => t, finished: () => done,
  };
  const r = await drive(d, { signinOrigin: SIGNIN, approveOrigins: [APPROVE], timeoutMs: 60_000, hasTotp: false, expectUser: "Me@Example.com" });
  expect(r).toEqual({ ok: true });
  expect(picked).toEqual(["me@example.com"]);
});

test("drive: a picker with no expected user stops instead of guessing", async () => {
  const { d } = fakePage([{ origin: SIGNIN, kind: "picker" }], { pick: async () => "tile" });
  const r = await drive(d, { signinOrigin: SIGNIN, approveOrigins: [APPROVE], timeoutMs: 60_000, hasTotp: false });
  expect(r).toEqual({ ok: false, reason: "account_picker_needs_expected_user", origin: SIGNIN });
});

test("drive: a page signing in a different identity (shared browser session) stops before any fill", async () => {
  const { d, calls } = fakePage([{ origin: SIGNIN, kind: "passkey", identity: "svc@example.com" }]);
  const r = await drive(d, { signinOrigin: SIGNIN, approveOrigins: [APPROVE], timeoutMs: 60_000, hasTotp: true, expectUser: "me@example.com" });
  expect(r).toEqual({ ok: false, reason: "wrong_account_selected", origin: SIGNIN });
  expect(calls).toEqual([]);
});

test("pickExpr only clicks an exact data-test-id match or 'use another account'", () => {
  const e = pickExpr("Me@Example.com");
  expect(e).toContain('"me@example.com"');
  expect(e).toContain("===want");
  expect(e).toContain("use another account");
});

test("drive: a second password page stops instead of retrying (lockout guard)", async () => {
  let n = 0;
  const { d } = fakePage([{ origin: SIGNIN, kind: "password" }], {
    fill: async () => { n++; return { filled: true }; },
  });
  const r = await drive(d, { signinOrigin: SIGNIN, approveOrigins: [APPROVE], timeoutMs: 60_000, hasTotp: false });
  expect(r).toEqual({ ok: false, reason: "password_refused", origin: SIGNIN });
  expect(n).toBe(1);
});

test("drive: never fills or clicks on an origin it was not given", async () => {
  const { d, calls } = fakePage([{ origin: "https://evil.example", kind: "password" }]);
  const r = await drive(d, { signinOrigin: SIGNIN, approveOrigins: [APPROVE], timeoutMs: 20_000, hasTotp: false });
  expect(r.ok).toBe(false);
  expect(calls).toEqual([]);
});

test("drive: MFA code page without a stored seed reports mfa_code_required", async () => {
  const { d } = fakePage([{ origin: SIGNIN, kind: "otp" }]);
  const r = await drive(d, { signinOrigin: SIGNIN, approveOrigins: [APPROVE], timeoutMs: 60_000, hasTotp: false });
  expect(r).toEqual({ ok: false, reason: "mfa_code_required", origin: SIGNIN });
});

test("drive: a refused fill surfaces the injector's reason", async () => {
  const { d } = fakePage([{ origin: SIGNIN, kind: "username" }], { fill: async () => ({ filled: false, reason: "origin_mismatch" }) });
  const r = await drive(d, { signinOrigin: SIGNIN, approveOrigins: [APPROVE], timeoutMs: 60_000, hasTotp: false });
  expect(r).toEqual({ ok: false, reason: "username_origin_mismatch", origin: SIGNIN });
});

test("stateExpr reads presence and button text only, never .value of a text field", () => {
  const e = stateExpr(["next"]);
  // b.value is only read for input[type=submit] captions in the button loop.
  expect(e.match(/\.value/g)?.length).toBe(1);
  expect(e).toContain("b.innerText||b.value");
});

test("linkKeychains: account HOME gets Library/Keychains -> the real one; pinned and real HOME untouched", () => {
  const root = mkdtempSync(join(tmpdir(), "apinj-kc-"));
  const real = join(root, "real"), home = join(root, "svc", "home");
  expect(linkKeychains({ tool: "kiro", home }, real)).toBe("linked");
  expect(lstatSync(join(home, "Library", "Keychains")).isSymbolicLink()).toBe(true);
  expect(readlinkSync(join(home, "Library", "Keychains"))).toBe(join(real, "Library", "Keychains"));
  expect(linkKeychains({ tool: "kiro", home }, real)).toBe("present");
  expect(linkKeychains({ tool: "kiro", home: join(root, "p"), pinned: true }, real)).toBe("skipped");
  expect(linkKeychains({ tool: "kiro", home: real }, real)).toBe("skipped");
});

test("drive: a page it cannot read fails as page_unreadable and says why, instead of spinning", async () => {
  const logs: string[] = [];
  const { d } = fakePage([{ origin: SIGNIN, kind: "username" }], {
    state: async () => { throw new Error("no target with id T9"); }, log: (s) => logs.push(s),
  });
  const r = await drive(d, { signinOrigin: SIGNIN, approveOrigins: [APPROVE], timeoutMs: 600_000, hasTotp: false });
  expect(r).toEqual({ ok: false, reason: "page_unreadable", origin: undefined });
  expect(logs).toEqual(["cannot read the page: no target with id T9"]);
});

test("drive: an authenticator push is waited out (not stuck) and its number reported once", async () => {
  const logs: string[] = []; const pushes: (string | undefined)[] = [];
  let reads = 0;
  const { d } = fakePage([{ origin: SIGNIN, kind: "push", number: "99" }], {
    state: async () => (++reads > 40 ? { origin: APPROVE, kind: "button", button: "allow access" } : { origin: SIGNIN, kind: "push", number: "99" }),
    log: (s) => logs.push(s), onPush: (n) => pushes.push(n),
  });
  let done = false;
  d.click = async (t) => { if (t === "allow access") done = true; return true; };
  d.finished = () => done;
  const r = await drive(d, { signinOrigin: SIGNIN, approveOrigins: [APPROVE], timeoutMs: 600_000, hasTotp: false });
  expect(r).toEqual({ ok: true });
  expect(pushes).toEqual(["99"]);
  expect(logs.filter((l) => l.includes("authenticator"))).toEqual(["push sent to the account's authenticator app: enter 99", "waiting for approval in the account's authenticator app"]);
});

function seedPushPage(approveAfterReads = Infinity) {
  const calls: string[] = []; const logs: string[] = [];
  let stage = 0, done = false, t = 0, reads = 0;
  const d: DriverDeps = {
    state: async () => {
      if (stage === 0 && ++reads > approveAfterReads) stage = 2; // the person approved on their phone
      return [
        { origin: SIGNIN, kind: "push", number: "99" } as PageState,
        { origin: SIGNIN, kind: "otp" } as PageState,
        { origin: APPROVE, kind: "button", button: "allow access" } as PageState,
      ][stage]!;
    },
    fill: async () => ({ filled: true }),
    totp: async () => { calls.push("totp"); stage = 2; return { filled: true }; },
    click: async (x) => { calls.push(`click:${x}`); if (x === "use a verification code") stage = 1; if (x === "allow access") done = true; return true; },
    sleep: async (ms) => { t += ms; }, now: () => t, finished: () => done, log: (l) => logs.push(l),
  };
  return { d, calls, logs, elapsed: () => t };
}

test("drive: with a stored seed, a push page is waited on first, then swapped for a typed code", async () => {
  const { d, calls, logs, elapsed } = seedPushPage();
  const r = await drive(d, { signinOrigin: SIGNIN, approveOrigins: [APPROVE], timeoutMs: 600_000, hasTotp: true, pushWaitMs: 30_000 });
  expect(r).toEqual({ ok: true });
  expect(calls.slice(0, 2)).toEqual(["click:use a verification code", "totp"]);
  expect(elapsed()).toBeGreaterThanOrEqual(30_000); // never clicked away before the wait
  expect(logs).toContain("no approval after 30s: using the verification code instead");
});

test("drive: a push approved within the wait never touches the TOTP seed or the other-way links", async () => {
  const { d, calls } = seedPushPage(5);
  const r = await drive(d, { signinOrigin: SIGNIN, approveOrigins: [APPROVE], timeoutMs: 600_000, hasTotp: true, pushWaitMs: 30_000 });
  expect(r).toEqual({ ok: true });
  expect(calls).toEqual(["click:allow access"]);
});

test("drive: pushWaitMs 0 keeps the old behaviour (code at once)", async () => {
  const { d, calls, elapsed } = seedPushPage();
  const r = await drive(d, { signinOrigin: SIGNIN, approveOrigins: [APPROVE], timeoutMs: 600_000, hasTotp: true, pushWaitMs: 0 });
  expect(r).toEqual({ ok: true });
  expect(calls[0]).toBe("click:use a verification code");
  expect(elapsed()).toBeLessThan(10_000); // only the post-click sleeps, no 90s wait
});

test("pushWaitMs: APINJ_PUSH_WAIT_S parsed, bad values fall back to the default", () => {
  expect(pushWaitMs({})).toBe(PUSH_WAIT_MS);
  expect(pushWaitMs({ APINJ_PUSH_WAIT_S: "45" })).toBe(45_000);
  expect(pushWaitMs({ APINJ_PUSH_WAIT_S: "0" })).toBe(0);
  for (const bad of ["", "-1", "x", "1.5", "9999"]) expect(pushWaitMs({ APINJ_PUSH_WAIT_S: bad })).toBe(PUSH_WAIT_MS);
});

test("reportNumber: logs the number and runs APINJ_ON_NUMBER with it appended, no shell", () => {
  const logs: string[] = []; const ran: [string, string[]][] = [];
  reportNumber("47", (l) => logs.push(l), { APINJ_ON_NUMBER: "fleet auth number" }, (c, a) => ran.push([c, a]));
  expect(logs).toEqual(["number to match: 47"]);
  expect(ran).toEqual([["fleet", ["auth", "number", "47"]]]);
  reportNumber("47", () => {}, {}, (c, a) => ran.push([c, a]));
  reportNumber("4;rm", () => {}, { APINJ_ON_NUMBER: "x" }, (c, a) => ran.push([c, a]));
  expect(ran.length).toBe(1); // no hook set, or not a number: nothing runs
});

test("drive: a passkey page on an alt origin is walked to a verification code; nothing typed there", async () => {
  const ALT = "https://login.alt.example";
  const calls: string[] = [];
  let page = "passkey", done = false;
  const present: Record<string, string[]> = { passkey: ["sign in another way"], methods: ["use a verification code"] };
  const d: DriverDeps = {
    state: async () => page === "passkey" ? { origin: ALT, kind: "passkey" } as PageState
      : page === "methods" ? { origin: ALT, kind: "unknown" } as PageState
      : page === "otp" ? { origin: SIGNIN, kind: "otp" } as PageState
      : { origin: APPROVE, kind: "button", button: "allow access" } as PageState,
    fill: async (f) => { calls.push(`fill:${f}`); return { filled: true }; },
    totp: async () => { calls.push("totp"); page = "approve"; return { filled: true }; },
    click: async (t) => {
      if (t === "allow access") { done = true; calls.push(`click:${t}`); return true; }
      if (!(present[page] ?? []).includes(t)) return false;
      calls.push(`click:${t}`);
      page = t === "sign in another way" ? "methods" : "otp";
      return true;
    },
    sleep: async () => {}, now: () => 0, finished: () => done,
  };
  const r = await drive(d, { signinOrigin: SIGNIN, signinAltOrigins: [ALT], approveOrigins: [APPROVE], timeoutMs: 1, hasTotp: true });
  expect(r).toEqual({ ok: true });
  expect(calls).toEqual(["click:sign in another way", "click:use a verification code", "totp", "click:allow access"]);
});

test("drive: a passkey page without a seed stops as passkey_required", async () => {
  const { d, calls } = fakePage([{ origin: SIGNIN, kind: "passkey" }]);
  const r = await drive(d, { signinOrigin: SIGNIN, approveOrigins: [APPROVE], timeoutMs: 60_000, hasTotp: false });
  expect(r).toEqual({ ok: false, reason: "passkey_required", origin: SIGNIN });
  expect(calls).toEqual([]);
});

test("drive: parked on the approval origin's home page, the device URL is reopened", async () => {
  let reopened = 0, done = false;
  const d: DriverDeps = {
    state: async () => reopened ? { origin: APPROVE, kind: "button", button: "allow access" } as PageState : { origin: APPROVE, kind: "unknown" } as PageState,
    fill: async () => ({ filled: true }), totp: async () => ({ filled: true }),
    click: async (t) => { if (t === "allow access") done = true; return true; },
    reopenDevice: async () => { reopened++; },
    sleep: async () => {}, now: () => 0, finished: () => done,
  };
  const r = await drive(d, { signinOrigin: SIGNIN, approveOrigins: [APPROVE], timeoutMs: 1, hasTotp: false });
  expect(r).toEqual({ ok: true });
  expect(reopened).toBe(1);
});

// ── the passkey registration nudge (issue #5) ───────────────────────────────

const NUDGE = NUDGE_ORIGINS[0]!;

/** A page with a fixed label set: click() is true only for a label on the current page. */
function labeledPage(pages: { s: PageState; labels: string[]; on?: Record<string, number> }[]) {
  let i = 0, t = 0, done = false;
  const clicks: string[] = [], logs: string[] = [];
  const d: DriverDeps = {
    state: async () => pages[i]!.s,
    fill: async () => ({ filled: true }),
    totp: async () => ({ filled: true }),
    click: async (x) => {
      const p = pages[i]!;
      if (!p.labels.includes(x)) return false;
      clicks.push(x);
      if (p.on && x in p.on) { i = p.on[x]!; if (pages[i]!.s.kind === "approved") done = true; }
      return true;
    },
    reopenDevice: async () => { clicks.push("(reopen)"); },
    sleep: async (ms) => { t += ms; }, now: () => t, finished: () => done, log: (l) => logs.push(l),
  };
  return { d, clicks, logs };
}

test("drive: the passkey nudge is skipped by its skip link, never Next", async () => {
  const { d, clicks } = labeledPage([
    { s: { origin: NUDGE, kind: "nudge" }, labels: ["next", "other options", "skip for now"], on: { "skip for now": 1 } },
    { s: { origin: APPROVE, kind: "approved" }, labels: [] },
  ]);
  const r = await drive(d, { signinOrigin: SIGNIN, approveOrigins: [APPROVE], timeoutMs: 60_000, hasTotp: true });
  expect(r).toEqual({ ok: true });
  expect(clicks).toEqual(["skip for now"]);
});

test("drive: the nudge opens Other options once, then takes the skip it shows", async () => {
  const { d, clicks } = labeledPage([
    { s: { origin: NUDGE, kind: "nudge" }, labels: ["next", "other options"], on: { "other options": 1 } },
    { s: { origin: NUDGE, kind: "nudge" }, labels: ["next", "skip setup"], on: { "skip setup": 2 } },
    { s: { origin: APPROVE, kind: "approved" }, labels: [] },
  ]);
  const r = await drive(d, { signinOrigin: SIGNIN, approveOrigins: [APPROVE], timeoutMs: 60_000, hasTotp: true });
  expect(r).toEqual({ ok: true });
  expect(clicks).toEqual(["other options", "skip setup"]);
});

test("drive: a nudge with no skip reopens the device page once, then stops with its own reason", async () => {
  const { d, clicks, logs } = labeledPage([
    { s: { origin: NUDGE, kind: "nudge" }, labels: ["next", "other options"] },
  ]);
  const r = await drive(d, { signinOrigin: SIGNIN, approveOrigins: [APPROVE], timeoutMs: 60_000, hasTotp: true });
  expect(r).toEqual({ ok: false, reason: "passkey_nudge_no_skip", origin: NUDGE });
  expect(clicks).toEqual(["other options", "(reopen)"]);
  expect(clicks).not.toContain("next");
  expect(logs.some((l) => l.includes("never registering"))).toBe(true);
});

/** Runs stateExpr against a page with no elements: only origin, path and body text. */
function classify(origin: string, pathname: string, text: string): PageState {
  const document = { body: { innerText: text }, querySelectorAll: () => [] };
  return new Function("document", "location", `return ${stateExpr(["next", "sign in", "yes"])}`)(document, { origin, pathname });
}

test("stateExpr: 'Let's keep your account secure' (/SAS/ProcessAuth) is a nudge, not a Next button page", () => {
  const s = classify(SIGNIN, "/common/SAS/ProcessAuth", "Let\u2019s keep your account secure\nWe'll help you set up another way to verify it's you.\nNext\nNot now");
  expect(s.kind).toBe("nudge");
  expect(classify(NUDGE, "/register", "").kind).toBe("nudge");
  expect(classify(SIGNIN, "/common/login", "Enter code").kind).toBe("unknown");
});

test("drive: on ProcessAuth the driver clicks 'Not now', never 'Next', and goes on to the portal", async () => {
  const { d, clicks } = labeledPage([
    { s: { origin: SIGNIN, kind: "nudge" }, labels: ["next", "not now"], on: { "not now": 1 } },
    { s: { origin: APPROVE, kind: "approved" }, labels: [] },
  ]);
  const r = await drive(d, { signinOrigin: SIGNIN, approveOrigins: [APPROVE], timeoutMs: 60_000, hasTotp: true });
  expect(r).toEqual({ ok: true });
  expect(clicks).toEqual(["not now"]);
});

test("drive: landing on mysignins /register anyway goes back to the start page once and registers nothing", async () => {
  const { d, clicks, logs } = labeledPage([
    { s: { origin: NUDGE, kind: "nudge" }, labels: [] },
  ]);
  let reopened = 0;
  d.reopenDevice = async () => { reopened++; clicks.push("(start)"); };
  const r = await drive(d, { signinOrigin: SIGNIN, approveOrigins: [APPROVE], timeoutMs: 60_000, hasTotp: true });
  expect(reopened).toBe(1);
  expect(clicks).toEqual(["(start)"]);
  expect(r).toEqual({ ok: false, reason: "passkey_nudge_no_skip", origin: NUDGE });
  expect(logs.some((l) => l.includes("back to the start page, never registering"))).toBe(true);
});

test("drive: a push page walked straight to the code is still reported (pushSent)", async () => {
  const pushes: (string | undefined)[] = [];
  const { d } = labeledPage([
    { s: { origin: SIGNIN, kind: "push", number: "42" }, labels: ["use a verification code"], on: { "use a verification code": 1 } },
    { s: { origin: SIGNIN, kind: "otp" }, labels: ["verify"], on: { verify: 2 } },
    { s: { origin: APPROVE, kind: "approved" }, labels: [] },
  ]);
  d.onPush = (n) => pushes.push(n);
  const r = await drive(d, { signinOrigin: SIGNIN, approveOrigins: [APPROVE], timeoutMs: 60_000, hasTotp: true, pushWaitMs: 0 });
  expect(pushes).toEqual(["42"]);
  expect(r).toEqual({ ok: true });
});

test("drive: before the password, another way is asked once and a code picked (no push page)", async () => {
  const pushes: string[] = [];
  const { d, clicks } = labeledPage([
    { s: { origin: SIGNIN, kind: "password" }, labels: ["sign in another way", "sign in"], on: { "sign in another way": 1 } },
    { s: { origin: SIGNIN, kind: "unknown" }, labels: ["use a verification code", "use your password"], on: { "use a verification code": 2 } },
    { s: { origin: SIGNIN, kind: "otp" }, labels: ["verify"], on: { verify: 3 } },
    { s: { origin: APPROVE, kind: "approved" }, labels: [] },
  ]);
  d.onPush = () => pushes.push("x");
  await drive(d, { signinOrigin: SIGNIN, approveOrigins: [APPROVE], timeoutMs: 60_000, hasTotp: true });
  expect(clicks.slice(0, 2)).toEqual(["sign in another way", "use a verification code"]);
  expect(pushes).toEqual([]);
});

test("drive: without another way on the password page, the password is typed as before", async () => {
  const { d, clicks } = labeledPage([
    { s: { origin: SIGNIN, kind: "password" }, labels: ["sign in"], on: { "sign in": 1 } },
    { s: { origin: APPROVE, kind: "approved" }, labels: [] },
  ]);
  let filled = 0; const f = d.fill; d.fill = async (x) => { filled++; return f(x); };
  await drive(d, { signinOrigin: SIGNIN, approveOrigins: [APPROVE], timeoutMs: 60_000, hasTotp: true });
  expect(filled).toBe(1);
  expect(clicks).toEqual(["sign in"]);
});

test("stateExpr: the nudge is classified by origin and path, and by its heading", () => {
  const e = stateExpr(["next"]);
  expect(e).toContain("mysignins.microsoft.com");
  expect(e).toContain("sign in faster with your face, fingerprint,? or pin");
  expect(e).toContain("kind='nudge'");
});

test("drive: with describe, each IdP page kind is logged once with its ways out", async () => {
  const { d, logs } = labeledPage([
    { s: { origin: SIGNIN, kind: "password" }, labels: ["sign in"], on: { "sign in": 1 } },
    { s: { origin: APPROVE, kind: "approved" }, labels: [] },
  ]);
  let n = 0; d.describe = async () => { n++; return '{"links":["Forgot my password"]}'; };
  await drive(d, { signinOrigin: SIGNIN, approveOrigins: [APPROVE], timeoutMs: 60_000, hasTotp: true });
  expect(n).toBe(1);
  expect(logs).toContain(`page password on ${SIGNIN}: {"links":["Forgot my password"]}`);
});

// ── two HOMEs holding one login (a swap made by another tool) ───────────────

/** Runs the real CLI with a fake kiro-cli that answers from files in the HOME it runs under. */
function sameLoginFixture() {
  const { spawnSync } = require("node:child_process") as typeof import("node:child_process");
  const { mkdirSync, writeFileSync, chmodSync } = require("node:fs") as typeof import("node:fs");
  const dir = mkdtempSync(join(tmpdir(), "apinj-same-login-"));
  const bin = join(dir, "kiro-cli");
  writeFileSync(bin, `#!/bin/sh\ncase "$1" in\n  whoami) cat "$HOME/who.txt" ;;\n  chat) cat "$HOME/usage.txt" ;;\nesac\n`);
  chmodSync(bin, 0o755);
  const homes: Record<string, string> = {};
  const who = (email: string) =>
    `Logged in with IAM Identity Center (https://example.awsapps.com/start)\nEmail: ${email}\n\nProfile:\nfake-profile\narn:aws:codewhisperer:us-east-1:000000000000:profile/FAKE\n`;
  const usageTxt = (used: number) => `Estimated Usage | resets on 2027-01-01 | KIRO POWER\nCredits (${used} of 10000 covered in plan)\n`;
  for (const [name, email, used] of [["me", "svc@example.com", 1841], ["svc", "svc@example.com", 1841], ["other", "other@example.com", 9000]] as const) {
    const h = join(dir, name);
    mkdirSync(join(h, "Library"), { recursive: true });
    writeFileSync(join(h, "who.txt"), who(email));
    writeFileSync(join(h, "usage.txt"), usageTxt(used));
    homes[name] = h;
  }
  const cfg = join(dir, "accounts.json");
  // "me" is pinned; another tool has swapped svc's login into its HOME
  save({ version: 1, active: "me", accounts: {
    me: { tool: "kiro", home: homes.me!, pinned: true },
    svc: { tool: "kiro", home: homes.svc! },
    other: { tool: "kiro", home: homes.other! },
  } }, cfg);
  const run = (...args: string[]) => {
    const r = spawnSync("bun", [join(import.meta.dir, "..", "src", "accounts", "cli.ts"), ...args], {
      encoding: "utf8",
      env: { ...process.env, APINJ_ACCOUNTS_CONFIG: cfg, APINJ_ACCOUNTS_DATA: join(dir, "data"), APINJ_KIRO_CLI: bin, APINJ_ACCOUNT: "" },
    });
    return { code: r.status, out: r.stdout, err: r.stderr };
  };
  return { run, cfg };
}

test("usage: two HOMEs holding the same login are one account, flagged and counted once", () => {
  const { run } = sameLoginFixture();
  const r = run("usage", "--json");
  expect(r.code).toBe(0);
  const j = JSON.parse(r.out) as { accounts: { name: string; email?: string; sameAs?: string; usage: unknown }[]; best: string | null };
  const me = j.accounts.find((a) => a.name === "me")!;
  const svc = j.accounts.find((a) => a.name === "svc")!;
  expect(me.email).toBe("svc@example.com");
  expect(me.sameAs).toBe("svc"); // the pinned HOME is the one flagged, the account's own HOME keeps the name
  expect(svc.sameAs).toBeUndefined();
  expect(me.usage).toBeNull(); // not counted a second time
  const text = run("usage");
  expect(text.out).toMatch(/me\s+same login as svc/);
  expect(text.out.match(/8159\.00 left/g)?.length).toBe(1);
});

test("best and swap --best never pick a HOME that holds another account's login", () => {
  const { run, cfg } = sameLoginFixture();
  // make the duplicated login the one with the most credits left
  expect(run("best").code).toBe(0);
  expect(load(cfg).active).toBe("svc");
});

test("ls: names the account whose login a HOME holds", () => {
  const { run } = sameLoginFixture();
  const r = run("ls");
  expect(r.code).toBe(0);
  expect(r.out).toMatch(/me\s+logged in as svc@example\.com \(same login as svc\)/);
  const j = JSON.parse(run("ls", "--json").out) as { name: string; sameAs?: string }[];
  expect(j.find((x) => x.name === "me")!.sameAs).toBe("svc");
});

test("bestOf: skips rows marked as the same login as another", () => {
  expect(bestOf([
    { name: "me", loggedIn: true, usage: { used: 0, limit: 10000, left: 10000 }, sameAs: "svc" },
    { name: "svc", loggedIn: true, usage: { used: 100, limit: 10000, left: 9900 } },
  ])).toBe("svc");
});

// ── Entra's passkey bridge page (/bridge/fido): Back, the picker again, then the password ─────────

test("stateExpr: the fido bridge page, the fido get page and 'Choose a way to sign in' each get their own kind", () => {
  expect(classify(SIGNIN, "/organizations/bridge/fido", "").kind).toBe("bridge");
  expect(classify(SIGNIN, "/organizations/bridge/fido", "Face, fingerprint, PIN or security key").kind).toBe("bridge");
  expect(classify(SIGNIN, "/common/fido/get", "").kind).toBe("passkey");
  expect(classify(SIGNIN, "/common/login", "Choose a way to sign in\nFace, fingerprint, PIN or security key\nUse my password").kind).toBe("credpicker");
});

test("clickExpr also reaches input[type=button] (the bridge page's Back is one)", () => {
  expect(clickExpr("back")).toContain("input[type=button]");
});

/** Entra after the picker: the bridge page (Back works on the `backAfter`-th click), the picker, fido/get, the method list, password, code. */
function bridgeFlow(o: { backAfter?: number; bridgeAgain?: boolean } = {}) {
  let page = "picker", t = 0, done = false, backs = 0, bridges = 0;
  const clicks: string[] = [], picks: string[] = [], fills: string[] = [], logs: string[] = [];
  const kinds: Record<string, PageState> = {
    picker: { origin: SIGNIN, kind: "picker" }, bridge: { origin: SIGNIN, kind: "bridge" },
    fidoget: { origin: SIGNIN, kind: "passkey" }, methods: { origin: SIGNIN, kind: "credpicker" },
    password: { origin: SIGNIN, kind: "password" }, otp: { origin: SIGNIN, kind: "otp" }, approved: { origin: APPROVE, kind: "approved" },
  };
  const labels: Record<string, string[]> = {
    bridge: ["back"], fidoget: ["sign in another way", "cancel"],
    methods: ["face, fingerprint, pin or security key", "use an app", "use my password"],
    password: ["sign in another way", "sign in"], otp: ["verify"],
  };
  const d: DriverDeps = {
    state: async () => kinds[page]!,
    fill: async (f) => { fills.push(f); if (f === "password") page = "otp"; return { filled: true }; },
    totp: async () => { fills.push("totp"); page = "approved"; done = true; return { filled: true }; },
    click: async (x) => {
      if (!(labels[page] ?? []).includes(x)) return false;
      clicks.push(`${page}:${x}`);
      if (page === "bridge" && x === "back" && ++backs >= (o.backAfter ?? 2)) { backs = 0; page = "picker"; }
      else if (page === "fidoget" && x === "sign in another way") page = "methods";
      else if (page === "methods" && x === "use my password") page = "password";
      return true;
    },
    pick: async (u) => { picks.push(u); page = bridges === 0 || o.bridgeAgain ? (bridges++, "bridge") : "fidoget"; return "tile"; },
    sleep: async (ms) => { t += ms; }, now: () => t, finished: () => done, log: (l) => logs.push(l),
  };
  return { d, clicks, picks, fills, logs };
}

test("drive: the fido bridge page is left by Back (retried), the same account picked again, then Use my password", async () => {
  const { d, clicks, picks, fills } = bridgeFlow();
  const r = await drive(d, { signinOrigin: SIGNIN, approveOrigins: [APPROVE], timeoutMs: 60_000, hasTotp: true, expectUser: "me@example.com" });
  expect(r).toEqual({ ok: true });
  expect(picks).toEqual(["me@example.com", "me@example.com"]);
  expect(clicks).toEqual(["bridge:back", "bridge:back", "fidoget:sign in another way", "methods:use my password", "otp:verify"]);
  expect(fills).toEqual(["password", "totp"]);
  // Never a passkey, an app push or a security-info change on the way.
  expect(clicks.some((c) => /face|use an app|cancel/.test(c))).toBe(false);
});

test("drive: a bridge page whose Back never works stops after a bounded number of tries", async () => {
  const { d, clicks } = bridgeFlow({ backAfter: Infinity });
  const r = await drive(d, { signinOrigin: SIGNIN, approveOrigins: [APPROVE], timeoutMs: 600_000, hasTotp: true, expectUser: "me@example.com" });
  expect(r).toEqual({ ok: false, reason: "passkey_bridge_no_back", origin: SIGNIN });
  expect(clicks.length).toBe(MAX_BRIDGE_BACKS);
});

test("drive: picker -> bridge -> Back -> picker -> bridge again cannot cycle forever", async () => {
  const { d, picks } = bridgeFlow({ bridgeAgain: true });
  const r = await drive(d, { signinOrigin: SIGNIN, approveOrigins: [APPROVE], timeoutMs: 600_000, hasTotp: true, expectUser: "me@example.com" });
  expect(r).toEqual({ ok: false, reason: "passkey_bridge_loop", origin: SIGNIN });
  expect(picks.length).toBeLessThanOrEqual(MAX_BRIDGE_VISITS + 1);
});

test("drive: an account picker that keeps coming back stops as account_picker_loop", async () => {
  let t = 0, picks = 0;
  const d: DriverDeps = {
    state: async () => ({ origin: SIGNIN, kind: "picker" }), fill: async () => ({ filled: true }), totp: async () => ({ filled: true }),
    click: async () => false, pick: async () => { picks++; return "tile"; },
    sleep: async (ms) => { t += ms; }, now: () => t, finished: () => false,
  };
  const r = await drive(d, { signinOrigin: SIGNIN, approveOrigins: [APPROVE], timeoutMs: 600_000, hasTotp: true, expectUser: "me@example.com" });
  expect(r).toEqual({ ok: false, reason: "account_picker_loop", origin: SIGNIN });
  expect(picks).toBe(MAX_PICKS);
});
