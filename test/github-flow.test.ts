import { expect, test } from "bun:test";
import { TotpPacer, authenticate, mintToken, signIn, type FlowDeps, type TokenRequest } from "../src/github/flow.ts";
import type { GhKind, GhState } from "../src/github/pages.ts";

// The github state machine over scripted page states (no browser). The DOM
// side (STATE_EXPR on real markup, the identity guard on a real form) is in
// github-pages.dom.test.ts.

const O = "https://github.test";
const st = (kind: GhKind, login = "", extra: Partial<GhState> = {}): GhState => ({ origin: O, path: `/${kind}`, login, kind, ...extra });

interface Rig { d: FlowDeps; calls: string[]; numbers: string[]; t: { now: number } }

/** `pages` advances one step per action (fill/totp/click/navigate), never on a poll. */
function rig(pages: GhState[], o: { hasSeed?: boolean; onNav?: (url: string, r: Rig) => void; evaluate?: (e: string) => unknown } = {}): Rig {
  let i = 0;
  const t = { now: 1_000_000_000_000 };
  const calls: string[] = [], numbers: string[] = [];
  const step = () => { i = Math.min(i + 1, pages.length - 1); };
  const r = {} as Rig;
  r.d = {
    origin: O,
    state: async () => pages[i]!,
    navigate: async (u) => { calls.push(`nav ${u.replace(O, "")}`); o.onNav?.(u, r); },
    fill: async (f) => { calls.push(`fill ${f}`); if (f === "password") step(); return { filled: true }; },
    totp: async () => { calls.push("totp"); step(); return { filled: true }; },
    click: async (x) => { calls.push(`click ${x}`); step(); return true; },
    evaluate: async <T>(e: string) => (o.evaluate ? o.evaluate(e) : e.includes("missing") ? [] : e.includes("a[href]") ? [] : "preset") as T,
    readToken: async () => "ghp_S3NT1NELunitTokenXXXXXXXXXXXXXXXXXXXXXX",
    onNumber: (n) => numbers.push(n),
    hasSeed: o.hasSeed ?? true,
    sleep: async (ms) => { t.now += ms; },
    now: () => t.now,
    log: () => {},
  };
  r.calls = calls; r.numbers = numbers; r.t = t;
  return r;
}

test("sign-in with a stored seed: password once, one TOTP, done when signed in", async () => {
  // fill password and the Sign in click each advance one page.
  const r = rig([st("login"), st("otp"), st("otp"), st("other", "sblattj")]);
  const res = await signIn(r.d, "sblattj", r.t.now + 60_000, new TotpPacer(r.d));
  expect(res).toEqual({ ok: true });
  expect(r.calls).toEqual(["nav /login", "fill username", "fill password", "click sign in", "totp"]);
});

test("sign-in without a seed: an authenticator page is swapped for GitHub Mobile and the number reported once", async () => {
  const pages = [st("login"), st("otp"), st("mobile", "", { number: "37" }), st("other", "sblattj")];
  let i = 0, polls = 0;
  const r = rig(pages, { hasSeed: false });
  r.d.state = async () => { if (i === 2 && ++polls > 8) i = 3; return pages[i]!; }; // the phone approves after a few polls
  r.d.fill = async (f) => { r.calls.push(`fill ${f}`); if (f === "password") i = 1; return { filled: true }; };
  r.d.click = async (x) => { r.calls.push(`click ${x}`); return true; };
  r.d.navigate = async (u) => { r.calls.push(`nav ${u.replace(O, "")}`); if (u.endsWith("/mobile")) i = 2; };
  const res = await signIn(r.d, "sblattj", r.t.now + 60_000, new TotpPacer(r.d));
  expect(res).toEqual({ ok: true });
  expect(r.calls).toEqual(["nav /login", "fill username", "fill password", "click sign in", "nav /sessions/two-factor/mobile"]);
  expect(r.numbers).toEqual(["37"]);
});

test("a seed present and a Mobile page shown: switch to the authenticator page", async () => {
  const pages = [st("login"), st("mobile", "", { number: "11" }), st("otp"), st("other", "sblattj")];
  let i = 0;
  const r = rig(pages);
  r.d.state = async () => pages[i]!;
  r.d.fill = async (f) => { r.calls.push(`fill ${f}`); if (f === "password") i = 1; return { filled: true }; };
  r.d.navigate = async (u) => { r.calls.push(`nav ${u.replace(O, "")}`); if (u.endsWith("/app")) i = 2; };
  r.d.totp = async () => { r.calls.push("totp"); i = 3; return { filled: true }; };
  r.d.click = async (x) => { r.calls.push(`click ${x}`); return true; };
  const res = await signIn(r.d, "sblattj", r.t.now + 60_000, new TotpPacer(r.d));
  expect(res).toEqual({ ok: true });
  expect(r.calls).toContain("nav /sessions/two-factor/app");
  expect(r.numbers).toEqual([]);
});

test("a signed-in page for another login stops the sign-in", async () => {
  const r = rig([st("login"), st("other", "someone-else")]);
  const res = await signIn(r.d, "sblattj", r.t.now + 60_000, new TotpPacer(r.d));
  expect(res).toEqual({ ok: false, reason: "wrong_identity" });
});

test("the password is typed at most once: a second login page is a refusal, not a retry", async () => {
  const r = rig([st("login")]);
  const res = await signIn(r.d, "sblattj", r.t.now + 120_000, new TotpPacer(r.d));
  expect(res).toEqual({ ok: false, reason: "password_refused" });
  expect(r.calls.filter((c) => c === "fill password")).toHaveLength(1);
});

test("no seed and no Mobile: refused with a fixed reason", async () => {
  const r = rig([st("otp")], { hasSeed: false });
  r.d.navigate = async (u) => { r.calls.push(`nav ${u.replace(O, "")}`); };
  const res = await authenticate(r.d, "sblattj", r.t.now + 60_000, new TotpPacer(r.d), () => false);
  expect(res).toEqual({ ok: false, reason: "no_supported_second_factor" });
});

test("TOTP pacing: a second code in the same 30 s window waits for the next window", async () => {
  const t = { now: 30_000 * 1000 + 5_000 };
  const p = new TotpPacer({ now: () => t.now, sleep: async (ms) => { t.now += ms; } });
  await p.ready(); p.used();
  const before = t.now;
  await p.ready();
  expect(Math.floor(t.now / 30_000)).toBe(Math.floor(before / 30_000) + 1);
});

test("deadline: a page that never moves ends in a timeout or stuck reason, never a hang", async () => {
  const r = rig([st("mobile", "", { number: "5" })], { hasSeed: false });
  const res = await authenticate(r.d, "sblattj", r.t.now + 30_000, new TotpPacer(r.d), () => false);
  expect(res.ok).toBe(false);
});

const REQ: TokenRequest = { kind: "classic", name: "n", scopes: ["repo"], expiresDays: 7, repoAccess: "none" };

test("mint: a sudo password prompt after Generate is answered, then the token is read", async () => {
  const pages = [
    { ...st("other", "sblattj"), path: "/settings/tokens" },
    st("token_new_classic", "sblattj"),
    st("token_new_classic", "sblattj"), // guard read
    st("sudo_password", "sblattj"),
    st("token_shown", "sblattj"),
  ];
  let i = 0;
  const r = rig(pages);
  r.d.state = async () => pages[i]!;
  r.d.navigate = async (u) => { r.calls.push(`nav ${u.replace(O, "")}`); if (u.endsWith("/new")) i = 1; };
  r.d.click = async (x) => { r.calls.push(`click ${x}`); if (x === "generate token") i = 3; if (x === "confirm") i = 4; return true; };
  r.d.fill = async (f) => { r.calls.push(`fill ${f}`); return { filled: true }; };
  const res = await mintToken(r.d, "sblattj", REQ, r.t.now + 60_000, new TotpPacer(r.d));
  expect(res.ok).toBe(true);
  expect(r.calls).toEqual(["nav /settings/tokens", "nav /settings/tokens/new", "click generate token", "fill password", "click confirm"]);
});

test("mint: GitHub's flash error is reported with any token-shaped text masked", async () => {
  const pages = [{ ...st("other", "sblattj"), path: "/settings/tokens" }, st("token_new_classic", "sblattj"), st("other", "sblattj", { error: "Note has already been taken" })];
  let i = 0;
  const r = rig(pages);
  r.d.state = async () => pages[i]!;
  r.d.navigate = async (u) => { if (u.endsWith("/new")) i = 1; };
  r.d.click = async () => { i = 2; return true; };
  const res = await mintToken(r.d, "sblattj", REQ, r.t.now + 60_000, new TotpPacer(r.d));
  expect(res).toEqual({ ok: false, reason: "github_refused: Note has already been taken" });
});

test("mint: two tokens with the same name are refused (never guess which to regenerate)", async () => {
  const r = rig([{ ...st("other", "sblattj"), path: "/settings/tokens" }], {
    evaluate: () => [{ name: "n", href: "/settings/tokens/1" }, { name: "n", href: "/settings/tokens/2" }],
  });
  const res = await mintToken(r.d, "sblattj", REQ, r.t.now + 60_000, new TotpPacer(r.d));
  expect(res).toEqual({ ok: false, reason: "several_tokens_with_that_name" });
});

test("mint: an unknown classic scope is refused before any click", async () => {
  const pages = [{ ...st("other", "sblattj"), path: "/settings/tokens" }, st("token_new_classic", "sblattj")];
  let i = 0;
  const r = rig(pages, { evaluate: (e) => (e.includes("a[href]") ? [] : e.includes("missing") ? ["no_such_scope"] : e.includes("value===") ? true : "preset") });
  r.d.state = async () => pages[i]!;
  r.d.navigate = async (u) => { if (u.endsWith("/new")) i = 1; };
  const res = await mintToken(r.d, "sblattj", REQ, r.t.now + 60_000, new TotpPacer(r.d));
  expect(res).toEqual({ ok: false, reason: "unknown_scopes:no_such_scope" });
  expect(r.calls.some((c) => c.startsWith("click"))).toBe(false);
});
