import { expect, test } from "bun:test";
import { acceptToken, deadlineMs, emit, parseArgs, pickCredential, type Args } from "../src/github/cli.ts";
import { enroll, parseSeed, type EnrollIo, type Tty } from "../src/github/enroll.ts";
import type { TokenUser } from "../src/github/api.ts";

const TOKEN = "ghp_S3NT1NELcliTokenXXXXXXXXXXXXXXXXXXXXXXXX";

test("parseArgs takes the fleet-kit argv as is", () => {
  const a = parseArgs(["mint", "--host", "github.com", "--account", "sblattj", "--name", "fleet-github.com-sblattj", "--kind", "classic",
    "--scopes", "repo,read:org,workflow,gist", "--expires-days", "30"]);
  expect(typeof a).toBe("object");
  const x = a as Args;
  expect(x).toMatchObject({ action: "mint", host: "github.com", account: "sblattj", name: "fleet-github.com-sblattj", kind: "classic", scopes: ["repo", "read:org", "workflow", "gist"], expiresDays: 30, sink: { kind: "gh" } });
});

test("parseArgs refuses what it cannot honour", () => {
  expect(parseArgs(["mint", "--account", "x", "--expires-days", "0"])).toMatch(/expires-days/);
  expect(parseArgs(["mint", "--account", "x", "--kind", "fine-grained", "--scopes", "repo"])).toMatch(/fine-grained/);
  expect(parseArgs(["mint", "--account", "x", "--sink", "s3:bucket"])).toMatch(/--sink/);
  expect(parseArgs(["mint", "--account", "x", "--token", TOKEN])).toMatch(/unknown option/);
  expect(parseArgs(["mint", "--account", "bad login!"])).toMatch(/--account/);
});

test("emit never prints a token-shaped value, even if one reaches it", () => {
  const writes: string[] = [];
  const orig = process.stdout.write.bind(process.stdout);
  (process.stdout as any).write = (s: string) => { writes.push(s); return true; };
  try { emit({ ok: true, reason: `oops ${TOKEN}` }); } finally { (process.stdout as any).write = orig; }
  expect(writes.join("")).not.toContain(TOKEN);
  expect(writes.join("")).not.toMatch(/ghp_/);
});

test("pickCredential: exactly one entry for that username, else a clear refusal", () => {
  const list = () => [{ name: "github-sblattj", username: "sblattj" }, { name: "github-other", username: "other" }];
  expect(pickCredential("github.com", "SBlattJ", undefined, list)).toBe("github-sblattj");
  expect(pickCredential("github.com", "nobody", undefined, list)).toEqual({ error: expect.stringContaining("enroll") });
  expect(pickCredential("github.com", "sblattj", undefined, () => [...list(), { name: "dup", username: "sblattj" }])).toEqual({ error: expect.stringContaining("--credential") });
  expect(pickCredential("github.com", "sblattj", "explicit", list)).toBe("explicit");
});

test("deadline follows FLEET_AUTH_STEP_SECS with a margin", () => {
  expect(deadlineMs({ FLEET_AUTH_STEP_SECS: "600" } as any, 0)).toBe(580_000);
  expect(deadlineMs({} as any, 0)).toBe(580_000);
  expect(deadlineMs({ FLEET_AUTH_STEP_SECS: "10" } as any, 0)).toBe(30_000);
});

// acceptToken: the checks after a mint. Anything wrong revokes ONLY the new token.
const NOW = Date.parse("2026-11-29T12:00:00Z");
const args = (o: Partial<Args> = {}): Args => ({ ...(parseArgs(["mint", "--account", "sblattj", "--name", "t", "--scopes", "repo,gist", "--expires-days", "7", "--sink", "file:/tmp/x"]) as Args), ...o });
function io(user: TokenUser, sinkOk = true) {
  const seen = { revoked: [] as string[], sunk: [] as string[] };
  return {
    seen,
    io: {
      getUser: async () => user,
      revoke: async (t: string) => { seen.revoked.push(t); return true; },
      sink: async (t: string) => { seen.sunk.push(t); return sinkOk ? { ok: true } : { ok: false, reason: "file write failed" }; },
      now: () => NOW,
    } as any,
  };
}
const exp7 = "2026-12-06 12:00:00 UTC";

test("accept: right login, expiry, scopes and sink: ok with metadata only, nothing revoked", async () => {
  const { seen, io: i } = io({ status: 200, login: "sblattj", expires: exp7, scopes: "gist,repo" });
  const out = await acceptToken(TOKEN, args(), "sblattj", {}, i);
  expect(out).toEqual({ ok: true, login: "sblattj", expires: "2026-12-06T12:00:00Z", name: "t", scopes: "gist,repo" });
  expect(seen.revoked).toEqual([]);
  expect(seen.sunk).toEqual([TOKEN]);
  expect(JSON.stringify(out)).not.toContain(TOKEN);
});

test("accept: GET /user says another login: the new token is revoked and never sunk", async () => {
  const { seen, io: i } = io({ status: 200, login: "someone-else", expires: exp7, scopes: "repo,gist" });
  const out = await acceptToken(TOKEN, args(), "sblattj", {}, i);
  expect(out).toMatchObject({ ok: false, reason: "wrong_identity_after_mint" });
  expect(seen.revoked).toEqual([TOKEN]);
  expect(seen.sunk).toEqual([]);
});

test("accept: expiry not what was asked (e.g. never expires): revoked", async () => {
  const { seen, io: i } = io({ status: 200, login: "sblattj", scopes: "repo,gist" });
  expect(await acceptToken(TOKEN, args(), "sblattj", {}, i)).toMatchObject({ ok: false, reason: "expiry_not_as_requested" });
  expect(seen.revoked).toEqual([TOKEN]);
});

test("accept: a requested scope missing: revoked", async () => {
  const { seen, io: i } = io({ status: 200, login: "sblattj", expires: exp7, scopes: "repo" });
  expect(await acceptToken(TOKEN, args(), "sblattj", {}, i)).toMatchObject({ ok: false, reason: "scopes_missing:gist" });
  expect(seen.revoked).toEqual([TOKEN]);
});

test("accept: the sink fails: revoked, fixed reason", async () => {
  const { seen, io: i } = io({ status: 200, login: "sblattj", expires: exp7, scopes: "repo,gist" }, false);
  expect(await acceptToken(TOKEN, args(), "sblattj", {}, i)).toMatchObject({ ok: false, reason: "sink_failed: file write failed" });
  expect(seen.revoked).toEqual([TOKEN]);
});

// enroll: hidden prompts only; values go to the store and nowhere else.
const PW = "S3NT1NEL-enroll-pass";
const SEED = "JBSWY3DP EHPK3PXP JBSW Y3DP";
function tty(answers: string[]) {
  const said: string[] = [];
  const hiddenPrompts: string[] = [];
  const t: Tty = {
    say: (s) => said.push(s),
    hidden: (p) => { hiddenPrompts.push(p); return answers.shift() ?? ""; },
    line: (p) => { said.push(p); return answers.shift() ?? ""; },
    close: () => {},
  };
  return { t, said, hiddenPrompts };
}
function store(existing: { account: string | null } | null = null) {
  const saved: Record<string, string> = {};
  const io: EnrollIo = {
    existing: () => existing,
    hasTotp: () => false,
    storePassword: (c) => { saved.password = c.password; saved.username = c.username; saved.origin = c.origin; },
    storeSeed: (_n, s) => { saved.seed = s; },
    code: () => "246810",
  };
  return { io, saved };
}

test("enroll: password twice and the setup key at hidden prompts; stored, never echoed", () => {
  const { t, said, hiddenPrompts } = tty([PW, PW, SEED, "n"]);
  const { io, saved } = store();
  const summary = enroll({ account: "sblattj", name: "github-sblattj", origin: "https://github.com" }, t, io);
  expect(saved).toEqual({ password: PW, username: "sblattj", origin: "https://github.com", seed: "JBSWY3DPEHPK3PXPJBSWY3DP" });
  expect(hiddenPrompts).toHaveLength(3);
  const visible = said.join("") + summary;
  for (const s of [PW, "JBSWY3DP", "246810"]) expect(visible).not.toContain(s);
});

test("enroll: passwords that differ save nothing", () => {
  const { t } = tty([PW, PW + "x"]);
  const { io, saved } = store();
  expect(() => enroll({ account: "sblattj", name: "g", origin: "https://github.com" }, t, io)).toThrow("differ");
  expect(saved).toEqual({});
});

test("enroll: an existing entry keeps its password; a different username is refused", () => {
  const a = tty([SEED, "n"]); const s = store({ account: "sblattj" });
  expect(enroll({ account: "sblattj", name: "g", origin: "o" }, a.t, s.io)).toContain("password kept");
  expect(s.saved.password).toBeUndefined();
  const b = tty([]); const s2 = store({ account: "other" });
  expect(() => enroll({ account: "sblattj", name: "g", origin: "o" }, b.t, s2.io)).toThrow("different username");
});

test("enroll: showing the current code is opt-in", () => {
  const { t, said } = tty([PW, PW, SEED, "y"]);
  enroll({ account: "sblattj", name: "g", origin: "o" }, t, store().io);
  expect(said.join("")).toContain("246810");
});

test("parseSeed: GitHub's spaced setup key, an otpauth link, and refusals", () => {
  expect(parseSeed("jbsw y3dp ehpk 3pxp")).toBe("JBSWY3DPEHPK3PXP");
  expect(parseSeed("otpauth://totp/GitHub:sblattj?secret=JBSWY3DPEHPK3PXP&issuer=GitHub")).toBe("JBSWY3DPEHPK3PXP");
  expect(parseSeed("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=8")).toBeNull();
  expect(parseSeed("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP")).toBeNull();
  expect(parseSeed("123456")).toBeNull();
  expect(parseSeed("")).toBeNull();
});
