import { afterEach, beforeEach, expect, spyOn, test } from "bun:test";
import { existsSync, lstatSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { scrubbedEnv, writeToken, type SinkDeps, type SinkResult } from "../src/github/sink.ts";

const SENTINEL = "ghp_SENTINELtoken0000000000000000000000";
const GH = "/opt/homebrew/bin/gh";
const HAVE_GH = existsSync(GH);
const WHO = { host: "github.com", login: "apinj-test-user" };

const dirs: string[] = [];
const tmp = () => { const d = mkdtempSync(join(tmpdir(), "apinj-sink-")); dirs.push(d); return d; };

// Leak watch: every observable surface for the sentinel.
const argvSeen: string[][] = [];
const reasons: (string | undefined)[] = [];
const logged: string[] = [];
let spies: { mockRestore(): void }[] = [];
beforeEach(() => {
  argvSeen.length = 0; reasons.length = 0; logged.length = 0;
  const cap = (...a: unknown[]) => { logged.push(a.map(String).join(" ")); };
  spies = [
    spyOn(console, "log").mockImplementation(cap),
    spyOn(console, "error").mockImplementation(cap),
    spyOn(console, "warn").mockImplementation(cap),
    spyOn(process.stderr, "write").mockImplementation(((s: unknown) => { logged.push(String(s)); return true; }) as never),
  ];
});
afterEach(() => {
  for (const s of spies) s.mockRestore();
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
  expect(JSON.stringify(argvSeen)).not.toContain(SENTINEL);
  expect(JSON.stringify(reasons)).not.toContain(SENTINEL);
  expect(logged.join("\n")).not.toContain(SENTINEL);
});

const w = async (spec: Parameters<typeof writeToken>[2], deps?: SinkDeps, who = WHO): Promise<SinkResult> => {
  const r = await writeToken(SENTINEL, who, spec, deps);
  reasons.push(r.reason);
  return r;
};

type RunFn = NonNullable<SinkDeps["run"]>;
type Call = { bin: string; args: string[]; input?: string; env: NodeJS.ProcessEnv };

// ── file ────────────────────────────────────────────────────────────────────

test("file sink writes token+newline at mode 0600 and overwrites", async () => {
  const p = join(tmp(), "tok");
  expect(await w({ kind: "file", path: p })).toEqual({ ok: true });
  expect(readFileSync(p, "utf8")).toBe(SENTINEL + "\n");
  expect(statSync(p).mode & 0o777).toBe(0o600);
  writeFileSync(p, "old");
  expect((await w({ kind: "file", path: p })).ok).toBe(true);
  expect(readFileSync(p, "utf8")).toBe(SENTINEL + "\n");
  expect(statSync(p).mode & 0o777).toBe(0o600);
});

test("file sink refuses a symlink target and a missing parent", async () => {
  const d = tmp();
  const real = join(d, "real"); writeFileSync(real, "keep");
  const link = join(d, "link"); symlinkSync(real, link);
  expect((await w({ kind: "file", path: link })).ok).toBe(false);
  expect(readFileSync(real, "utf8")).toBe("keep");
  expect(lstatSync(link).isSymbolicLink()).toBe(true);
  expect((await w({ kind: "file", path: join(d, "nodir", "tok") })).ok).toBe(false);
});

// ── keychain ────────────────────────────────────────────────────────────────

test("keychain sink passes service/account/value/label and update", async () => {
  const calls: unknown[] = [];
  const r = await w({ kind: "keychain", service: "svc", account: "acct" }, { keychainWrite: (i, o) => { calls.push([i, o]); } });
  expect(r).toEqual({ ok: true });
  expect(calls).toEqual([[{ service: "svc", account: "acct", value: SENTINEL, label: "svc" }, { update: true }]]);
});

test("keychain sink throw gives fixed reason", async () => {
  const r = await w({ kind: "keychain", service: "s", account: "a" }, { keychainWrite: () => { throw new Error("boom " + SENTINEL); } });
  expect(r).toEqual({ ok: false, reason: "keychain write failed" });
});

// ── scrubbedEnv ─────────────────────────────────────────────────────────────

test("scrubbedEnv removes the four token vars and keeps the rest", () => {
  const out = scrubbedEnv({ GH_TOKEN: "a", GITHUB_TOKEN: "b", GH_ENTERPRISE_TOKEN: "c", GITHUB_ENTERPRISE_TOKEN: "d", GH_CONFIG_DIR: "/x", PATH: "/bin" });
  expect(out).toEqual({ GH_CONFIG_DIR: "/x", PATH: "/bin" });
});

// ── real gh sandbox ─────────────────────────────────────────────────────────

const INSECURE_YML = `github.com:
    git_protocol: https
    users:
        dummy-active:
            oauth_token: gho_DUMMYACTIVE000
    oauth_token: gho_DUMMYACTIVE000
    user: dummy-active
`;
const ghReal = (dir: string, args: string[]) =>
  spawnSync(GH, args, { env: { ...scrubbedEnv(process.env), GH_CONFIG_DIR: dir }, encoding: "utf8" });

test.skipIf(!HAVE_GH)("real gh: non-active user is written without touching the active user", async () => {
  const dir = tmp();
  writeFileSync(join(dir, "hosts.yml"), INSECURE_YML, { mode: 0o600 });
  const r = await w({ kind: "gh" }, { env: { ...process.env, GH_TOKEN: "ambient", GH_CONFIG_DIR: dir } });
  expect(r).toEqual({ ok: true });
  expect(ghReal(dir, ["auth", "token", "--hostname", "github.com", "--user", "apinj-test-user"]).stdout.trim()).toBe(SENTINEL);
  expect(ghReal(dir, ["auth", "token", "--hostname", "github.com"]).stdout.trim()).toBe("gho_DUMMYACTIVE000");
  expect(existsSync(join(dir, "hosts.yml.apinj-bak"))).toBe(true);
  expect(readFileSync(join(dir, "hosts.yml.apinj-bak"), "utf8")).toBe(INSECURE_YML);
  expect(statSync(join(dir, "hosts.yml")).mode & 0o777).toBe(0o600);
  const doc = Bun.YAML.parse(readFileSync(join(dir, "hosts.yml"), "utf8")) as any;
  expect(doc["github.com"].user).toBe("dummy-active");
  expect(Object.keys(doc["github.com"].users).sort()).toEqual(["apinj-test-user", "dummy-active"]);
});

// ── fake gh: active user (path b) ───────────────────────────────────────────

function fakeGh(opts: { active: string; tokenOut: string; activeAfter?: string }) {
  const calls: Call[] = [];
  let statusN = 0;
  const run: RunFn = (bin, args, o) => {
    calls.push({ bin, args, input: o.input, env: o.env });
    argvSeen.push(args);
    if (args[1] === "status") {
      statusN++;
      const act = statusN === 1 ? opts.active : (opts.activeAfter ?? opts.active);
      return { status: 0, stdout: JSON.stringify({ hosts: { "github.com": [{ login: act, active: true }] } }), stderr: "" };
    }
    if (args[1] === "token") return { status: 0, stdout: opts.tokenOut + "\n", stderr: "" };
    return { status: 0, stdout: "", stderr: "" };
  };
  return { run, calls };
}

test("gh active user: login with token on stdin only, no switch", async () => {
  const f = fakeGh({ active: WHO.login, tokenOut: SENTINEL });
  const r = await w({ kind: "gh" }, { run: f.run, ghBin: "/fake/gh", env: { GH_TOKEN: "ambient", PATH: "/bin" } });
  expect(r).toEqual({ ok: true });
  const login = f.calls.find((c) => c.args[1] === "login")!;
  expect(login.args).toEqual(["auth", "login", "--hostname", "github.com", "--git-protocol", "https", "--with-token"]);
  expect(login.input).toContain(SENTINEL);
  expect(f.calls.some((c) => c.args[1] === "switch")).toBe(false);
  expect(f.calls.every((c) => c.bin === "/fake/gh" && c.env.GH_TOKEN === undefined)).toBe(true);
});

test("gh active user: token mismatch after write fails verification", async () => {
  const f = fakeGh({ active: WHO.login, tokenOut: "something-else" });
  expect(await w({ kind: "gh" }, { run: f.run })).toEqual({ ok: false, reason: "gh sink verification failed" });
});

test("gh active user: active login changing after write fails verification", async () => {
  const f = fakeGh({ active: WHO.login, tokenOut: SENTINEL, activeAfter: "someone-else" });
  expect(await w({ kind: "gh" }, { run: f.run })).toEqual({ ok: false, reason: "gh sink verification failed" });
});

test("gh status unreadable gives fixed reason", async () => {
  const run: RunFn = () => ({ status: 1, stdout: "not json", stderr: SENTINEL });
  expect(await w({ kind: "gh" }, { run })).toEqual({ ok: false, reason: "gh status unreadable" });
});

// ── keyring storage (path c) ────────────────────────────────────────────────

const KEYRING_YML = `github.com:
    git_protocol: https
    users:
        other-user:
        sblattj:
    user: sblattj
`;

test("gh keyring storage: non-active user goes to keychain, hosts.yml lists it, active unchanged", async () => {
  const dir = tmp();
  writeFileSync(join(dir, "hosts.yml"), KEYRING_YML, { mode: 0o600 });
  const kcalls: any[] = [];
  const f = fakeGh({ active: "sblattj", tokenOut: SENTINEL });
  const r = await w({ kind: "gh" }, {
    run: f.run, env: { GH_CONFIG_DIR: dir },
    keychainWrite: (i, o) => { kcalls.push([i, o]); },
  });
  expect(r).toEqual({ ok: true });
  expect(kcalls.length).toBe(1);
  expect(kcalls[0][0].service).toBe("gh:github.com");
  expect(kcalls[0][0].account).toBe("apinj-test-user");
  expect(kcalls[0][0].value).toBe("go-keyring-base64:" + Buffer.from(SENTINEL).toString("base64"));
  expect(kcalls[0][1]).toEqual({ update: true });
  const doc = Bun.YAML.parse(readFileSync(join(dir, "hosts.yml"), "utf8")) as any;
  expect(doc["github.com"].user).toBe("sblattj");
  expect(doc["github.com"].oauth_token).toBeUndefined();
  expect(Object.keys(doc["github.com"].users).sort()).toEqual(["apinj-test-user", "other-user", "sblattj"]);
  expect(readFileSync(join(dir, "hosts.yml"), "utf8")).not.toContain(SENTINEL);
  expect(f.calls.some((c) => c.args[1] === "login" || c.args[1] === "switch")).toBe(false);
  expect(existsSync(join(dir, "hosts.yml.apinj-bak"))).toBe(true);
});

test("gh keyring storage: already-listed user leaves hosts.yml untouched", async () => {
  const dir = tmp();
  writeFileSync(join(dir, "hosts.yml"), KEYRING_YML, { mode: 0o600 });
  const f = fakeGh({ active: "sblattj", tokenOut: SENTINEL });
  const r = await w({ kind: "gh" }, { run: f.run, env: { GH_CONFIG_DIR: dir }, keychainWrite: () => {} }, { host: "github.com", login: "other-user" });
  expect(r.ok).toBe(true);
  expect(readFileSync(join(dir, "hosts.yml"), "utf8")).toBe(KEYRING_YML);
  expect(existsSync(join(dir, "hosts.yml.apinj-bak"))).toBe(false);
});

test("gh non-active: missing host entry gives shape reason and writes nothing", async () => {
  const dir = tmp();
  writeFileSync(join(dir, "hosts.yml"), "example.com:\n    user: x\n");
  const f = fakeGh({ active: "x", tokenOut: SENTINEL });
  const r = await w({ kind: "gh" }, { run: f.run, env: { GH_CONFIG_DIR: dir }, keychainWrite: () => { throw new Error("must not be called"); } });
  expect(r).toEqual({ ok: false, reason: "gh config shape unexpected; not written" });
  expect(readFileSync(join(dir, "hosts.yml"), "utf8")).toBe("example.com:\n    user: x\n");
});
