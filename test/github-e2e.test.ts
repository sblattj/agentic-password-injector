import { afterAll, beforeAll, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { DOM_AVAILABLE } from "./dom-harness.ts";
import { totpCode } from "../src/totp.ts";

// End to end: the REAL `apinj-github mint` bin (src/github/cli.ts) in a real
// headless browser against a FAKE github.com (web + API on 127.0.0.1) with a
// FAKE `security` first on PATH. Proves: sign-in with a TOTP seed, sign-in with
// a GitHub Mobile number, the token lands in a 0600 file sink, a wrong identity
// after the mint revokes the token and writes no sink, and no secret leaks.

const ROOT = resolve(import.meta.dir, "..");
const FAKE_DIR = join(import.meta.dir, "fixtures", "fake-github");

const PASSWORD = "S3NT1NEL-e2e-pass-0001";
const SEED = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
const NUMBER = "73";
const LOGIN = "e2e-user";
// The gated fills refuse an IP-literal domain (src/tools.ts isValidDomain wants an alphabetic TLD), so the
// fake web origin is a *.localhost name; Chromium resolves it to loopback. The fake API stays on 127.0.0.1.
const WEB_HOST = "e2e.localhost";

type Mode = "totp" | "mobile";
interface Site {
  origin: string; api: string; token: string;
  revokes: string[]; // tokens carried by POST /credentials/revoke
  stop: () => void;
}

const rand = (n: number) => Array.from(crypto.getRandomValues(new Uint8Array(n)), (b) => "abcdefghijklmnopqrstuvwxyz0123456789"[b % 36]).join("");
const page = (login: string, body: string, head = "") =>
  `<!doctype html><html><head><meta name="user-login" content="${login}">${head}<title>t</title></head><body>${body}</body></html>`;

function classicForm(): string {
  const scopes = ["repo", "public_repo", "read:org", "workflow", "gist"].map((s) =>
    `<label><input type=checkbox name="oauth_access[scopes][]" value="${s}"> ${s}</label>`).join("");
  return page(LOGIN, `<form method=post action="/settings/tokens">
    <input id=oauth_access_description name="oauth_access[description]">
    <ul>${["7", "30", "60", "90"].map((d) => `<li class="js-new-default-token-expiration-item"><button type=button onclick="document.getElementById('exp').value='${d}'">${d} days (Dec 06, 2026)</button></li>`).join("")}
      <li class="js-new-default-token-expiration-item"><button type=button>Custom</button></li></ul>
    <input type=hidden id=exp name=exp value=30>
    <input type=date id=oauth_access_custom_expires_at name="oauth_access[custom_expires_at]">
    ${scopes}
    <button type=submit style="display:block;width:200px;height:40px">Generate token</button></form>`);
}

const utc = (ms: number) => new Date(ms).toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC");

function startSite(mode: Mode, numberFile: string, apiLogin: string): Site {
  const token = "ghp_S3NT1NEL" + rand(28);
  const minted = new Map<string, { days: number; scopes: string[] }>();
  const site = { token, revokes: [] as string[] } as Site;
  const cookie = (req: Request, k: string) => (req.headers.get("cookie") ?? "").split(/;\s*/).map((c) => c.split("=")).find((c) => c[0] === k)?.[1];
  const html = (b: string, extra: Record<string, string> = {}) => new Response(b, { headers: { "content-type": "text/html", ...extra } });
  const go = (to: string, setCookie?: string) => new Response(null, { status: 303, headers: { location: to, ...(setCookie ? { "set-cookie": setCookie } : {}) } });
  const server = Bun.serve({
    port: 0, hostname: "127.0.0.1",
    async fetch(req) {
      const u = new URL(req.url);
      const p = u.pathname;
      // ---- API ----
      if (p === "/api/credentials/revoke" && req.method === "POST") {
        const body = (await req.json().catch(() => ({}))) as { credentials?: string[] };
        for (const t of body.credentials ?? []) { site.revokes.push(t); minted.delete(t); }
        return new Response("{}", { status: 202, headers: { "content-type": "application/json" } });
      }
      if (p === "/api/user") {
        const t = (req.headers.get("authorization") ?? "").replace(/^Bearer /, "");
        const m = minted.get(t);
        if (!m) return new Response("{}", { status: 401, headers: { "content-type": "application/json" } });
        return new Response(JSON.stringify({ login: apiLogin }), { headers: {
          "content-type": "application/json",
          "github-authentication-token-expiration": utc(Date.now() + m.days * 86_400_000),
          "x-oauth-scopes": m.scopes.join(", "),
        } });
      }
      // ---- web ----
      const signed = cookie(req, "signed") === "1";
      if (p === "/login") {
        if (signed) return go("/");
        return html(page("", `<form method=post action="/session"><input id=login_field name=login><input type=password name=password><button type=submit style="display:block;width:200px;height:40px">Sign in</button></form>`));
      }
      if (p === "/session" && req.method === "POST") {
        const f = await req.formData();
        if (f.get("login") !== LOGIN || f.get("password") !== PASSWORD) return html(page("", "<p>bad credentials</p>"));
        return go(`/sessions/two-factor/${mode === "totp" ? "app" : "mobile"}`, "half=1; Path=/");
      }
      if (p === "/sessions/two-factor/app") {
        if (cookie(req, "half") !== "1") return go("/login");
        if (req.method === "POST") {
          const f = await req.formData();
          const now = Math.floor(Date.now() / 1000);
          const ok = [-30, 0, 30].some((d) => totpCode(SEED, now + d) === f.get("app_otp"));
          return ok ? go("/", "signed=1; Path=/") : html(page("", "<p>bad code</p>"));
        }
        return html(page("", `<form method=post action="/sessions/two-factor/app"><input autocomplete="one-time-code" name=app_otp><button type=submit style="display:block;width:200px;height:40px">Verify</button></form>`));
      }
      if (p === "/sessions/two-factor/mobile") {
        if (cookie(req, "half") !== "1") return go("/login");
        // Approved only once the APINJ_ON_NUMBER script has recorded the number the page showed.
        const seen = existsSync(numberFile) ? readFileSync(numberFile, "utf8").split("\n").map((s) => s.trim()) : [];
        if (seen.includes(NUMBER)) return go("/", "signed=1; Path=/");
        return html(page("", `<p>Open GitHub Mobile on your phone and enter this number</p><h2>${NUMBER}</h2>`, `<meta http-equiv=refresh content=1>`));
      }
      if (!signed) return go("/login");
      if (p === "/settings/tokens" && req.method === "POST") {
        const f = await req.formData();
        const days = Number(f.get("exp"));
        minted.set(token, { days, scopes: f.getAll("oauth_access[scopes][]").map(String) });
        return html(page(LOGIN, `<p>Make sure to copy your personal access token now.</p><code id="new-oauth-token">${token}</code>`));
      }
      if (p === "/settings/tokens") return html(page(LOGIN, "<p>No tokens</p>"));
      if (p === "/settings/tokens/new") return html(classicForm());
      return html(page(LOGIN, "<p>home</p>"));
    },
  });
  site.origin = `http://${WEB_HOST}:${server.port}`;
  site.api = `http://127.0.0.1:${server.port}/api`;
  site.stop = () => server.stop(true);
  return site;
}

let tmp = "";
beforeAll(() => {
  tmp = mkdtempSync(join(tmpdir(), "apinj-e2e-"));
  chmodSync(join(FAKE_DIR, "security"), 0o755);
  chmodSync(join(FAKE_DIR, "record-number.sh"), 0o755);
});
afterAll(() => { if (tmp) rmSync(tmp, { recursive: true, force: true }); });

interface Run { code: number; stdout: string; stderr: string; secLog: string; numbers: string; sink: string; json: Record<string, unknown>; site: Site }

async function mint(mode: Mode, apiLogin = LOGIN): Promise<Run> {
  const dir = mkdtempSync(join(tmp, "run-"));
  const numberFile = join(dir, "numbers");
  const secLog = join(dir, "security.log");
  const sink = join(dir, "tok");
  const site = startSite(mode, numberFile, apiLogin);
  try {
    const env: Record<string, string> = {};
    for (const [k, v] of Object.entries(process.env)) if (v !== undefined) env[k] = v;
    delete env.GH_TOKEN; delete env.GITHUB_TOKEN; delete env.GH_ENTERPRISE_TOKEN; delete env.GITHUB_ENTERPRISE_TOKEN;
    Object.assign(env, {
      PATH: `${FAKE_DIR}:${process.env.PATH ?? ""}`,
      APINJ_GITHUB_ORIGIN: site.origin, APINJ_GITHUB_API: site.api,
      APINJ_ON_NUMBER: join(FAKE_DIR, "record-number.sh"), APINJ_NUMBER_FILE: numberFile,
      FLEET_AUTH_STEP_SECS: "120",
      APINJ_FAKE_SEC_LOG: secLog, APINJ_FAKE_ORIGIN: site.origin, APINJ_FAKE_PASSWORD: PASSWORD,
      APINJ_FAKE_SEED: SEED, APINJ_FAKE_HAS_TOTP: mode === "totp" ? "1" : "0",
    });
    delete env.FLEET_AUTH_STEP_ACTION; delete env.APINJ_CONFIRM;
    const proc = Bun.spawn([process.execPath, "src/github/cli.ts", "mint", "--host", WEB_HOST, "--account", LOGIN, "--name", "e2e-tok", "--kind", "classic",
      "--scopes", "repo,gist", "--expires-days", "7", "--sink", `file:${sink}`], { cwd: ROOT, env, stdin: "ignore", stdout: "pipe", stderr: "pipe" });
    const timer = setTimeout(() => proc.kill(), 150_000);
    const [stdout, stderr, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
    clearTimeout(timer);
    const last = stdout.split("\n").filter((l) => l.trim()).pop() ?? "";
    let json: Record<string, unknown> = {};
    try { json = JSON.parse(last); } catch { /* asserted by callers */ }
    return {
      code, stdout, stderr, json, site, sink,
      secLog: existsSync(secLog) ? readFileSync(secLog, "utf8") : "",
      numbers: existsSync(numberFile) ? readFileSync(numberFile, "utf8") : "",
    };
  } finally { site.stop(); }
}

function expectNoLeak(r: Run) {
  const now = Math.floor(Date.now() / 1000);
  const codes = [-30, 0, 30].map((d) => totpCode(SEED, now + d));
  const hay = { stdout: r.stdout, stderr: r.stderr, secLog: r.secLog };
  for (const [where, text] of Object.entries(hay)) {
    for (const [what, needle] of [["password", PASSWORD], ["seed", SEED], ["token", r.site.token], ["ghp_", "ghp_"], ["github_pat_", "github_pat_"]] as const) {
      expect({ where, what, leaked: text.includes(needle) }).toEqual({ where, what, leaked: false });
    }
    for (const c of codes) expect({ where, what: "totp code", leaked: new RegExp(`\\b${c}\\b`).test(text) }).toEqual({ where, what: "totp code", leaked: false });
  }
}

/** The fake `security` was really the one the bin ran: it logged the lookups the bin makes. */
function expectFakeSecurityUsed(r: Run) {
  expect(r.secLog).toContain("dump-keychain");
  expect(r.secLog).toContain("find-generic-password -s apinj-totp:github-e2e-user");
  expect(r.secLog).toContain("find-generic-password -s apinj:github-e2e-user -g");
  expect(r.secLog).toContain("find-generic-password -s apinj:github-e2e-user -w");
}

function expectMinted(r: Run) {
  expect({ code: r.code, stderrTail: r.code === 0 ? "" : r.stdout.slice(-300) + r.stderr.slice(-1500) }).toEqual({ code: 0, stderrTail: "" });
  expect(r.json.ok).toBe(true);
  expect(r.json.login).toBe(LOGIN);
  expect(r.json.name).toBe("e2e-tok");
  expect(r.json.scopes).toBe("repo,gist");
  const exp = Date.parse(String(r.json.expires));
  expect(Math.abs(exp - (Date.now() + 7 * 86_400_000))).toBeLessThan(86_400_000);
  expect(existsSync(r.sink)).toBe(true);
  expect(statSync(r.sink).mode & 0o777).toBe(0o600);
  expect(readFileSync(r.sink, "utf8")).toBe(r.site.token + "\n"); // sink.ts:84 appends one newline
  expect(r.site.revokes).toEqual([]);
  expectFakeSecurityUsed(r);
}

test.skipIf(!DOM_AVAILABLE)("mint: sign in with a TOTP code from the saved seed, token lands in a 0600 file", async () => {
  const r = await mint("totp");
  expectMinted(r);
  expect(r.stderr).toContain("one-time code typed from the stored seed");
  expect(r.numbers).toBe("");
  expectNoLeak(r);
}, 170_000);

test.skipIf(!DOM_AVAILABLE)("mint: sign in with a GitHub Mobile number when there is no seed, token lands in a 0600 file", async () => {
  const r = await mint("mobile");
  expectMinted(r);
  expect(r.secLog).not.toContain("apinj-totp:github-e2e-user -w");
  expect(r.numbers.trim()).toBe(NUMBER);
  expect(r.stderr).toContain(`number to match: ${NUMBER}`);
  expectNoLeak(r);
}, 170_000);

test.skipIf(!DOM_AVAILABLE)("mint: a token whose API login is someone else is revoked once and never written to the sink", async () => {
  const r = await mint("totp", "someone-else");
  expect(r.code).toBe(1);
  expect(r.json.ok).toBe(false);
  expect(String(r.json.reason)).toContain("wrong_identity");
  expect(r.site.revokes).toEqual([r.site.token]);
  expect(existsSync(r.sink)).toBe(false);
  expectFakeSecurityUsed(r);
  expectNoLeak(r);
}, 170_000);
