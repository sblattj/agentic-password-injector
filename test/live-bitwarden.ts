// test/live-bitwarden.ts — NOT part of `bun test`. Issue #22.
//
// Drives the REAL Bitwarden backend (a real `bw serve` child, the real unlock
// from the Keychain entry) and the REAL `login`, `fill_credential` and
// `fill_totp` paths against a throwaway headless browser. Use it ONLY with an
// agent account that holds dummy logins, e.g. one for https://example.com and a
// TOTP one for https://example.net (the domains below).
//
// The pages are served by CDP request interception at the real https origins,
// so the origin gate runs unchanged. It never touches 9222.
//
// It prints booleans and the dummy usernames only: never a password, a seed, a
// code or the master password. Equality is checked in-process.
//
//   APINJ_BW_APPDATA_DIR=/abs/agent/appdata bun run test/live-bitwarden.ts
//
// Optional: APINJ_BW_PASSWORD_ENTRY (default bitwarden-agent), APINJ_LIVE_BROWSER,
// APINJ_LIVE_LOGIN_DOMAIN (default example.com), APINJ_LIVE_TOTP_DOMAIN (default example.net).
// Exit code 0 only when every check passes; one labelled line per check.
import { mkdtempSync, readdirSync, existsSync, rmSync } from "node:fs";
import { tmpdir, homedir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";

const LOGIN_DOMAIN = process.env.APINJ_LIVE_LOGIN_DOMAIN ?? "example.com";
const TOTP_DOMAIN = process.env.APINJ_LIVE_TOTP_DOMAIN ?? "example.net";

function findBrowser(): string {
  if (process.env.APINJ_LIVE_BROWSER) return process.env.APINJ_LIVE_BROWSER;
  const cache = join(homedir(), "Library/Caches/ms-playwright");
  for (const d of existsSync(cache) ? readdirSync(cache).sort().reverse() : []) {
    if (!d.startsWith("chromium_headless_shell-")) continue;
    for (const arch of ["chrome-headless-shell-mac-arm64", "chrome-headless-shell-mac-x64", "chrome-headless-shell-linux64"]) {
      const p = join(cache, d, arch, "chrome-headless-shell");
      if (existsSync(p)) return p;
    }
  }
  throw new Error("no headless browser: set APINJ_LIVE_BROWSER or install a Playwright chromium headless shell");
}

const LOGIN_PAGE = `<!doctype html><meta charset="utf-8"><title>Sign in</title><form>
<label for="username">Username</label><input id="username" name="username" autocomplete="username">
<label for="password">Password</label><input id="password" type="password" autocomplete="current-password">
<button type="button">Sign in</button></form>`;
const OTP_PAGE = `<!doctype html><meta charset="utf-8"><title>Code</title><form>
<label for="otp">Authentication code</label><input id="otp" name="otp" autocomplete="one-time-code" inputmode="numeric">
<button type="button">Verify</button></form>`;

const cdpPort = 20000 + Math.floor(Math.random() * 20000);
const profile = mkdtempSync(join(tmpdir(), "apinj-live-bw-"));
const browser = Bun.spawn([
  findBrowser(), "--headless=new", `--remote-debugging-port=${cdpPort}`, `--user-data-dir=${profile}`,
  "--use-mock-keychain", "--password-store=basic", "--no-first-run", "--no-default-browser-check", "about:blank",
], { stdout: "ignore", stderr: "ignore" });
const BASE = `http://127.0.0.1:${cdpPort}`;
process.env.CDP_BASE = BASE;
for (let i = 0; i < 100; i++) { try { await fetch(`${BASE}/json/version`); break; } catch { await Bun.sleep(100); } }

const { login, fillCredential, fillTotp, listCredentials, REAL_DEPS } = await import("../src/tools.ts");
const { withConn } = await import("../src/cdp.ts");
const { BitwardenVault, bitwardenLookupWith, readBwConfig, realBwIo } = await import("../src/vault/bitwarden.ts");
const { resolveCredentialWith } = await import("../src/vault/index.ts");
const { totpCode } = await import("../src/totp.ts");

const cfg = readBwConfig();
const io = realBwIo(cfg);
const vault = new BitwardenVault(io, { syncEveryMs: 0 });

const cleanup = () => {
  try { io.kill(); } catch {}
  try { browser.kill(); } catch {}
  try { rmSync(profile, { recursive: true, force: true }); } catch {}
};
process.on("exit", cleanup);

const results: [string, boolean, string][] = [];
const check = (name: string, pass: boolean, detail = "") => results.push([name, pass, detail]);
const sha = (s: string) => createHash("sha256").update(s).digest("hex");

/** Is the vault locked right now? Asks the same `bw serve` the backend uses. */
async function isLocked(): Promise<boolean> {
  const req = await io.server();
  if (!req) return false;
  const st = await req("GET", "/status");
  let status = "";
  try { status = JSON.parse(st.text)?.data?.template?.status ?? ""; } catch {}
  const list = await req("GET", "/list/object/items");
  return status === "locked" && list.status === 400;
}

// What the backend handed the tools layer, recorded as hashes / in-process only.
let secretHash = "";
let seedSeen: string | null = null;
const resolveCredential = (domain: string, opts: { name?: string }) =>
  resolveCredentialWith({ bitwarden: async (d, o) => {
    const c = await bitwardenLookupWith(vault, d, o);
    if (!c) return null;
    return {
      ...c,
      getSecret: async () => { const s = await c.getSecret(); secretHash = sha(s); return s; },
      ...(c.getTotpSeed ? { getTotpSeed: async () => { const s = await c.getTotpSeed!(); seedSeen = s; return s; } } : {}),
    };
  }, keychain: async () => null }, domain, opts, ["bitwarden"]);

const deps = { ...REAL_DEPS, resolveCredential, confirmInjection: async () => true, siblingHosts: undefined, log: () => {} } as any;

/** A tab whose https://<domain>/ requests are answered with `html` by CDP interception (kept open for the tab's life). */
async function openFixtureTab(domain: string, html: string) {
  const ver: any = await (await fetch(`${BASE}/json/version`)).json();
  const id: string = await withConn(ver.webSocketDebuggerUrl, async (send: any) => (await send("Target.createTarget", { url: "about:blank" })).targetId);
  const list: any[] = await (await fetch(`${BASE}/json/list`)).json();
  const wsUrl: string = list.find((t) => t.id === id)!.webSocketDebuggerUrl;
  const ws = new WebSocket(wsUrl);
  await new Promise<void>((ok, err) => { ws.onopen = () => ok(); ws.onerror = () => err(new Error("ws")); });
  let n = 0;
  const pending = new Map<number, (v: any) => void>();
  const send = (method: string, params: object = {}) => new Promise<any>((ok) => { const i = ++n; pending.set(i, ok); ws.send(JSON.stringify({ id: i, method, params })); });
  ws.onmessage = (ev) => {
    const m = JSON.parse(String(ev.data));
    if (m.id && pending.has(m.id)) { pending.get(m.id)!(m.result); pending.delete(m.id); return; }
    if (m.method === "Fetch.requestPaused") {
      const u = new URL(m.params.request.url);
      const body = u.hostname === domain && !u.pathname.endsWith(".ico") ? html : "";
      void send("Fetch.fulfillRequest", { requestId: m.params.requestId, responseCode: body ? 200 : 404, responseHeaders: [{ name: "content-type", value: "text/html" }], body: Buffer.from(body).toString("base64") });
    }
  };
  await send("Fetch.enable", { patterns: [{ urlPattern: `https://${domain}/*` }] });
  await send("Page.enable");
  await send("Page.navigate", { url: `https://${domain}/login` });
  await Bun.sleep(800);
  const evalv = async (expr: string) => (await send("Runtime.evaluate", { expression: expr, returnByValue: true })).result.value;
  return { id, evalv, close: async () => { ws.close(); await fetch(`${BASE}/json/close/${id}`); } };
}

try {
  check("master password entry readable (value not shown)", (await io.masterPassword()).length > 0);
  check("vault locked before anything runs", await isLocked());

  // 1. list: metadata only, vault locked after.
  {
    const out = await listCredentials({ domain: LOGIN_DOMAIN }, deps);
    const c = out.credentials[0];
    check(`list_credentials ${LOGIN_DOMAIN}: one bitwarden login with an https origin`,
      out.credentials.length === 1 && c?.backend === "bitwarden" && c.origin === `https://${LOGIN_DOMAIN}`,
      `user=${c?.username} origin=${c?.origin} has_totp=${c?.has_totp} reason=${out.reason ?? "-"}`);
    const allowed = ["origin", "username", "backend", "has_totp", "sibling_hosts", "code_only"];
    check("list result has only metadata keys", Object.keys(c ?? {}).every((k) => allowed.includes(k)), Object.keys(c ?? {}).join(","));
    check("vault locked after list", await isLocked());
    const t = await listCredentials({ domain: TOTP_DOMAIN }, deps);
    check(`list_credentials ${TOTP_DOMAIN}: has_totp true from Bitwarden metadata`, t.credentials[0]?.has_totp === true, `user=${t.credentials[0]?.username}`);
  }

  // 2. login on the bound origin: what landed equals what the vault returned.
  {
    const tab = await openFixtureTab(LOGIN_DOMAIN, LOGIN_PAGE);
    const origin = await tab.evalv("location.origin");
    secretHash = "";
    const res: any = await login({ tabId: tab.id, domain: LOGIN_DOMAIN }, deps);
    const landedU = await tab.evalv("document.getElementById('username').value");
    const landedP: string = await tab.evalv("document.getElementById('password').value");
    check("fixture tab is on the real https origin", origin === `https://${LOGIN_DOMAIN}`, `origin=${origin}`);
    check("login filled username and password", res.filled === true && typeof landedU === "string" && landedU.length > 0 && landedP.length > 0, `${JSON.stringify(res)} user=${landedU}`);
    check("password in the page equals the one the vault returned (hash compare)", secretHash !== "" && sha(landedP) === secretHash);
    check("vault locked after the fill", await isLocked());
    await tab.close();
  }

  // 3. wrong origin: refused, no item fetched.
  {
    const tab = await openFixtureTab(TOTP_DOMAIN, LOGIN_PAGE);
    secretHash = "";
    const res: any = await fillCredential({ tabId: tab.id, domain: LOGIN_DOMAIN, field: "password" }, deps);
    const landedP: string = await tab.evalv("document.getElementById('password').value");
    check("fill on another origin refused origin_mismatch, nothing typed, no secret read", res.reason === "origin_mismatch" && landedP === "" && secretHash === "", JSON.stringify(res));
    check("vault locked after the refusal", await isLocked());
    await tab.close();
  }

  // 4. TOTP: a locally computed code from the Bitwarden seed.
  {
    const tab = await openFixtureTab(TOTP_DOMAIN, OTP_PAGE);
    seedSeen = null;
    const res: any = await fillTotp({ tabId: tab.id, domain: TOTP_DOMAIN, selector: "#otp" }, deps);
    const landed: string = await tab.evalv("document.getElementById('otp').value");
    const now = Math.floor(Date.now() / 1000);
    const expected = seedSeen ? [totpCode(seedSeen, now), totpCode(seedSeen, now - 30)] : [];
    check("fill_totp filled a 6-digit code", res.filled === true && /^\d{6}$/.test(landed), JSON.stringify(res));
    check("the code equals the RFC 6238 code from the vault's seed (compared in-process)", expected.includes(landed));
    check("vault locked after fill_totp", await isLocked());
    await tab.close();
  }
} catch (e) {
  check("run: no exception", false, String((e as Error)?.message ?? e));
} finally {
  for (const [n, p, d] of results) console.log(`${p ? "PASS" : "FAIL"}  ${n}${d ? `  (${d})` : ""}`);
  const ok = results.length > 0 && results.every((r) => r[1]);
  console.log(ok ? "LIVE-BITWARDEN: ALL PASS" : "LIVE-BITWARDEN: FAILED");
  cleanup();
  process.exit(ok ? 0 : 1);
}
