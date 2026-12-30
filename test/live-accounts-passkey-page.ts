// test/live-accounts-passkey-page.ts: NOT part of `bun test`.
//
// The accounts sign-in on made-up pages (test/fixtures/passkey-page.html) whose passkey page waits
// for a security window that never opens. The real driver, the real page wiring of accounts/login.ts
// and the real gated fills run against this script's OWN headless browser: a Playwright build (or
// APINJ_LIVE_BROWSER) with its own port, temp profile and --use-mock-keychain, stopped on exit.
// No real site, account, Keychain entry or passkey. The password is a sentinel.
//
//   bun run verify:live-accounts-passkey-page
//
// Exit code 0 only when every check passes; one labelled line per check.
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import type { DriverDeps } from "../src/accounts/drive.ts";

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

const SENTINEL = "SENTINEL-passkey-page-0123456789", USER = "agent@example.test";
const html = readFileSync(join(import.meta.dir, "fixtures/passkey-page.html"), "utf8");
let hits: string[] = [];
let sent: string[] = [];
let loads: string[] = []; // every request for the passkey page, as the server saw it
const server = Bun.serve({
  port: 0, hostname: "127.0.0.1",
  async fetch(req) {
    const u = new URL(req.url), p = u.pathname;
    if (p === "/x/fido/get" || p === "/x/bridge/fido") {
      if (p === "/x/fido/get") loads.push(req.method);
      if (/^(post|back)$/.test(u.searchParams.get("mode") ?? "") && req.method !== "POST")
        return new Response("<title>Error</title>The endpoint only accepts POST requests. Received a GET request.", { status: 405, headers: { "content-type": "text/html" } });
    }
    if (req.method === "POST" && /^\/(passkey-|typed-)/.test(p)) { hits.push(p); return new Response("ok"); }
    if (p === "/signed-in") sent.push(String((await req.formData()).get("passwd")));
    return new Response(p === "/signed-in" ? "<title>done</title>signed in" : html, { headers: { "content-type": "text/html" } });
  },
});
const ID = `http://id.example.localhost:${server.port}`, IDP = `http://idp.example.localhost:${server.port}`;
const profile = mkdtempSync(join(tmpdir(), "apinj-live-pkpage-"));
const browser = Bun.spawn([findBrowser(), "--headless=new", "--remote-debugging-port=0", `--user-data-dir=${profile}`,
  "--use-mock-keychain", "--password-store=basic", "--no-first-run", "--no-default-browser-check", "about:blank"], { stdout: "ignore", stderr: "ignore" });
const portFile = join(profile, "DevToolsActivePort");
for (let i = 0; i < 100 && !existsSync(portFile); i++) await Bun.sleep(100);
await Bun.sleep(200);
const BASE = `http://127.0.0.1:${Number(readFileSync(portFile, "utf8").split("\n")[0])}`;
process.env.CDP_BASE = BASE;

const { REAL_DEPS } = await import("../src/tools.ts");
const { resolveTarget, withConn } = await import("../src/cdp.ts");
const D = await import("../src/accounts/drive.ts");
const L = await import("../src/accounts/login.ts") as Record<string, any>;

let failed = 0;
const check = (name: string, pass: boolean, detail: unknown) => { if (!pass) failed++; console.log(`${pass ? "PASS" : "FAIL"} ${name}  (${JSON.stringify(detail)})`); };

/** `open`: the passkey page is open, its request waiting, before the sign-in begins. */
async function signIn(mode: string, open = false) {
  hits = []; sent = []; loads = [];
  const tab = await (await fetch(`${BASE}/json/new?${encodeURIComponent(`${ID}/username?mode=${mode}`)}`, { method: "PUT" })).json() as { id: string };
  await Bun.sleep(800);
  const onTab = <T>(fn: (s: any) => Promise<T>) => resolveTarget(tab.id).then((t) => withConn(t.wsUrl, fn));
  const deps = { ...REAL_DEPS, resolveCredential: async () => ({ cred: { origin: ID, username: USER, getSecret: () => SENTINEL } }), confirmInjection: async () => true, siblingHosts: undefined, log: () => {} } as any;
  if (open) {
    await onTab((s) => s("Runtime.evaluate", { expression: "document.querySelector('form').submit()" }));
    await Bun.sleep(1_500);
  }
  const f = L.makeFillers(tab.id, "example.test", "fixture", deps);
  const clock = { sleep: (ms: number) => Bun.sleep(ms), now: () => Date.now() };
  // Before the fix there was no pageDeps: the same wiring by hand, so the old version can be run too.
  const page = L.pageDeps ? L.pageDeps(onTab, { signinOrigin: ID, signinAltOrigins: [IDP] }) : {
    state: () => onTab((s) => D.readState(s, [...D.SIGNIN_BUTTONS])), click: (t: string) => onTab((s) => D.clickButton(s, t)).catch(() => false),
    back: () => onTab((s) => D.clickBack(s)).catch(() => false), ...clock,
  };
  const t0 = Date.now();
  const r = await D.drive({ ...page, fill: f.fill, totp: f.totp, finished: () => sent.length > 0 } as DriverDeps,
    { signinOrigin: ID, signinAltOrigins: [IDP], approveOrigins: ["https://portal.example.org"], timeoutMs: 120_000, hasTotp: false });
  await Bun.sleep(500);
  const armed = await onTab((s) => s("Runtime.evaluate", { expression: "Object.getOwnPropertyNames(window).some(k=>k.startsWith('__apinj'))||!/native code/.test(CredentialsContainer.prototype.get)", returnByValue: true })).then((x: any) => x.result.value);
  await fetch(`${BASE}/json/close/${tab.id}`);
  return { r, s: Math.round((Date.now() - t0) / 1000), sent: sent.length, exact: sent.every((x) => x === SENTINEL), hits: [...hits], loads: [...loads], armed };
}

try {
  for (const mode of ["links", "late", "bridge", "create"]) {
    const x = await signIn(mode);
    check(`${mode}: signed in, the password sent once`, x.r.ok && x.sent === 1 && x.exact, x);
    check(`${mode}: the page's own functions were back when the password was typed`, x.hits.includes("/typed-clean") && !x.hits.includes("/typed-armed") && x.armed === false, x.hits);
    check(`${mode}: no passkey used or created`, !x.hits.includes("/passkey-used"), x.hits);
    if (mode !== "bridge") check(`${mode}: the server saw the passkey page loaded once`, x.loads.join() === "POST", x.loads);
  }
  for (const mode of ["post", "back"]) {
    const x = await signIn(mode);
    check(`${mode}: a passkey page that only accepts POST: signed in, the password sent once`, x.r.ok && x.sent === 1 && x.exact, x);
    check(`${mode}: the server saw the passkey page loaded once, by POST`, x.loads.join() === "POST", x.loads);
    check(`${mode}: functions back when typed, no passkey used`, x.hits.includes("/typed-clean") && !x.hits.includes("/typed-armed") && !x.hits.includes("/passkey-used") && x.armed === false, x.hits);
  }
  const open = await signIn("links", true);
  check("open before the run: loaded again once, then signed in", open.r.ok && open.sent === 1 && open.exact && open.loads.length === 2 && open.armed === false && !open.hits.includes("/typed-armed") && !open.hits.includes("/passkey-used"), open);
  const lost = await signIn("post", true);
  check("open before the run and only accepts POST: ends saying the reload met an error page", !lost.r.ok && lost.r.reason === "passkey_reload_error_page" && lost.sent === 0 && lost.armed === false && lost.loads.join() === "POST,GET", lost);
  const none = await signIn("none");
  check("none: ends with a clear reason in time", !none.r.ok && none.r.reason === "passkey_page_no_way_out" && none.s < 45 && none.sent === 0 && none.armed === false, none);
  const again = await signIn("again");
  check("again: stops instead of looping", !again.r.ok && again.r.reason === "passkey_page_loop" && again.s < 60 && again.sent === 0 && again.armed === false, again);
  // The decline names the page it means to load again; the browser must refuse when the tab has moved on.
  const tab = await fetch(`${BASE}/json/new?about:blank`, { method: "PUT" }).then((x) => x.json() as any);
  const tied = await withConn(tab.webSocketDebuggerUrl, async (s) => {
    const id = async () => (await s("Page.getFrameTree")).frameTree.frame.loaderId as string;
    const was = await id();
    const other = await s("Page.reload", { loaderId: "0".repeat(32) }).then(() => "reloaded", () => "refused");
    await Bun.sleep(500);
    const kept = (await id()) === was;
    const own = await s("Page.reload", { loaderId: was }).then(() => "reloaded", () => "refused");
    for (let i = 0; i < 40 && (await id().catch(() => was)) === was; i++) await Bun.sleep(100);
    return { other, kept, own, fresh: (await id()) !== was };
  });
  await fetch(`${BASE}/json/close/${tab.id}`);
  check("a reload meant for another page is refused, one for this page runs", tied.other === "refused" && tied.kept && tied.own === "reloaded" && tied.fresh, tied);
} catch (e) { check("the script ran to its end", false, String(e)); } finally {
  console.log(failed ? `FAILED ${failed}` : "ALL CHECKS PASS");
  browser.kill(); await browser.exited; server.stop(true);
  rmSync(profile, { recursive: true, force: true });
  process.exit(failed ? 1 : 0);
}
