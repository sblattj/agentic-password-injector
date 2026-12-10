// test/live-hidden-tab-login.ts — NOT part of `bun test`.
//
// A sign-in page that draws its form only while the tab is visible (it waits for
// `visibilitychange` to "visible", then draws from requestAnimationFrame, which a
// hidden page never runs). In a background tab it stays blank, so `login` refused
// with `no_password_field` and `fill_credential {field:"username"}` with
// `no_username_field`, with nothing saying why.
//
// Drives the REAL `login` and `fill_credential` paths against that page in BACKGROUND
// tabs of a throwaway headless browser, plus a foreground control on the same page,
// and checks what landed in the page's own inputs.
//
// It launches its OWN browser (a Playwright headless shell, or APINJ_LIVE_BROWSER),
// on its own port and profile, and kills it on exit. The browser must keep
// background tabs hidden: a Playwright headless shell reports them "visible", so
// the "hidden and blank" check fails there; point APINJ_LIVE_BROWSER at a
// headless Helium binary instead (measured there). It never touches 9222. No
// secret is involved: the password is a sentinel and the credential is a stub.
//
//   bun run test/live-hidden-tab-login.ts
//
// Exit code 0 only when every check passes; one labelled line per check.
import { mkdtempSync, readdirSync, existsSync, rmSync } from "node:fs";
import { tmpdir, homedir } from "node:os";
import { join } from "node:path";

const SENTINEL = "SENTINEL-hidden-0123456789";
const USERNAME = "someone@example.test";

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

// `?step=idfirst` draws only the username box (an identifier-first page).
const PAGE = (step: string) => `<!doctype html><meta charset="utf-8"><title>Sign in</title><body><main id="root"></main><script>
  function draw() {
    if (document.visibilityState !== "visible" || document.getElementById("username")) return;
    requestAnimationFrame(function () {
      document.getElementById("root").innerHTML =
        '<form><label for="username">Username</label><input id="username" name="username" autocomplete="username">' +
        ${step === "idfirst" ? "''" : `'<label for="password">Password</label><input id="password" type="password">'`} +
        '<button type="submit">Next</button></form>';
    });
  }
  document.addEventListener("visibilitychange", draw);
  draw();
</script></body>`;

const server = Bun.serve({
  port: 0,
  hostname: "127.0.0.1",
  fetch(req) {
    const step = new URL(req.url).searchParams.get("step") ?? "";
    return new Response(PAGE(step), { headers: { "content-type": "text/html" } });
  },
});
const ORIGIN = `http://localhost:${server.port}`;

const cdpPort = 20000 + Math.floor(Math.random() * 20000);
const profile = mkdtempSync(join(tmpdir(), "apinj-live-hidden-"));
const browser = Bun.spawn([
  findBrowser(), "--headless=new", `--remote-debugging-port=${cdpPort}`, `--user-data-dir=${profile}`,
  "--use-mock-keychain", "--password-store=basic", "--no-first-run", "--no-default-browser-check", "about:blank",
], { stdout: "ignore", stderr: "ignore" });
const cleanup = () => {
  try { browser.kill(); } catch {}
  try { server.stop(true); } catch {}
  try { rmSync(profile, { recursive: true, force: true }); } catch {}
};
process.on("exit", cleanup);

const BASE = `http://127.0.0.1:${cdpPort}`;
process.env.CDP_BASE = BASE;
for (let i = 0; i < 100; i++) { try { await fetch(`${BASE}/json/version`); break; } catch { await Bun.sleep(100); } }

const { login, fillCredential, REAL_DEPS } = await import("../src/tools.ts");
const { withConn } = await import("../src/cdp.ts");

const results: [string, boolean, string][] = [];
const check = (name: string, pass: boolean, detail = "") => results.push([name, pass, detail]);

const ver: any = await (await fetch(`${BASE}/json/version`)).json();

/** background:true opens the tab behind the current one: document.visibilityState "hidden". */
async function openTab(step: string, background: boolean) {
  const url = `${ORIGIN}/login?step=${step}`;
  const id: string = await withConn(ver.webSocketDebuggerUrl, async (send: any) =>
    (await send("Target.createTarget", { url, background })).targetId);
  await Bun.sleep(800);
  const list: any[] = await (await fetch(`${BASE}/json/list`)).json();
  const wsUrl = list.find((t) => t.id === id)?.webSocketDebuggerUrl;
  const evalv = (expr: string) => withConn(wsUrl, async (send: any) =>
    (await send("Runtime.evaluate", { expression: expr, returnByValue: true })).result.value);
  return { id, evalv, close: () => fetch(`${BASE}/json/close/${id}`) };
}

const deps = {
  ...REAL_DEPS,
  resolveCredential: async () => ({ cred: { origin: ORIGIN, username: USERNAME, getSecret: () => SENTINEL } }),
  confirmInjection: async () => true,
  siblingHosts: undefined,
  log: () => {},
} as any;

const VALUES = `JSON.stringify({u:document.getElementById('username')?.value??null,p:document.getElementById('password')?.value??null})`;

try {
  // CONTROL: the same page in a foreground tab draws and fills, before and after the fix.
  {
    const tab = await openTab("full", false);
    const vis = await tab.evalv("document.visibilityState");
    const res: any = await login({ tabId: tab.id, domain: "example.test" }, deps);
    const v = JSON.parse(await tab.evalv(VALUES));
    check("control: foreground tab is visible", vis === "visible", `visibility=${vis}`);
    check("control: login fills the foreground tab", res.filled === true && v.u === USERNAME && v.p === SENTINEL,
      `${JSON.stringify(res)} landed=${JSON.stringify({ u: v.u, p: v.p === SENTINEL })}`);
    await tab.close();
  }

  // login on a background tab.
  {
    const tab = await openTab("full", true);
    const vis = await tab.evalv("document.visibilityState");
    const blank = await tab.evalv("document.querySelectorAll('input').length");
    const res: any = await login({ tabId: tab.id, domain: "example.test" }, deps);
    const v = JSON.parse(await tab.evalv(VALUES));
    check("login[background]: tab is hidden and blank before the call", vis === "hidden" && blank === 0, `visibility=${vis} inputs=${blank}`);
    check("login[background]: filled username and password", res.filled === true && v.u === USERNAME && v.p === SENTINEL,
      `${JSON.stringify(res)} landed=${JSON.stringify({ u: v.u, p: v.p === SENTINEL })}`);
    await tab.close();
  }

  // fill_credential username on an identifier-first background tab.
  {
    const tab = await openTab("idfirst", true);
    const res: any = await fillCredential({ tabId: tab.id, domain: "example.test", field: "username" }, deps);
    const v = JSON.parse(await tab.evalv(VALUES));
    check("fill_credential[username, background]: filled", res.filled === true && v.u === USERNAME,
      `${JSON.stringify(res)} landed=${JSON.stringify(v.u)}`);
    await tab.close();
  }

  // fill_credential password on a background tab.
  {
    const tab = await openTab("full", true);
    const res: any = await fillCredential({ tabId: tab.id, domain: "example.test", field: "password" }, deps);
    const v = JSON.parse(await tab.evalv(VALUES));
    check("fill_credential[password, background]: filled", res.filled === true && v.p === SENTINEL,
      `${JSON.stringify(res)} landed=${v.p === SENTINEL}`);
    await tab.close();
  }

  // A hidden page that never draws a form still refuses, and now says why.
  {
    const tab = await openTab("full", true);
    await tab.evalv(`document.removeEventListener("visibilitychange", draw); "ok"`);
    const res: any = await login({ tabId: tab.id, domain: "example.test" }, deps);
    check("login[background, never draws]: refuses no_password_field with a hint naming select_page {focus:true}",
      res.filled === false && res.reason === "no_password_field" && typeof res.hint === "string" && res.hint.includes("select_page {focus:true}"),
      JSON.stringify(res));
    const after = await tab.evalv("document.visibilityState");
    check("login[background, never draws]: focus emulation was switched back off", after === "hidden", `visibility=${after}`);
    await tab.close();
  }
} catch (e) {
  check("run: no exception", false, String((e as Error)?.stack ?? e));
} finally {
  for (const [n, p, d] of results) console.log(`${p ? "PASS" : "FAIL"}  ${n}${d ? `  (${d})` : ""}`);
  const ok = results.length > 0 && results.every((r) => r[1]);
  console.log(ok ? "LIVE-HIDDEN-TAB-LOGIN: ALL PASS" : "LIVE-HIDDEN-TAB-LOGIN: FAILED");
  cleanup();
  process.exit(ok ? 0 : 1);
}
