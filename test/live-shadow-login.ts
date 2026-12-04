// test/live-shadow-login.ts — NOT part of `bun test` (issue #13).
//
// Drives the REAL `login {submit:true}` path (detection, typing, submit) against
// test/fixtures/shadow-login.html in a throwaway headless browser, and checks the
// page's own sign-in request. The fixture's password box sits in an open shadow
// root and only takes a value from a trusted edit committed on `change`, so a
// fill that misses the inner input, or never lets it lose focus, leaves the page
// spinning with no request.
//
// It launches its OWN browser (a Playwright headless shell, or APINJ_LIVE_BROWSER),
// on its own port and profile, and kills it on exit. It never touches 9222. No
// secret is involved: the password is a sentinel and the credential is a stub.
//
//   bun run test/live-shadow-login.ts
//
// Exit code 0 only when every check passes; one labelled line per check.
import { mkdtempSync, readFileSync, readdirSync, existsSync } from "node:fs";
import { tmpdir, homedir } from "node:os";
import { join } from "node:path";

const SENTINEL = "SENTINEL-shadow-0123456789";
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

const requests: { u: string; len: number; match: boolean }[] = [];
let eyeClicks = 0;
const html = readFileSync(join(import.meta.dir, "fixtures/shadow-login.html"), "utf8");
const server = Bun.serve({
  port: 0,
  hostname: "127.0.0.1",
  async fetch(req) {
    const url = new URL(req.url);
 if (url.pathname === "/eye") { eyeClicks++; return new Response("ok"); }
    if (url.pathname === "/login" && req.method === "POST") { requests.push(await req.json()); return new Response("ok"); }
    return new Response(html, { headers: { "content-type": "text/html" } });
  },
});
const ORIGIN = `http://localhost:${server.port}`;

const cdpPort = 20000 + Math.floor(Math.random() * 20000);
const profile = mkdtempSync(join(tmpdir(), "apinj-live-"));
const browser = Bun.spawn([
  findBrowser(), "--headless=new", `--remote-debugging-port=${cdpPort}`, `--user-data-dir=${profile}`,
  "--use-mock-keychain", "--password-store=basic", "--no-first-run", "--no-default-browser-check", "about:blank",
], { stdout: "ignore", stderr: "ignore" });
const cleanup = () => { try { browser.kill(); } catch {} try { server.stop(true); } catch {} };
process.on("exit", cleanup);

const BASE = `http://127.0.0.1:${cdpPort}`;
process.env.CDP_BASE = BASE;
for (let i = 0; i < 100; i++) { try { await fetch(`${BASE}/json/version`); break; } catch { await Bun.sleep(100); } }

const { login, fillCredential, REAL_DEPS } = await import("../src/tools.ts");
const { typeIntoField, DEEP_DETECT_EXPR } = await import("../src/inject.ts") as any;
const { createDispatcher } = await import("../src/cdp.ts");

const results: [string, boolean, string][] = [];
const check = (name: string, pass: boolean, detail = "") => results.push([name, pass, detail]);

async function openTab(mode: string) {
  const t = await (await fetch(`${BASE}/json/new?${encodeURIComponent(`${ORIGIN}/?btn=${mode}`)}`, { method: "PUT" })).json();
  const ws = new WebSocket(t.webSocketDebuggerUrl);
  await new Promise<void>((ok, err) => { ws.onopen = () => ok(); ws.onerror = () => err(new Error("ws")); });
  const { send, handle } = createDispatcher((f: string) => ws.send(f));
  ws.onmessage = (ev) => handle(ev.data as string);
  const evalv = async (expr: string) => {
    const r: any = await send("Runtime.evaluate", { expression: expr, returnByValue: true, awaitPromise: true });
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.text);
    return r.result.value;
  };
  for (let i = 0; i < 50 && !(await evalv(`!!(document.getElementById('pw')||document.getElementById('username'))?.shadowRoot`)); i++) await Bun.sleep(100);
  await evalv(`window.__expect=${JSON.stringify(SENTINEL)}`);
  return { id: t.id as string, send, evalv, close: async () => { ws.close(); await fetch(`${BASE}/json/close/${t.id}`); } };
}

const deps = {
  ...REAL_DEPS,
  resolveCredential: async () => ({ cred: { origin: ORIGIN, username: USERNAME, getSecret: () => SENTINEL } }),
  confirmInjection: async () => true,
  siblingHosts: undefined,
  log: () => {},
} as any;

try {
  for (const mode of ["light", "shadow", "atlas", "atlas&proxy=0", "atlas&proxy=0&eye=1"]) {
    const tab = await openTab(mode);
    const before = requests.length;
    const eyesBefore = eyeClicks;
    const res: any = await login({ tabId: tab.id, domain: "example.test", submit: true }, deps);
    let state = "";
    for (let i = 0; i < 30 && requests.length === before; i++) await Bun.sleep(100);
    await Bun.sleep(300);
    try { state = await tab.evalv(`location.pathname`); } catch { state = "(navigating)"; }
    const got = requests.slice(before);
    check(`login[${mode}]: filled`, res.filled === true, JSON.stringify(res));
    check(`login[${mode}]: submitted`, res.submitted === true, `submitVia=${res.submitVia}`);
    check(`login[${mode}]: page sent its sign-in request`, got.length === 1, `path=${state} requests=${got.length}`);
    check(`login[${mode}]: request carried the username and the exact password`,
      got.length === 1 && got[0].u === USERNAME && got[0].match === true && got[0].len === SENTINEL.length, JSON.stringify(got[0] ?? null));
    if (mode.startsWith("atlas")) check(`login[${mode}]: the show-password submit toggle was never clicked`,
      eyeClicks === eyesBefore, `eyeClicks=${eyeClicks - eyesBefore}`);
    await tab.close();
  }

  // Issue #14: username-first step, the only box inside an open shadow root.
  // fill_credential types it; a trusted click on Continue (as AUTH does next)
  // commits it, and the page moves on carrying the username.
  {
    const tab = await openTab("idfirst");
    const res: any = await fillCredential({ tabId: tab.id, domain: "example.test", field: "username" }, deps);
    check("fill_credential[idfirst]: filled", res.filled === true, JSON.stringify(res));
    const inner = await tab.evalv(`document.getElementById('username').shadowRoot.querySelector('input').value`);
    check("fill_credential[idfirst]: the inner shadow input holds the username", inner === USERNAME, `inner=${JSON.stringify(inner)}`);
    const pt = await tab.evalv(`(()=>{const b=document.getElementById('signin').shadowRoot.querySelector('button');const r=b.getBoundingClientRect();return {x:r.left+r.width/2,y:r.top+r.height/2}})()`);
    for (const type of ["mouseMoved", "mousePressed", "mouseReleased"])
      await tab.send("Input.dispatchMouseEvent", { type, x: pt.x, y: pt.y, button: "left", clickCount: 1 });
    await Bun.sleep(300);
    const state = await tab.evalv(`document.getElementById('state').textContent`);
    check("fill_credential[idfirst]: a trusted Continue click moves on with the username", state === `next:${USERNAME}`, `state=${state}`);
    await tab.close();
  }

  // CONTROL (one factor): same trusted typing into the same inner input, then a
  // scripted click with NO blur. The component never sees `change`, so the page
  // must spin with no request. Proves the fixture can fail and the blur matters.
  if (typeof DEEP_DETECT_EXPR === "string") {
    const tab = await openTab("light");
    const before = requests.length;
    await tab.send("Runtime.evaluate", { expression: DEEP_DETECT_EXPR, returnByValue: true });
    const pwSel = await tab.evalv(`(()=>{const h=document.getElementById('pw').shadowRoot.querySelector('input');return '[data-apinj="'+h.getAttribute('data-apinj')+'"]'})()`);
    await typeIntoField(tab.send, "#user", USERNAME);
    await typeIntoField(tab.send, pwSel, SENTINEL);
    await tab.evalv(`document.getElementById('signin').click()`);
    await Bun.sleep(500);
    const state = await tab.evalv(`document.getElementById('state').textContent`);
    check("control: typed but never blurred -> page spins, no request", state === "spinning" && requests.length === before, `state=${state}`);
    await tab.close();
  }
} catch (e) {
  check("run: no exception", false, String((e as Error)?.stack ?? e));
} finally {
  for (const [n, p, d] of results) console.log(`${p ? "PASS" : "FAIL"}  ${n}${d ? `  (${d})` : ""}`);
  const ok = results.length > 0 && results.every((r) => r[1]);
  console.log(ok ? "LIVE-SHADOW-LOGIN: ALL PASS" : "LIVE-SHADOW-LOGIN: FAILED");
  cleanup();
  process.exit(ok ? 0 : 1);
}
