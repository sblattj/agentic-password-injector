// test/live-submit-toggle.ts: NOT part of `bun test`.
//
// Drives the REAL `login {submit:true}` path against test/fixtures/submit-toggle.html
// in a throwaway headless browser. The local server counts toggle clicks and sign-in
// requests, so the checks read what the page DID, not what the tool said.
//
// It launches its OWN browser (a Playwright headless shell, or APINJ_LIVE_BROWSER) on
// its own port and profile and kills it on exit. No keychain, no real credential: the
// password is a sentinel and the credential lookup is a stub.
//
//   bun run test/live-submit-toggle.ts [case ...]
//
// Exit code 0 only when every check passes; one labelled line per check.
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";

const SENTINEL = "SENTINEL-toggle-0123456789";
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

/** signIns: sign-in requests the server must see. via: allowed submitVia. */
interface Want { submitted: boolean; signIns: number; via?: string; reason?: string; remasked?: boolean }
const OK: Want = { submitted: true, signIns: 1, via: "click" };
const CASES: Record<string, Want> = {
  "toggle-before": OK, "toggle-after": OK, "toggle-nolabel": OK, "toggle-typeless": OK, "toggle-typesubmit": OK,
  "toggle-text": OK, "toggle-controls": OK, "toggle-pressed": OK, "toggle-button-signin": OK, "toggle-near-submit": OK,
  "toggle-only": { submitted: false, signIns: 0, reason: "no_submit_button" },
  "forgot-first": OK, "provider-first": OK,
  "native-get": { submitted: false, signIns: 0, reason: "submit_no_effect" },
  "submit-only": OK, "submit-odd-label": OK, "submit-input": OK,
  "spa": OK, "spa-hidden": OK, "spa-slow": OK,
  // The click went out and the page stayed put: say so, and never send a second one.
  "stays-rejected": { submitted: false, signIns: 1, reason: "submit_unconfirmed" },
  "stays-slow": { submitted: false, signIns: 1, reason: "submit_unconfirmed" },
  "ignores-all": { submitted: false, signIns: 0, reason: "submit_no_effect" },
  "reveals-on-submit": { submitted: false, signIns: 0, reason: "submit_no_effect", remasked: true },
  // The fallbacks from issue #11 and the requestSubmit step still work.
  "trusted-only": { submitted: true, signIns: 1, via: "trustedClick" },
  "request-submit-only": { submitted: true, signIns: 1, via: "requestSubmit" },
};

const signIns: { u: string; len: number; match: boolean }[] = [];
let eyeClicks = 0; // clicks on a toggle or another wrong button
let leakedUrls = 0;
const html = readFileSync(join(import.meta.dir, "fixtures/submit-toggle.html"), "utf8");
const server = Bun.serve({
  port: 0, hostname: "127.0.0.1", idleTimeout: 60,
  async fetch(req) {
    const url = new URL(req.url);
    if (req.url.includes(SENTINEL)) leakedUrls++;
    if (url.pathname === "/eye") { eyeClicks++; return new Response("ok"); }
    if (url.pathname === "/login" && req.method === "POST") {
      signIns.push(await req.json());
      if (url.searchParams.get("case") === "stays-slow") await Bun.sleep(20_000);
      return new Response("ok");
    }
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
const cleanup = () => {
  try { browser.kill(); } catch {}
  try { server.stop(true); } catch {}
  try { rmSync(profile, { recursive: true, force: true }); } catch {}
};
process.on("exit", cleanup);

const BASE = `http://127.0.0.1:${cdpPort}`;
process.env.CDP_BASE = BASE;
delete process.env.CDP_ENDPOINTS;
console.log(`CDP_BASE=${process.env.CDP_BASE} (throwaway, pid ${browser.pid})`);
for (let i = 0; i < 100; i++) { try { await fetch(`${BASE}/json/version`); break; } catch { await Bun.sleep(100); } }

const { login, REAL_DEPS } = await import("../src/tools.ts");
const { createDispatcher } = await import("../src/cdp.ts");

const results: [string, boolean, string][] = [];
const check = (name: string, pass: boolean, detail = "") => {
  results.push([name, pass, detail]);
  console.log(`${pass ? "PASS" : "FAIL"}  ${name}${detail ? `  (${detail})` : ""}`);
};

async function openTab(name: string) {
  const t = await (await fetch(`${BASE}/json/new?${encodeURIComponent(`${ORIGIN}/?case=${name}`)}`, { method: "PUT" })).json() as any;
  const ws = new WebSocket(t.webSocketDebuggerUrl);
  await new Promise<void>((ok, err) => { ws.onopen = () => ok(); ws.onerror = () => err(new Error("ws")); });
  const { send, handle } = createDispatcher((f: string) => ws.send(f));
  ws.onmessage = (ev) => handle(ev.data as string);
  const evalv = async (expression: string) => {
    const r: any = await send("Runtime.evaluate", { expression, returnByValue: true });
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.text);
    return r.result.value;
  };
  for (let i = 0; i < 50 && !(await evalv(`!!document.getElementById('pw')`)); i++) await Bun.sleep(100);
  await evalv(`window.__expect=${JSON.stringify(SENTINEL)}`);
  if (name === "request-submit-only") await evalv(`window.__clicked=false`);
  return { id: t.id as string, evalv, close: async () => { ws.close(); await fetch(`${BASE}/json/close/${t.id}`); } };
}

const deps = {
  ...REAL_DEPS,
  resolveCredential: async () => ({ cred: { origin: ORIGIN, username: USERNAME, getSecret: () => SENTINEL } }),
  confirmInjection: async () => true,
  siblingHosts: undefined,
  log: () => {},
} as any;

try {
  const only = process.argv.slice(2);
  for (const [name, want] of Object.entries(CASES)) {
    if (only.length && !only.includes(name)) continue;
    const tab = await openTab(name);
    const before = signIns.length, eyes = eyeClicks;
    const res: any = await login({ tabId: tab.id, domain: "example.test", submit: true }, deps);
    await Bun.sleep(400); // a late second request must be counted too
    const got = signIns.slice(before);
    const type = await tab.evalv(`document.getElementById('pw')?.type??'gone'`).catch(() => "gone");
    check(`${name}: result`,
      res.filled === true && res.submitted === want.submitted && res.reason === want.reason && (!want.via || res.submitVia === want.via),
      JSON.stringify(res));
    check(`${name}: sign-in requests = ${want.signIns}`,
      got.length === want.signIns && got.every((g) => g.u === USERNAME && g.match), `saw ${got.length}`);
    check(`${name}: toggle or other wrong button never clicked`, eyeClicks === eyes, `clicks=${eyeClicks - eyes}`);
    check(`${name}: password not readable`, type !== "text", `type=${type}`);
    check(`${name}: passwordRemasked`, (res.passwordRemasked === true) === (want.remasked === true), `${res.passwordRemasked}`);
    check(`${name}: password never in a URL`, leakedUrls === 0, `${leakedUrls}`);
    check(`${name}: no value in the result`, !JSON.stringify(res).includes(SENTINEL));
    await tab.close();
  }
} catch (e) {
  check("run: no exception", false, String((e as Error)?.stack ?? e));
} finally {
  const bad = results.filter((r) => !r[1]).length;
  console.log(`LIVE-SUBMIT-TOGGLE: ${results.length - bad} pass, ${bad} fail`);
  cleanup();
  process.exit(results.length > 0 && bad === 0 ? 0 : 1);
}
