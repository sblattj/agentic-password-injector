// test/live-email-or-phone-username.ts: NOT part of `bun test`.
//
// An identifier-first sign-in page whose only box is
// <input type=text name=email-or-phonenumber> labelled "Email or phone number",
// drawn only while the tab is visible. fill_credential {field:"username"} in a
// BACKGROUND tab must find and fill it. Variants: a bare shell, and a shell that
// already carries header and footer text and links (a real site's chrome), drawn
// late. Same harness and browser rules as test/live-hidden-tab-login.ts.
//
// (Header of the original script follows for the shared rules.)
//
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


const CHROME = (n: number) => '<header><button type="button" aria-label="Menu">Menu</button><input type="text" name="q" aria-label="Search"><nav>' + Array.from({ length: n }, (_, i) => `<a href="#l${i}">Plans and devices link ${i}</a>`).join(" ") + '</nav></header>';
const FOOTER = (n: number) => '<footer>' + Array.from({ length: n }, (_, i) => `<p>Legal and support paragraph ${i}: terms, privacy, accessibility and contact details.</p>`).join("") + '</footer>';
// The box: named email-or-phonenumber (the reported shape), or a generic name whose
// only hint is a <label for> or an aria-labelledby text.
const BOX: Record<string, string> = {
  named: `<label for="eop">Email or phone number</label><input type="text" id="eop" name="email-or-phonenumber">`,
  labelfor: `<label for="eop">Email or phone number</label><input type="text" id="eop" name="f1">`,
  labelledby: `<span id="eoplbl">Email or phone number</span><input type="text" id="eop" name="f1" aria-labelledby="eoplbl">`,
};
const PAGE = (shell: string, box: string) => `<!doctype html><meta charset="utf-8"><title>Sign in</title><body>${shell === "chrome" ? CHROME(12) : ""}<main id="root"></main>${shell === "chrome" ? FOOTER(6) : ""}<script>
  function draw() {
    if (document.visibilityState !== "visible" || document.getElementById("eop")) return;
    requestAnimationFrame(function () {
      document.getElementById("root").innerHTML =
        '<form>${BOX[box] ?? BOX.named}' +
        '<button type="submit">Next</button></form>';
    });
  }
  document.addEventListener("visibilitychange", draw);
  draw();
</script></body>`;

const server = Bun.serve({
  port: 0,
  hostname: "127.0.0.1",
  fetch(req) { return new Response(PAGE(new URL(req.url).searchParams.get("shell") ?? "", new URL(req.url).searchParams.get("box") ?? "named"), { headers: { "content-type": "text/html" } }); },
});
const ORIGIN = `http://localhost:${server.port}`;
const cdpPort = 20000 + Math.floor(Math.random() * 20000);
const profile = mkdtempSync(join(tmpdir(), "apinj-live-eop-"));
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

const { fillCredential, REAL_DEPS } = await import("../src/tools.ts");
const { withConn } = await import("../src/cdp.ts");
const results: [string, boolean, string][] = [];
const check = (name: string, pass: boolean, detail = "") => results.push([name, pass, detail]);
const ver: any = await (await fetch(`${BASE}/json/version`)).json();

async function openTab(shell: string, background: boolean, box = "named") {
  const url = `${ORIGIN}/signin?shell=${shell}&box=${box}`;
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
const VALUE = `document.getElementById('eop')?.value ?? null`;

try {
  const CASES = [
    ["bare", false, "named"], ["bare", true, "named"], ["chrome", false, "named"], ["chrome", true, "named"],
    // The site chrome has a search box, so the sole-box fallback cannot rescue these.
    ["chrome", false, "labelfor"], ["chrome", true, "labelfor"], ["chrome", false, "labelledby"], ["chrome", true, "labelledby"],
  ] as const;
  for (const [shell, background, box] of CASES) {
    const tab = await openTab(shell, background, box);
    const vis = await tab.evalv("document.visibilityState");
    const before = await tab.evalv("document.querySelectorAll('input').length");
    const res: any = await fillCredential({ tabId: tab.id, domain: "example.test", field: "username" }, deps);
    const v = await tab.evalv(VALUE);
    const q = await tab.evalv(`document.querySelector('input[name=q]')?.value ?? null`);
    if (shell === "chrome") check(`fill_credential[username, ${shell}, ${box}, ${background ? "background" : "foreground"}]: the site search box stayed empty`, q === "", `search=${JSON.stringify(q)}`);
    check(`fill_credential[username, ${shell}, ${box}, ${background ? "background" : "foreground"}]: filled the email-or-phone box`,
      res.filled === true && v === USERNAME, `visibility=${vis} inputsBefore=${before} ${JSON.stringify(res)} landed=${JSON.stringify(v)}`);
    await tab.close();
  }
} catch (e) {
  check("run: no exception", false, String((e as Error)?.stack ?? e));
} finally {
  for (const [n, p, d] of results) console.log(`${p ? "PASS" : "FAIL"}  ${n}${d ? `  (${d})` : ""}`);
  const ok = results.length > 0 && results.every((r) => r[1]);
  console.log(ok ? "LIVE-EMAIL-OR-PHONE-USERNAME: ALL PASS" : "LIVE-EMAIL-OR-PHONE-USERNAME: FAILED");
  cleanup();
  process.exit(ok ? 0 : 1);
}
