// test/live-passkey-first.ts: NOT part of `bun test`.
//
// A passkey-first sign-in (Microsoft's "Signing in with your passkey... your
// device is opening a security window", no password box, no other-ways link)
// and a passkey registration that hands off from an account page to the IdP,
// both as local fixture pages (test/fixtures/passkey-first.html) on three
// *.localhost origins:
//
//   id.example.localhost       the username step; Next POSTs to the IdP
//   idp.example.localhost      the passkey-first step (get() on load) and create()
//   account.example.localhost  the security page whose "Add a passkey" hands off
//
// It drives the REAL passkey_decline, fill_credential, passkey_register and
// passkey_login code against its OWN headless browser (a Playwright headless
// shell, or APINJ_LIVE_BROWSER) on its own port and temp profile with
// --use-mock-keychain, and kills it on exit. It never touches 9222, no real
// site and no real account. The password is a sentinel, the credential a stub,
// and the passkey vault an in-memory map.
//
//   bun run test/live-passkey-first.ts
//
// Exit code 0 only when every check passes; one labelled line per check.
import { mkdtempSync, readFileSync, readdirSync, existsSync } from "node:fs";
import { tmpdir, homedir } from "node:os";
import { join } from "node:path";

const SENTINEL = "SENTINEL-passkey-first-0123456789";
const USERNAME = "agent@example.test";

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

const html = readFileSync(join(import.meta.dir, "fixtures/passkey-first.html"), "utf8");
const hits: string[] = [];
const box: { signedIn: string | null } = { signedIn: null };
const server = Bun.serve({
  port: 0,
  hostname: "127.0.0.1",
  async fetch(req) {
    const url = new URL(req.url);
    if (req.method === "POST" && ["/created", "/passkey-used"].includes(url.pathname)) { hits.push(url.pathname); return new Response("ok"); }
    if (req.method === "POST" && url.pathname === "/signed-in") {
      const f = await req.formData();
      box.signedIn = String(f.get("passwd") ?? "");
      return new Response("<title>done</title><div id=state>signed-in</div>", { headers: { "content-type": "text/html" } });
    }
    return new Response(html, { headers: { "content-type": "text/html" } });
  },
});
const P = server.port;
const ID = `http://id.example.localhost:${P}`, IDP = `http://idp.example.localhost:${P}`, ACCOUNT = `http://account.example.localhost:${P}`;

const cdpPort = 20000 + Math.floor(Math.random() * 20000);
const profile = mkdtempSync(join(tmpdir(), "apinj-live-pkfirst-"));
const browser = Bun.spawn([
  findBrowser(), "--headless=new", `--remote-debugging-port=${cdpPort}`, `--user-data-dir=${profile}`,
  "--use-mock-keychain", "--password-store=basic", "--no-first-run", "--no-default-browser-check", "about:blank",
], { stdout: "ignore", stderr: "ignore" });
const cleanup = () => { try { browser.kill(); } catch {} try { server.stop(true); } catch {} };
process.on("exit", cleanup);

const BASE = `http://127.0.0.1:${cdpPort}`;
process.env.CDP_BASE = BASE;
for (let i = 0; i < 100; i++) { try { await fetch(`${BASE}/json/version`); break; } catch { await Bun.sleep(100); } }

const { fillCredential, REAL_DEPS } = await import("../src/tools.ts");
const pk: any = await import("../src/passkeys.ts");
const { createDispatcher } = await import("../src/cdp.ts");

const results: [string, boolean, string][] = [];
const check = (name: string, pass: boolean, detail = "") => results.push([name, pass, detail]);

async function openTab(url: string) {
  const t = await (await fetch(`${BASE}/json/new?${encodeURIComponent(url)}`, { method: "PUT" })).json();
  const ws = new WebSocket(t.webSocketDebuggerUrl);
  await new Promise<void>((ok, err) => { ws.onopen = () => ok(); ws.onerror = () => err(new Error("ws")); });
  const { send, handle } = createDispatcher((f: string) => ws.send(f));
  ws.onmessage = (ev) => handle(ev.data as string);
  const evalv = async (expr: string) => {
    try {
      const r: any = await send("Runtime.evaluate", { expression: expr, returnByValue: true });
      return r.exceptionDetails ? null : r.result.value;
    } catch { return null; }
  };
  const stateIs = async (want: (s: string) => boolean, ms = 4000) => {
    let s = "";
    for (let i = 0; i < ms / 100; i++) { s = (await evalv(`document.getElementById('state')?.textContent`)) ?? ""; if (want(s)) break; await Bun.sleep(100); }
    return s;
  };
  await stateIs((s) => s !== "" && s !== "loading");
  return { id: t.id as string, send, evalv, stateIs, close: async () => { ws.close(); await fetch(`${BASE}/json/close/${t.id}`); } };
}

const deps = {
  ...REAL_DEPS,
  resolveCredential: async () => ({ cred: { origin: ID, username: USERNAME, getSecret: () => SENTINEL } }),
  confirmInjection: async () => true,
  siblingHosts: undefined,
  log: () => {},
} as any;
// The IdP's password step is on another origin than the username step: a second stub bound there.
const idpDeps = { ...deps, resolveCredential: async () => ({ cred: { origin: IDP, username: USERNAME, getSecret: () => SENTINEL } }) };

const vault = new Map<string, { origin: string; rec: any }>();
const pkDeps = {
  ...pk.REAL_PASSKEY_DEPS,
  lookup: (name: string) => {
    const v = vault.get(name);
    return v ? { origin: v.origin, rpId: v.rec.rpId, getRecord: () => ({ ...v.rec }) } : null;
  },
  store: (name: string, origin: string, rec: any) => { vault.set(name, { origin, rec: { ...rec } }); },
  confirm: async () => true,
};

const has = (name: string) => typeof pk[name] === "function";

try {
  // CONTROL: nothing armed. Next lands on the passkey page, the request does not
  // decline, and no password box or fallback link appears. Proves the fixture can fail.
  {
    const tab = await openTab(`${ID}/username`);
    const u: any = await fillCredential({ tabId: tab.id, domain: "example.test", field: "username" }, deps);
    check("control: fill_credential types the username", u.filled === true, JSON.stringify(u));
    await tab.evalv(`document.getElementById('idSIButton9').click()`);
    const s = await tab.stateIs((x) => x.startsWith("passkey:") && x !== "passkey:pending");
    await Bun.sleep(1500);
    const pwd = await tab.evalv(`!!document.querySelector('input[type=password]')`);
    const other = await tab.evalv(`!document.getElementById('other')?.classList.contains('hidden')`);
    check("control: with nothing armed the passkey page stays on its security window", s === "passkey:sheet-open", `state=${s}`);
    check("control: no password box and no fallback link", pwd === false && other === false, `pwd=${pwd} other=${other}`);
    const p: any = await fillCredential({ tabId: tab.id, domain: "example.test", field: "password" }, idpDeps);
    check("control: fill_credential password has no box to type into", p.filled === false && p.reason === "no_password_field", JSON.stringify(p));
    await tab.close();
  }

  // 1. Arm before Next: the username step's Next (a cross-origin POST) lands on the
  // passkey page with the empty authenticator already there; the page's own get()
  // declines, and the tool walks Other ways -> Use your password.
  {
    const tab = await openTab(`${ID}/username`);
    await fillCredential({ tabId: tab.id, domain: "example.test", field: "username" }, deps);
    const r: any = has("passkeyDecline") ? await pk.passkeyDecline({ tabId: tab.id, selector: "#idSIButton9", timeoutMs: 15000 }) : { missing: "passkeyDecline" };
    check("decline[next]: ok with the password box shown", r.ok === true && r.passwordShown === true, JSON.stringify(r));
    check("decline[next]: the page's passkey request was rejected", r.passkeyRequest === "rejected", `passkeyRequest=${r.passkeyRequest}`);
    check("decline[next]: clicked only the two fallback labels, in order",
      JSON.stringify(r.clicked) === JSON.stringify(["other ways to sign in", "use your password"]), JSON.stringify(r.clicked));
    const origin = await tab.evalv(`location.origin`);
    check("decline[next]: the tab is on the IdP origin", origin === IDP, `origin=${origin}`);
    // The real gate still binds the password: a login saved for the start origin
    // (another site) must not type into the IdP's box. It needs its own entry.
    const wrong: any = await fillCredential({ tabId: tab.id, domain: "example.test", field: "password" }, deps);
    const empty = await tab.evalv(`document.getElementById('passwd')?.value === ''`);
    check("decline[next]: a login bound to the start origin is refused on the IdP page",
      wrong.filled === false && wrong.reason === "origin_mismatch" && empty === true, `${JSON.stringify(wrong)} empty=${empty}`);
    const p: any = await fillCredential({ tabId: tab.id, domain: "example.test", field: "password" }, idpDeps);
    check("decline[next]: fill_credential then types the password", p.filled === true, JSON.stringify(p));
    const v = await tab.evalv(`document.getElementById('passwd')?.value === ${JSON.stringify(SENTINEL)}`);
    check("decline[next]: the password box holds the exact password", v === true, `match=${v}`);
    await tab.evalv(`document.getElementById('signin').click()`);
    for (let i = 0; i < 30 && box.signedIn === null; i++) await Bun.sleep(100);
    check("decline[next]: the page's sign-in request carried the password", box.signedIn === SENTINEL, `got=${box.signedIn === null ? "none" : box.signedIn.length + " chars"}`);
    await tab.close();
  }

  // 2. Already on the passkey page (the OS window would be open): arm, reload the
  // POSTed page, decline, fall back to the password.
  {
    const tab = await openTab(`${ID}/username`);
    await fillCredential({ tabId: tab.id, domain: "example.test", field: "username" }, deps);
    await tab.evalv(`document.getElementById('idSIButton9').click()`);
    const s = await tab.stateIs((x) => x === "passkey:sheet-open");
    const r: any = has("passkeyDecline") ? await pk.passkeyDecline({ tabId: tab.id, reload: true, timeoutMs: 15000 }) : { missing: "passkeyDecline" };
    check("decline[reload]: from a stuck passkey page, ok with the password box shown", s === "passkey:sheet-open" && r.ok === true && r.passwordShown === true, `before=${s} ${JSON.stringify(r)}`);
    await tab.close();
  }

  // 3. The authenticator is gone after the call: the same tab, back on the passkey
  // page with nothing armed, is stuck again.
  {
    const tab = await openTab(`${IDP}/passkey`);
    const r: any = has("passkeyDecline") ? await pk.passkeyDecline({ tabId: tab.id, reload: true, toPassword: false, timeoutMs: 10000 }) : { missing: "passkeyDecline" };
    check("decline[toPassword:false]: stops once the fallback link shows", r.ok === true && r.passwordShown === false && r.clicked?.length === 0, JSON.stringify(r));
    await tab.send("Page.reload", {});
    await Bun.sleep(300);
    const s = await tab.stateIs((x) => x !== "passkey:pending" && x !== "loading" && x !== "");
    check("decline: no authenticator is left on the tab after the call", s === "passkey:sheet-open", `state after a plain reload=${s}`);
    await tab.close();
  }

  // 4. Registration that hands off: the account page's "Add a passkey" sends the tab
  // to the IdP, whose create() runs on load. Without the rpId the tool says which rpId
  // the site used instead of timing out.
  {
    const tab = await openTab(`${ACCOUNT}/security`);
    const r: any = await pk.passkeyRegister({ tabId: tab.id, name: "fixture-stray", origin: ACCOUNT, selector: "#add", timeoutMs: 8000 }, pkDeps);
    check("register[no rpId]: a hand-off reports rp_id_mismatch with the IdP's rpId",
      r.saved === false && r.reason === "rp_id_mismatch" && r.rpId === "idp.example.localhost", JSON.stringify(r));
    check("register[no rpId]: nothing was saved", !vault.has("fixture-stray"), `vault=${[...vault.keys()]}`);
    await tab.close();
  }
  {
    const tab = await openTab(`${ACCOUNT}/security`);
    const r: any = await pk.passkeyRegister({ tabId: tab.id, name: "fixture-idp", origin: ACCOUNT, selector: "#add", rpId: "idp.example.localhost", timeoutMs: 15000 }, pkDeps);
    const v = vault.get("fixture-idp");
    check("register[rpId]: saved for the IdP's rpId", r.saved === true && r.rpId === "idp.example.localhost", JSON.stringify(r));
    check("register[rpId]: bound to the origin the ceremony ran on", r.origin === IDP && v?.origin === IDP, `result=${r.origin} vault=${v?.origin}`);
    check("register[rpId]: the result carries no key material", !JSON.stringify(r).includes(v?.rec?.privateKey ?? "@@none@@"), "");
    const s = await tab.stateIs((x) => x === "security:done");
    check("register[rpId]: the site finished its flow", s === "security:done", `state=${s}`);
    await tab.close();
  }

  // 5. The next sign-in with that passkey: armed on the username step, Next hands off
  // to the IdP, whose get() on load uses it.
  {
    const tab = await openTab(`${ID}/username`);
    await fillCredential({ tabId: tab.id, domain: "example.test", field: "username" }, deps);
    const before = hits.filter((h) => h === "/passkey-used").length;
    const r: any = await pk.passkeyLogin({ tabId: tab.id, name: "fixture-idp", startOrigin: ID, selector: "#idSIButton9", timeoutMs: 15000 }, pkDeps);
    check("login[startOrigin]: used the agent passkey on the IdP", r.used === true, JSON.stringify(r));
    for (let i = 0; i < 20 && hits.filter((h) => h === "/passkey-used").length === before; i++) await Bun.sleep(100);
    check("login[startOrigin]: the page saw its get() resolve", hits.filter((h) => h === "/passkey-used").length === before + 1, "");
    await tab.close();
  }
} finally {
  let ok = true;
  for (const [name, pass, detail] of results) {
    console.log(`${pass ? "PASS" : "FAIL"} ${name}${detail ? `  (${detail})` : ""}`);
    ok &&= pass;
  }
  console.log(results.length && ok ? `ALL ${results.length} CHECKS PASS` : `FAILED (${results.filter((r) => !r[1]).length} of ${results.length})`);
  cleanup();
  process.exit(results.length && ok ? 0 : 1);
}
