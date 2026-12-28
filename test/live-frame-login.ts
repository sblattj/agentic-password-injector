// test/live-frame-login.ts: NOT part of `bun test`.
//
// Drives the REAL tools against test/fixtures/frame-login.html, where the
// sign-in form sits inside a frame. Fills are allowed only in a frame of the
// tab's own origin; every other frame must be refused, and a frame that is
// swapped, navigated or loses focus mid-fill must get nothing more. After every
// case each document in the tab (other-process frames too) is searched for the
// made-up password.
//
// It launches its OWN browser (a Playwright headless shell, or APINJ_LIVE_BROWSER)
// on its own port and temp profile, twice: as is, and with every site in its own
// process. It never touches 9222, and the credential is a stub.
//
//   bun run test/live-frame-login.ts
//
// Exit code 0 only when every check passes; one labelled line per check.
import { existsSync, mkdtempSync, readFileSync, readdirSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { createDispatcher, withConn, type Send } from "../src/cdp.ts";
import { fillCredential, fillEmailCode, fillSecret, fillTotp, login, REAL_CODE_DEPS, REAL_DEPS } from "../src/tools.ts";

const PASSWORD = "SENTINEL-frame-0123456789";
const USERNAME = "someone@example.test";
const CODE = "424242";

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

const html = readFileSync(join(import.meta.dir, "fixtures/frame-login.html"), "utf8");
const posts: { u: string; p: string }[] = [];
const serve = () => Bun.serve({
  port: 0,
  hostname: "127.0.0.1",
  async fetch(req) {
    const url = new URL(req.url);
    if (url.pathname === "/login") { posts.push(await req.json()); return new Response("ok"); }
    if (url.pathname === "/done") return new Response("signed in", { headers: { "content-type": "text/html" } });
    const headers: Record<string, string> = { "content-type": "text/html" };
    if (url.searchParams.get("csp")) headers["content-security-policy"] = "sandbox allow-scripts allow-forms";
    return new Response(html, { headers });
  },
});
const own = serve(), second = serve();
const ORIGIN = `http://localhost:${own.port}`, OTHER = `http://localhost:${second.port}`;

const results: [string, boolean, string][] = [];
let mode = "";
const check = (name: string, pass: boolean, detail = "") => results.push([`${mode} ${name}`, pass, detail]);

let BASE = "";
const page = (c: string, extra: Record<string, string> = {}) =>
  `${ORIGIN}/page?${new URLSearchParams({ case: c, other: OTHER, ...extra })}`;

async function connect(wsUrl: string) {
  const ws = new WebSocket(wsUrl);
  await new Promise<void>((ok, err) => { ws.onopen = () => ok(); ws.onerror = () => err(new Error("ws")); });
  const { send, handle } = createDispatcher((f) => ws.send(f));
  ws.onmessage = (ev) => handle(ev.data as string);
  return { send, close: () => ws.close() };
}

async function openTab(url: string) {
  const t: any = await (await fetch(`${BASE}/json/new?${encodeURIComponent(url)}`, { method: "PUT" })).json();
  const c = await connect(t.webSocketDebuggerUrl);
  await Bun.sleep(500); // the page, its frames and their frames
  return { id: t.id as string, send: c.send, close: async () => { c.close(); await fetch(`${BASE}/json/close/${t.id}`); } };
}

/** Every document in the browser and what its inputs hold (open shadow roots included). */
async function boxes(): Promise<{ url: string; values: string[]; trusted: string[] }[]> {
  const list: any[] = await (await fetch(`${BASE}/json/list`)).json();
  const out: { url: string; values: string[]; trusted: string[] }[] = [];
  for (const t of list.filter((x) => (x.type === "page" || x.type === "iframe") && x.webSocketDebuggerUrl)) {
    const c = await connect(t.webSocketDebuggerUrl);
    try {
      const contexts: any[] = [];
      c.send.on!((m, p) => { if (m === "Runtime.executionContextCreated" && p.context.auxData?.isDefault) contexts.push(p.context); });
      await c.send("Runtime.enable");
      for (const x of contexts) {
        const r: any = await c.send("Runtime.evaluate", {
          contextId: x.id, returnByValue: true,
          expression: `(()=>{const v=[];const w=(r)=>{for(const e of r.querySelectorAll('*')){if(e.tagName==='INPUT')v.push(e.value);if(e.shadowRoot)w(e.shadowRoot)}};w(document);return {url:location.href,values:v,trusted:window.trusted||[]}})()`,
        }).catch(() => null);
        if (r?.result?.value) out.push(r.result.value);
      }
    } finally { c.close(); }
  }
  return out;
}
const holding = async (value: string) => (await boxes()).filter((b) => b.values.some((v) => v.includes(value))).map((b) => b.url);

const base = {
  ...REAL_DEPS,
  resolveCredential: async () => ({ cred: { origin: ORIGIN, username: USERNAME, getSecret: () => PASSWORD } }),
  resolveSecret: async () => ({ origin: ORIGIN, flags: {}, getSecret: () => PASSWORD }),
  confirmInjection: async () => true,
  confirmSecret: async () => true,
  siblingHosts: undefined,
  keychainTotpName: undefined, keychainTotpEntry: undefined, keychainTotpNameForLogin: undefined,
  keychainTotpSeed: () => "SEED", totpCode: () => CODE,
  log: () => {},
} as any;
process.env.APINJ_FILL_LOG = "off"; // made-up fills do not belong in the real fill log

/** Runs `act` on the page once, right before the CDP command that carries the password. */
const beforePassword = (act: (send: Send) => Promise<unknown>) => ({
  ...base,
  withConn: <T>(ws: string, fn: (s: Send) => Promise<T>) => withConn(ws, (send) => {
    let done = false;
    const spy = (async (m: string, p: any = {}) => {
      if (!done && JSON.stringify(p).includes(PASSWORD)) { done = true; await act(send); }
      return send(m, p);
    }) as Send;
    spy.on = send.on;
    return fn(spy);
  }),
});
const tabEval = (expression: string) => async (send: Send) => { await send("Runtime.evaluate", { expression }); await Bun.sleep(400); };

const args = (tab: { id: string }) => ({ tabId: tab.id, domain: "example.test" });
const isForm = (u: string) => u.startsWith(`${ORIGIN}/form`);

async function run() {
  // ── Allowed ────────────────────────────────────────────────────────────────
  for (const [name, url] of [
    ["same-origin frame", page("same")],
    ["frame in a frame, all one origin", page("nested")],
    ["open shadow roots in the frame", page("same", { form: "kind=shadow" })],
    ["next to foreign copies of the form", page("beside")],
  ]) {
    const tab = await openTab(url);
    const r: any = await login(args(tab), base);
    const all = await boxes();
    const got = all.filter((b) => b.values.includes(PASSWORD));
    check(`login, ${name}: filled`, r.filled === true && r.inFrame === true, JSON.stringify(r));
    check(`login, ${name}: both values in that one frame`, got.length === 1 && isForm(got[0].url) && got[0].values.join() === `${USERNAME},${PASSWORD}`, got.map((b) => b.url).join());
    check(`login, ${name}: the page saw trusted input`, (got[0]?.trusted ?? []).includes("input"));
    await tab.close();
  }
  for (const need of ["", "trusted"]) {
    const tab = await openTab(page("same", { form: `need=${need}` }));
    posts.length = 0;
    const r: any = await login({ ...args(tab), submit: true }, base);
    check(`login submit${need ? " (page wants a trusted click)" : ""}: submitted`, r.submitted === true && r.submitVia === (need ? "trustedClick" : "click"), JSON.stringify(r));
    check(`login submit${need ? " (page wants a trusted click)" : ""}: one exact sign-in`, posts.length === 1 && posts[0].u === USERNAME && posts[0].p === PASSWORD, `posts=${posts.length}`);
    await tab.close();
  }
  {
    const tab = await openTab(page("same", { form: "kind=idfirst" }));
    const r: any = await fillCredential({ ...args(tab), field: "username" }, base);
    check("fill_credential username, username-first frame", r.filled === true && (await holding(USERNAME)).every(isForm) && (await holding(USERNAME)).length === 1, JSON.stringify(r));
    await tab.close();
  }
  {
    const tab = await openTab(page("same"));
    const r: any = await fillCredential({ ...args(tab), field: "password" }, base);
    check("fill_credential password", r.filled === true && (await holding(PASSWORD)).length === 1, JSON.stringify(r));
    await tab.close();
  }
  const mail = { ...REAL_CODE_DEPS, confirm: async () => true, email: () => ({ fetchSince: async () => [{ at: Date.now(), body: `Your verification code is ${CODE}` }] }) } as any;
  for (const [name, go] of [
    ["fill_totp", (t: any) => fillTotp(args(t), base)],
    ["fill_totp with a selector", (t: any) => fillTotp({ ...args(t), selector: "#c" }, base)],
    ["fill_email_code", (t: any) => fillEmailCode(args(t), base, mail)],
  ] as const) {
    const tab = await openTab(page("same", { form: "kind=otp" }));
    const r: any = await go(tab);
    check(`${name}: the code is in the frame`, r.filled === true && (await holding(CODE)).length === 1, JSON.stringify(r));
    await tab.close();
  }
  {
    const tab = await openTab(page("same", { form: "kind=secret" }));
    const r: any = await fillSecret({ tabId: tab.id, name: "pin" }, base);
    check("fill_secret", r.filled === true && (await holding(PASSWORD)).length === 1, JSON.stringify(r));
    await tab.close();
  }
  {
    const tab = await openTab(page("topfirst"));
    const r: any = await login(args(tab), base);
    const at = await holding(PASSWORD);
    check("control: a form in the top document still wins", r.filled === true && r.inFrame === undefined && at.length === 1 && at[0].startsWith(`${ORIGIN}/page`), at.join());
    await tab.close();
  }

  // ── The top document ───────────────────────────────────────────────────────
  for (const own of ["", "1"]) {
    const tab = await openTab(page("top", { own }));
    const r: any = await login(args(tab), base);
    const got = (await boxes()).filter((b) => b.values.includes(PASSWORD));
    const name = own ? "top form on a page that puts the text in itself" : "top form";
    check(`login, ${name}: both values, once, only there`, r.filled === true && got.length === 1 && got[0].values.join() === `${USERNAME},${PASSWORD},`, JSON.stringify([r, got.map((b) => b.url)]));
    if (!own) check(`login, ${name}: the page saw trusted input`, (got[0]?.trusted ?? []).includes("input"));
    await tab.close();
  }
  for (const [name, act] of [
    ["another box", "document.getElementById('other').focus()"],
    ["a frame", "document.getElementById('ad').focus()"],
    ["nothing", "document.activeElement.blur()"],
  ]) {
    const tab = await openTab(page("top"));
    const r: any = await login(args(tab), beforePassword(tabEval(act)));
    check(`top form, focus on ${name}: refused`, r.filled === false && r.reason === "focus_lost", JSON.stringify(r));
    check(`top form, focus on ${name}: the password is in no box`, !(await holding(PASSWORD)).length);
    await tab.close();
  }

  // ── Refused ────────────────────────────────────────────────────────────────
  for (const [c, reason, why] of [
    ["port", "no_password_field", "other_origin"],
    ["site", "no_password_field", "other_origin"],
    ["sandbox", "no_password_field", "sandboxed"],
    ["sandboxsame", "no_password_field", "sandboxed"],
    ["cspsandbox", "no_password_field", "other_origin"],
    ["blank", "no_password_field", "no_own_address"],
    ["srcdoc", "no_password_field", "no_own_address"],
    ["data", "no_password_field", "other_origin"],
    ["blob", "no_password_field", "no_own_address"],
    ["underport", "no_password_field", "other_origin"],
    ["undersite", "no_password_field", "other_origin"],
    ["two", "ambiguous_frame", undefined],
    ["clear", "no_password_field", undefined],
    ["written", "no_password_field", "no_own_address"],
  ] as const) {
    const tab = await openTab(page(c));
    const present = (await boxes()).some((b) => b.values.length >= 2);
    const r: any = await login(args(tab), base);
    const refused = r.filled === false && r.reason === reason && r.typed === undefined &&
      (why === undefined ? r.refusedFrames === undefined : (r.refusedFrames ?? []).join() === why && typeof r.hint === "string");
    check(`refused, ${c}: says why`, refused, JSON.stringify(r));
    check(`refused, ${c}: a form was there and nothing was typed anywhere`, present && !(await holding(PASSWORD)).length && !(await holding(USERNAME)).length, `form=${present}`);
    await tab.close();
  }

  // A selector or an unclear page never widens where a value may go.
  const code = (selector?: string) => (t: any) => fillTotp({ ...args(t), ...(selector ? { selector } : {}) }, base);
  const allowed = { ...base, resolveSecret: async () => ({ origin: ORIGIN, flags: { sel: "allow", kind: "text" }, getSecret: () => PASSWORD }) };
  for (const [name, c, go, reason, form] of [
    ["fill_totp, a selector that is not a text box", "embed", code("#ad"), "not_a_text_field"],
    ["fill_secret, a selector that is not a text box", "embed", (t: any) => fillSecret({ tabId: t.id, name: "pin", selector: "#ad" }, allowed), "not_a_text_field"],
    ["fill_totp, a selector that matches nothing", "port", code("#nope"), "tab_unavailable"],
    ["fill_totp, a selector naming editable text in a frame", "same", code("#c"), "tab_unavailable", "kind=editable"],
    ["fill_totp, unclear boxes in the page, a chat box in a frame", "unclear", code(), "no_otp_field"],
    ["fill_credential username, unclear boxes in the page, a chat box in a frame", "unclear", (t: any) => fillCredential({ ...args(t), field: "username" }, base), "no_username_field"],
  ] as [string, string, (t: any) => Promise<any>, string, string?][]) {
    const tab = await openTab(page(c, form ? { form } : {}));
    const r = await go(tab);
    check(`refused, ${name}: says why`, r.filled === false && r.reason === reason, JSON.stringify(r));
    const at = [...await holding(CODE), ...await holding(PASSWORD), ...await holding(USERNAME)];
    const text = await tab.send("Runtime.evaluate", { returnByValue: true, expression: "(()=>{try{return document.querySelector('iframe').contentDocument.body.innerText}catch(_){return ''}})()" }) as any;
    check(`refused, ${name}: typed nowhere`, !at.length && !String(text?.result?.value).includes(CODE), at.join());
    await tab.close();
  }
  {
    const tab = await openTab(`${ORIGIN}/form?csp=1`);
    const r: any = await login(args(tab), base);
    check("refused, the tab itself is a sandboxed page at the right address", r.filled === false && r.reason === "origin_mismatch" && !(await holding(PASSWORD)).length && !(await holding(USERNAME)).length, JSON.stringify(r));
    await tab.close();
  }

  // ── The trusted click ──────────────────────────────────────────────────────
  for (const [c, via] of [["rotated", "trustedClick"], ["covered", undefined]] as const) {
    const tab = await openTab(page(c, { form: "need=trusted" }));
    posts.length = 0;
    const r: any = await login({ ...args(tab), submit: true }, base);
    if (via) check(`login submit, ${c} frame: the trusted click lands on the button`, r.submitted === true && r.submitVia === via && posts.length === 1, JSON.stringify(r));
    else check(`login submit, ${c} frame: no trusted click on what covers it`, r.filled === true && r.submitVia !== "trustedClick" && !(await boxes()).some((b) => !b.url.startsWith(ORIGIN) && b.trusted.includes("click")), JSON.stringify(r));
    await tab.close();
  }

  for (const [name, inner] of [["another port", `${OTHER}/form`], ["another site", `${ORIGIN.replace("//localhost", "//b.localhost")}/form`]]) {
    const form = `need=never&inner=${encodeURIComponent(inner)}`;
    for (const [where, url] of [["top document", `${ORIGIN}/form?${form}`], ["frame", page("same", { form })]]) {
      const tab = await openTab(url);
      const r: any = await login({ ...args(tab), submit: true }, base);
      check(`login submit, ${where}, button drawn by ${name}: no trusted click`, r.filled === true && r.submitted === false && (await boxes()).some((b) => b.url === inner && b.trusted.length === 0), JSON.stringify(r));
      await tab.close();
    }
  }
  {
    const inner = `${OTHER}/form`;
    const tab = await openTab(`${ORIGIN}/form?need=trusted&aside=${encodeURIComponent(inner)}`);
    posts.length = 0;
    const seen = async () => (await boxes()).find((b) => b.url === inner)?.trusted.length;
    const before = await seen();
    const r: any = await login({ ...args(tab), submit: true }, base);
    check("login submit, top document, another document beside the form: the trusted click lands on the button", before === 0 && r.submitted === true && r.submitVia === "trustedClick" && posts.length === 1, JSON.stringify([r, before]));
    await tab.close();
  }
  {
    const tab = await openTab(`${ORIGIN}/form?kind=editable`);
    const r: any = await fillTotp({ ...args(tab), selector: "#c" }, base);
    const t: any = await tab.send("Runtime.evaluate", { expression: "document.getElementById('c').textContent.length", returnByValue: true });
    check("fill_totp, an editable element in the top document: refused, nothing shown", r.filled === false && r.reason === "not_a_text_field" && t.result.value === 0, JSON.stringify([r, t.result.value]));
    await tab.close();
  }

  // ── The value went out, then the frame went away ───────────────────────────
  for (const [name, form, submit, want] of [
    ["frame removes itself as the password lands", "on=gone&field=p", false, { filled: false, reason: "frame_changed", typed: ["username"], mayHaveTyped: "password" }],
    ["page takes the password and empties the box", "on=empty&field=p", false, { filled: false, reason: "input_dropped", typed: ["username"], mayHaveTyped: "password" }],
    ["frame signs itself in as the password lands, submit asked", `on=leave&field=p&to=${encodeURIComponent("/done")}`, true, { filled: true, submitted: false, reason: "submit_unconfirmed" }],
  ] as [string, string, boolean, Record<string, unknown>][]) {
    const tab = await openTab(page("same", { form }));
    const r: any = await login({ ...args(tab), submit }, base);
    check(`${name}: the result says the password may be out`, Object.entries(want).every(([k, v]) => JSON.stringify(r[k]) === JSON.stringify(v)) && typeof r.hint === "string", JSON.stringify(r));
    await tab.close();
  }

  // ── Changed mid-fill ───────────────────────────────────────────────────────
  for (const [name, form, extra, reason] of [
    ["swapped for a foreign frame after the username", "on=swap", {}, "frame_changed"],
    ["swapped for a same-origin copy after the username", "on=swap", { to: "/form" }, "frame_changed"],
    ["navigated to a foreign page after the username", `on=leave&to=${encodeURIComponent(`${OTHER}/form`)}`, {}, "frame_changed"],
  ] as const) {
    const tab = await openTab(page("beside", { form, ...extra }));
    const r: any = await login(args(tab), base);
    await Bun.sleep(300);
    check(`${name}: stops and says how far it got`, r.filled === false && r.reason === reason && JSON.stringify(r.typed) === '["username"]' && !JSON.stringify(r).includes(USERNAME), JSON.stringify(r));
    check(`${name}: the password went nowhere`, !(await holding(PASSWORD)).length);
    await tab.close();
  }
  for (const [name, act, reason] of [
    ["swapped", `(()=>{const f=document.getElementById('mine');const n=document.createElement('iframe');n.src='${OTHER}/form';f.replaceWith(n)})()`, "frame_changed"],
    ["navigated to a foreign page", `document.getElementById('mine').src='${OTHER}/form'`, "frame_changed"],
    ["reloaded", `document.getElementById('mine').contentWindow.location.reload()`, "frame_changed"],
    ["made invisible", `document.getElementById('mine').style.opacity=0`, "frame_changed"],
    ["without focus (outside the frame)", `document.querySelector('iframe').focus()`, "focus_lost"],
    ["without focus (inside the frame)", `document.getElementById('mine').contentDocument.getElementById('u').focus()`, "focus_lost"],
  ] as const) {
    const tab = await openTab(page("beside"));
    const r: any = await login(args(tab), beforePassword(tabEval(act)));
    check(`${name} after the last check, before the password: stops`, r.filled === false && r.reason === reason && JSON.stringify(r.typed) === '["username"]', JSON.stringify(r));
    check(`${name} after the last check, before the password: it went nowhere`, !(await holding(PASSWORD)).length);
    await tab.close();
  }
}

const children: { kill: () => void }[] = [];
try {
  for (const [name, flags] of [["[default]", []], ["[one process per site]", ["--site-per-process"]]] as const) {
    mode = name;
    const port = 20000 + Math.floor(Math.random() * 20000);
    const browser = Bun.spawn([
      findBrowser(), "--headless=new", `--remote-debugging-port=${port}`, `--user-data-dir=${mkdtempSync(join(tmpdir(), "apinj-live-"))}`,
      "--use-mock-keychain", "--password-store=basic", "--no-first-run", "--no-default-browser-check", ...flags, "about:blank",
    ], { stdout: "ignore", stderr: "ignore" });
    children.push(browser);
    BASE = `http://127.0.0.1:${port}`;
    process.env.CDP_BASE = BASE;
    for (let i = 0; i < 100; i++) { try { await fetch(`${BASE}/json/version`); break; } catch { await Bun.sleep(100); } }
    try { await run(); } catch (e) { check("run: no exception", false, String((e as Error)?.stack ?? e)); }
    browser.kill();
    await browser.exited;
  }
} finally {
  for (const c of children) c.kill();
  own.stop(true); second.stop(true);
  for (const [n, p, d] of results) console.log(`${p ? "PASS" : "FAIL"}  ${n}${d ? `  (${d})` : ""}`);
  const bad = results.filter((r) => !r[1]).length;
  console.log(`LIVE-FRAME-LOGIN: ${results.length - bad} pass, ${bad} fail`);
  process.exit(results.length > 0 && bad === 0 ? 0 : 1);
}
