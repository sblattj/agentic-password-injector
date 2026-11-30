import { afterAll, beforeAll, expect, test } from "bun:test";
import { DOM_AVAILABLE, browserBase, startBrowser, stopBrowser } from "./dom-harness.ts";
import { openTab } from "../src/accounts/browser.ts";
import { flowDeps } from "../src/github/cli.ts";
import { TotpPacer, mintToken, type TokenRequest } from "../src/github/flow.ts";
import type { GhState } from "../src/github/pages.ts";

// Real-DOM checks of the github page expressions and the identity guard, on a
// local fixture site shaped like the captured github.com token pages (structure
// only). The guard: before ANY Generate/Regenerate click, the page's signed-in
// login (<meta name=user-login>) must equal the expected one. The fixture below
// signs the token form in as a different login; the run must stop with
// wrong_identity and the server must never see a generate POST.

const TOKEN = "ghp_S3NT1NELfixtureTokenDoNotLeak0000000";

interface Site { url: string; generatePosts: number; regenerated: number; stop: () => void; set: (o: Partial<Cfg>) => void }
interface Cfg { listLogin: string; formLogin: string; listed: { id: number; name: string }[] }

const meta = (login: string) => (login ? `<meta name="user-login" content="${login}">` : `<meta name="user-login" content="">`);
const page = (login: string, body: string) => `<!doctype html><html><head>${meta(login)}<title>t</title></head><body>${body}</body></html>`;

function classicForm(login: string, action: string, withName = true): string {
  const scopes = ["repo", "public_repo", "read:org", "workflow", "gist"].map((s) =>
    `<label><input type=checkbox name="oauth_access[scopes][]" value="${s}"> ${s}</label>`).join("");
  return page(login, `<form method=post action="${action}">
    ${withName ? `<input id=oauth_access_description name="oauth_access[description]">` : ""}
    <ul>${["7", "30", "60", "90"].map((d) => `<li class="js-new-default-token-expiration-item"><button type=button onclick="document.getElementById('exp').value='${d}'">${d} days (Dec 06, 2026)</button></li>`).join("")}
      <li class="js-new-default-token-expiration-item"><button type=button>Custom</button></li></ul>
    <input type=hidden id=exp name=exp value=30>
    <input type=date id=oauth_access_custom_expires_at name="oauth_access[custom_expires_at]">
    ${scopes}
    <button type=submit style="display:block;width:200px;height:40px">${withName ? "Generate token" : "Regenerate token"}</button></form>`);
}

function startSite(cfg: Cfg): Site {
  const site = { generatePosts: 0, regenerated: 0 } as Site;
  const server = Bun.serve({
    port: 0, hostname: "127.0.0.1",
    async fetch(req) {
      const u = new URL(req.url);
      const html = (b: string) => new Response(b, { headers: { "content-type": "text/html" } });
      const regen = u.pathname.match(/^\/settings\/tokens\/(\d+)\/regenerate$/);
      if (req.method === "POST") {
        if (regen) site.regenerated++; else site.generatePosts++;
        return html(page(cfg.formLogin, `<p>Make sure to copy your token now.</p><code id="new-oauth-token">${TOKEN}</code>`));
      }
      if (u.pathname === "/settings/tokens") {
        return html(page(cfg.listLogin, cfg.listed.map((t) => `<a href="/settings/tokens/${t.id}">${t.name}</a>`).join("<br>") || "<p>No tokens</p>"));
      }
      if (u.pathname === "/settings/tokens/new") return html(classicForm(cfg.formLogin, "/settings/tokens"));
      if (regen) return html(classicForm(cfg.formLogin, u.pathname, false));
      if (u.pathname === "/login") return html(page("", `<form><input id=login_field name=login><input type=password name=password><button>Sign in</button></form>`));
      if (u.pathname === "/sessions/two-factor/app") return html(page("", `<form><input autocomplete="one-time-code" name=app_otp><button>Verify</button></form>`));
      if (u.pathname === "/sessions/two-factor/mobile") return html(page("", `<p>Open GitHub Mobile on your phone</p><h2>42</h2>`));
      if (u.pathname === "/sessions/two-factor/webauthn") return html(page("", `<p>Use your passkey</p>`));
      if (u.pathname === "/sudo-pw") return html(page(cfg.formLogin, `<h1>Confirm access</h1><form action="/sessions/sudo" method=post><input type=password name=sudo_password><button>Confirm</button></form>`));
      return html(page(cfg.listLogin, "<p>home</p>"));
    },
  });
  site.url = `http://127.0.0.1:${server.port}`;
  site.stop = () => server.stop(true);
  site.set = (o) => Object.assign(cfg, o);
  return site;
}

let site: Site;
beforeAll(async () => {
  await startBrowser();
  site = startSite({ listLogin: "sblattj", formLogin: "sblattj", listed: [] });
}, 30_000);
afterAll(() => { site?.stop(); stopBrowser(); });

async function depsOnTab(path: string) {
  process.env.CDP_ENDPOINTS = `apinj_test=${browserBase()}`;
  const id = await openTab(browserBase(), `${site.url}${path}`);
  await Bun.sleep(700);
  const logs: string[] = [];
  const d = flowDeps(`endpoint:apinj_test/${id}`, site.url, null, false);
  d.log = (s) => logs.push(s);
  return { d, logs, close: () => fetch(`${browserBase()}/json/close/${id}`).catch(() => {}) };
}

const REQ: TokenRequest = { kind: "classic", name: "apinj-6-test", scopes: ["public_repo"], expiresDays: 7, repoAccess: "none" };
const pacer = () => new TotpPacer({ now: Date.now, sleep: (ms) => Bun.sleep(ms) });

test.skipIf(!DOM_AVAILABLE)("STATE_EXPR classifies each fixture page by structure", async () => {
  const want: [string, Partial<GhState>][] = [
    ["/login", { kind: "login", login: "" }],
    ["/sessions/two-factor/app", { kind: "otp" }],
    ["/sessions/two-factor/mobile", { kind: "mobile", number: "42" }],
    ["/sessions/two-factor/webauthn", { kind: "twofa_other" }],
    ["/sudo-pw", { kind: "sudo_password", login: "sblattj" }],
    ["/settings/tokens/new", { kind: "token_new_classic", login: "sblattj" }],
    ["/settings/tokens/9/regenerate", { kind: "regenerate" }],
  ];
  for (const [path, exp] of want) {
    const { d, close } = await depsOnTab(path);
    try {
      const s = await d.state();
      expect({ path, ...s }).toMatchObject({ path, ...exp });
    } finally { await close(); }
  }
}, 60_000);

test.skipIf(!DOM_AVAILABLE)("identity guard: a token form signed in as another login is never submitted", async () => {
  site.set({ listLogin: "sblattj", formLogin: "someone-else", listed: [] });
  site.generatePosts = 0;
  const { d, logs, close } = await depsOnTab("/settings/profile");
  try {
    const r = await mintToken(d, "sblattj", REQ, Date.now() + 25_000, pacer());
    expect(r).toEqual({ ok: false, reason: "wrong_identity" });
    expect(site.generatePosts).toBe(0);
    expect(JSON.stringify({ r, logs })).not.toContain(TOKEN);
  } finally { await close(); site.set({ formLogin: "sblattj" }); }
}, 40_000);

test.skipIf(!DOM_AVAILABLE)("control: the same form signed in as the expected login is submitted once and the token read", async () => {
  site.set({ listLogin: "sblattj", formLogin: "sblattj", listed: [] });
  site.generatePosts = 0;
  const { d, logs, close } = await depsOnTab("/settings/profile");
  try {
    const r = await mintToken(d, "sblattj", REQ, Date.now() + 25_000, pacer());
    expect(r.ok ? "ok" : r.reason).toBe("ok");
    if (r.ok) expect(r.value).toEqual({ token: TOKEN, regenerated: false });
    expect(site.generatePosts).toBe(1);
    expect(JSON.stringify(logs)).not.toContain(TOKEN);
  } finally { await close(); }
}, 40_000);

test.skipIf(!DOM_AVAILABLE)("a token already named the same is regenerated, not duplicated", async () => {
  site.set({ listLogin: "sblattj", formLogin: "sblattj", listed: [{ id: 77, name: "other" }, { id: 123, name: REQ.name }] });
  site.generatePosts = 0; site.regenerated = 0;
  const { d, close } = await depsOnTab("/settings/profile");
  try {
    const r = await mintToken(d, "sblattj", REQ, Date.now() + 25_000, pacer());
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.value.regenerated).toBe(true);
    expect(site.regenerated).toBe(1);
    expect(site.generatePosts).toBe(0);
  } finally { await close(); site.set({ listed: [] }); }
}, 40_000);
