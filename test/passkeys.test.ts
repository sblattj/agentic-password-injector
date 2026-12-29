import { expect, test } from "bun:test";
import {
  declineStateExpr, normalizeRpId, passkeyDecline, passkeyLogin, passkeyRegister, WEBAUTHN_PROBE, type PasskeyDeps,
} from "../src/passkeys.ts";
import { normalizeSaveOrigin } from "../src/validate.ts";
import { buildKindDialogScript } from "../src/consent.ts";
import { CdpError, type Send } from "../src/cdp.ts";
import type { PasskeyEntry, PasskeyRecord } from "../src/vault/passkey.ts";
import { MANIFEST, TOOLS } from "../src/tools.ts";

// Every private key in this file is a SENTINEL. The load-bearing assertion is
// that it never appears in a tool result, whatever branch returns.
const PK = "UFJJVkFURS1LRVktU0VOVElORUwtZG8tbm90LWxlYWs=";
const ORIGIN = "https://login.example.com";
const CRED = {
  credentialId: "Q1JFRC1JRA==", isResidentCredential: true, rpId: "example.com", privateKey: PK,
  userHandle: "dWgtMQ==", signCount: 1, backupEligibility: false, backupState: false,
  userName: "agent", userDisplayName: "agent",
};

interface Page {
  origin: string; loader: string; visible: boolean; hasButton: boolean;
  /** What the authenticator does when the trigger is clicked. */
  onClick?: "register" | "assert" | "nothing";
  /** Called on each getCredentials poll: lets a test navigate mid-flight. */
  onPoll?: (p: Page) => void;
}

function mk(over: Partial<Page> = {}, depsOver: Partial<PasskeyDeps> = {}) {
  const page: Page = { origin: ORIGIN, loader: "L1", visible: true, hasButton: true, onClick: "register", ...over };
  const calls: { method: string; params: any }[] = [];
  const stored: { name: string; origin: string; rec: PasskeyRecord; opts: any }[] = [];
  let creds: any[] = [];
  let authenticators = 0;
  let consents = 0;
  const send: Send = (async (method: string, params: any = {}) => {
    calls.push({ method, params });
    switch (method) {
      case "WebAuthn.enable": case "WebAuthn.disable": return {};
      case "WebAuthn.addVirtualAuthenticator": authenticators++; return { authenticatorId: "A1" };
      case "WebAuthn.removeVirtualAuthenticator": authenticators--; return {};
      case "WebAuthn.addCredential": creds.push({ ...params.credential }); return {};
      case "WebAuthn.getCredentials":
        page.onPoll?.(page);
        return { credentials: creds };
      case "Runtime.evaluate": {
        const e: string = params.expression;
        if (e === "document.visibilityState") return { result: { value: page.visible ? "visible" : "hidden" } };
        if (e.includes(".click()")) {
          if (!page.hasButton) return { result: { value: false } };
          if (page.onClick === "register") creds.push({ ...CRED });
          if (page.onClick === "assert" && creds[0]) creds[0].signCount += 1;
          return { result: { value: true } };
        }
        return { result: {} };
      }
    }
    return {};
  }) as Send;
  const entry: PasskeyEntry = {
    origin: ORIGIN, rpId: "example.com",
    getRecord: () => ({ credentialId: CRED.credentialId, rpId: "example.com", privateKey: PK, userHandle: CRED.userHandle, signCount: 4 }),
  };
  const d: PasskeyDeps = {
    resolveTarget: async () => ({ wsUrl: "ws://stub", url: ORIGIN }),
    withConn: async (_ws, fn) => fn(send),
    getOrigin: async () => page.origin,
    getLoaderId: async () => page.loader,
    lookup: () => entry,
    store: (name, origin, rec, opts) => { stored.push({ name, origin, rec, opts }); },
    confirm: async () => { consents++; return true; },
    sleep: async () => {},
    now: (() => { let t = 0; return () => (t += 100); })(),
    ...depsOver,
  };
  return { d, page, calls, stored, get authenticators() { return authenticators; }, get consents() { return consents; } };
}

const noLeak = (r: unknown) => expect(JSON.stringify(r)).not.toContain(PK);
const methods = (calls: { method: string }[]) => calls.map((c) => c.method);

// ── register ─────────────────────────────────────────────────────────────────

test("register: stores the credential bound to the origin and returns metadata only", async () => {
  const m = mk({}, { lookup: () => null });
  const r = await passkeyRegister({ tabId: "T", name: "ex", origin: ORIGIN, selector: "#register" }, m.d);
  expect(r).toEqual({ saved: true, name: "ex", origin: ORIGIN, rpId: "example.com" });
  noLeak(r);
  expect(m.stored).toHaveLength(1);
  expect(m.stored[0].origin).toBe(ORIGIN);
  expect(m.stored[0].rec.privateKey).toBe(PK);
  expect(m.stored[0].rec.signCount).toBe(1);
  // Only the known fields are persisted.
  expect(Object.keys(m.stored[0].rec).sort()).toEqual(
    ["backupEligibility", "backupState", "credentialId", "privateKey", "rpId", "signCount", "userHandle"]);
  expect(m.authenticators).toBe(0);
  expect(methods(m.calls)).toContain("WebAuthn.disable");
  const add = m.calls.find((c) => c.method === "WebAuthn.addVirtualAuthenticator")!;
  expect(add.params.options).toMatchObject({
    protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true,
  });
});

test("register: origin mismatch refuses before consent and before any WebAuthn call", async () => {
  const m = mk({ origin: "https://evil.example.net" }, { lookup: () => null });
  const r = await passkeyRegister({ tabId: "T", name: "ex", origin: ORIGIN, selector: "#register" }, m.d);
  expect(r).toEqual({ saved: false, reason: "origin_mismatch" });
  expect(m.consents).toBe(0);
  expect(methods(m.calls).some((x) => x.startsWith("WebAuthn."))).toBe(false);
});

test("register: consent denied refuses before any WebAuthn call", async () => {
  const m = mk({}, { lookup: () => null, confirm: async () => false });
  const r = await passkeyRegister({ tabId: "T", name: "ex", origin: ORIGIN, selector: "#register" }, m.d);
  expect(r).toEqual({ saved: false, reason: "user_denied" });
  expect(methods(m.calls).some((x) => x.startsWith("WebAuthn."))).toBe(false);
});

test("register: refuses an existing entry without replace, before the gate", async () => {
  const m = mk();
  const r = await passkeyRegister({ tabId: "T", name: "ex", origin: ORIGIN }, m.d);
  expect(r).toEqual({ saved: false, reason: "exists" });
  expect(m.consents).toBe(0);
});

test("register: bad name and bad origin are refused", async () => {
  const m = mk({}, { lookup: () => null });
  expect(await passkeyRegister({ tabId: "T", name: "a b", origin: ORIGIN }, m.d)).toEqual({ saved: false, reason: "invalid_name" });
  expect(await passkeyRegister({ tabId: "T", name: "ex", origin: "http://example.com" }, m.d)).toEqual({ saved: false, reason: "invalid_origin" });
  expect(await passkeyRegister({ name: "ex", origin: ORIGIN }, m.d)).toEqual({ saved: false, reason: "tab_unavailable" });
});

test("register: hidden tab refuses with tab_not_visible and creates no authenticator", async () => {
  const m = mk({ visible: false }, { lookup: () => null });
  const r = await passkeyRegister({ tabId: "T", name: "ex", origin: ORIGIN, selector: "#register" }, m.d);
  expect(r).toEqual({ saved: false, reason: "tab_not_visible" });
  expect(methods(m.calls)).not.toContain("WebAuthn.addVirtualAuthenticator");
});

test("register: no credential before the deadline is a timeout, and the authenticator is still removed", async () => {
  const m = mk({ onClick: "nothing" }, { lookup: () => null });
  const r = await passkeyRegister({ tabId: "T", name: "ex", origin: ORIGIN, selector: "#register", timeoutMs: 2000 }, m.d);
  expect(r).toEqual({ saved: false, reason: "timeout" });
  expect(m.authenticators).toBe(0);
  expect(m.stored).toHaveLength(0);
});

test("register: missing trigger element is no_trigger", async () => {
  const m = mk({ hasButton: false }, { lookup: () => null });
  const r = await passkeyRegister({ tabId: "T", name: "ex", origin: ORIGIN, selector: "#nope" }, m.d);
  expect(r).toEqual({ saved: false, reason: "no_trigger" });
  expect(m.authenticators).toBe(0);
});

test("register: a credential for a foreign rpId is never stored", async () => {
  const m = mk({ onClick: "nothing" }, { lookup: () => null });
  m.page.onPoll = () => {};
  const orig = m.d.withConn;
  m.d.withConn = async (ws, fn) => orig(ws, async (send) => fn((async (meth: string, p: any) => {
    const r: any = await send(meth, p);
    if (meth === "WebAuthn.getCredentials") return { credentials: [{ ...CRED, rpId: "evil.net" }] };
    return r;
  }) as Send));
  const r = await passkeyRegister({ tabId: "T", name: "ex", origin: ORIGIN, selector: "#r", timeoutMs: 1000 }, m.d);
  // Named at once instead of a timeout; still never stored.
  expect(r).toEqual({ saved: false, reason: "rp_id_mismatch", rpId: "evil.net" });
  expect(m.stored).toHaveLength(0);
});

test("register: a vault write failure is vault_error, never the raw message", async () => {
  const m = mk({}, { lookup: () => null, store: () => { throw new CdpError("vault_error", PK); } });
  const r = await passkeyRegister({ tabId: "T", name: "ex", origin: ORIGIN, selector: "#register" }, m.d);
  expect(r).toEqual({ saved: false, reason: "vault_error" });
  noLeak(r);
});

// ── login ────────────────────────────────────────────────────────────────────

test("login: adds the stored credential, waits for the assertion, persists the new sign count", async () => {
  const m = mk({ onClick: "assert" });
  const r = await passkeyLogin({ tabId: "T", name: "ex", selector: "#login" }, m.d);
  expect(r).toEqual({ used: true });
  noLeak(r);
  const add = m.calls.find((c) => c.method === "WebAuthn.addCredential")!;
  expect(add.params.credential).toMatchObject({ rpId: "example.com", privateKey: PK, isResidentCredential: true, signCount: 4 });
  expect(m.stored[0].rec.signCount).toBe(5);
  expect(m.stored[0].opts).toEqual({ replace: { rpId: "example.com" } });
  expect(m.authenticators).toBe(0);
});

test("login: origin mismatch refuses before consent and before the key is read", async () => {
  let reads = 0;
  const m = mk({ origin: "https://evil.example.net" });
  const base = (await m.d.lookup("ex"))!;
  m.d.lookup = () => ({ ...base, getRecord: () => { reads++; return base.getRecord(); } });
  const r = await passkeyLogin({ tabId: "T", name: "ex", selector: "#login" }, m.d);
  expect(r).toEqual({ used: false, reason: "origin_mismatch" });
  expect(m.consents).toBe(0);
  expect(reads).toBe(0);
  expect(methods(m.calls).some((x) => x.startsWith("WebAuthn."))).toBe(false);
});

test("login: consent denied refuses and reads no key", async () => {
  let reads = 0;
  const m = mk({}, { confirm: async () => false });
  const base = (await m.d.lookup("ex"))!;
  m.d.lookup = () => ({ ...base, getRecord: () => { reads++; return base.getRecord(); } });
  const r = await passkeyLogin({ tabId: "T", name: "ex" }, m.d);
  expect(r).toEqual({ used: false, reason: "user_denied" });
  expect(reads).toBe(0);
});

test("login: not_found, no_origin_binding, vault_locked", async () => {
  expect(await passkeyLogin({ tabId: "T", name: "ex" }, mk({}, { lookup: () => null }).d)).toEqual({ used: false, reason: "not_found" });
  const unbound = mk({}, { lookup: () => ({ origin: "", rpId: "example.com", getRecord: () => { throw new Error("no"); } }) });
  expect(await passkeyLogin({ tabId: "T", name: "ex" }, unbound.d)).toEqual({ used: false, reason: "no_origin_binding" });
  const locked = mk({}, { lookup: () => { throw new CdpError("vault_locked", PK); } });
  const r = await passkeyLogin({ tabId: "T", name: "ex" }, locked.d);
  expect(r).toEqual({ used: false, reason: "vault_locked" });
  noLeak(r);
});

test("login: navigation after consent aborts before addCredential", async () => {
  const m = mk({ onClick: "assert" }, {
    confirm: async () => { m.page.loader = "L2"; return true; },
  });
  const r = await passkeyLogin({ tabId: "T", name: "ex", selector: "#login" }, m.d);
  expect(r).toEqual({ used: false, reason: "navigated_during_consent" });
  expect(methods(m.calls)).not.toContain("WebAuthn.addCredential");
});

test("login: no assertion before the deadline is a timeout; nothing persisted; authenticator removed", async () => {
  const m = mk({ onClick: "nothing" });
  const r = await passkeyLogin({ tabId: "T", name: "ex", selector: "#login", timeoutMs: 1500 }, m.d);
  expect(r).toEqual({ used: false, reason: "timeout" });
  expect(m.stored).toHaveLength(0);
  expect(m.authenticators).toBe(0);
});

test("login: a CDP fault mid-flight still removes the authenticator and leaks nothing", async () => {
  const m = mk({ onClick: "assert" });
  const orig = m.d.withConn;
  m.d.withConn = async (ws, fn) => orig(ws, async (send) => fn((async (meth: string, p: any) => {
    if (meth === "WebAuthn.addCredential") { await send(meth, p); throw new CdpError("cdp_error", PK); }
    return send(meth, p);
  }) as Send));
  const r = await passkeyLogin({ tabId: "T", name: "ex", selector: "#login" }, m.d);
  expect(r).toEqual({ used: false, reason: "tab_unavailable" });
  noLeak(r);
  expect(m.authenticators).toBe(0);
});

test("timeouts are clamped below the ~30 s gateway limit", async () => {
  let waited = 0;
  const m = mk({ onClick: "nothing" }, { sleep: async (ms) => { waited += ms; }, now: (() => { let t = 0; return () => (t += 250); })() });
  const t0 = Date.now();
  await passkeyLogin({ tabId: "T", name: "ex", selector: "#login", timeoutMs: 10 * 60_000 }, m.d);
  expect(Date.now() - t0).toBeLessThan(2000);
  // 25 s cap at 250 ms per tick (now() advances 250 per call): far fewer than 10 min of ticks.
  expect(waited).toBeLessThanOrEqual(25_000);
});

// ── registry ─────────────────────────────────────────────────────────────────

test("passkey tools are registered with strict schemas", () => {
  const names = MANIFEST.map((t) => t.name);
  expect(names).toContain("passkey_register");
  expect(names).toContain("passkey_login");
  expect(typeof TOOLS.passkey_register).toBe("function");
  expect(names).toContain("passkey_decline");
  for (const n of ["passkey_register", "passkey_login", "passkey_decline"]) {
    const s = MANIFEST.find((t) => t.name === n)!.inputSchema as any;
    expect(s.additionalProperties).toBe(false);
    expect(JSON.stringify(s)).not.toContain("privateKey");
  }
});

test("issue #1: a slow Allow shortens the ceremony wait so the call stays inside the budget", async () => {
  let waited = 0;
  let t = 0;
  const m = mk({ onClick: "nothing" }, {
    sleep: async (ms) => { waited += ms; t += ms; },
    now: () => t,
    confirm: async () => { t += 20_000; return true; }, // 20 s to click Allow
  });
  const r = await passkeyLogin({ tabId: "T", name: "ex", selector: "#login", timeoutMs: 20_000 }, m.d);
  expect(r).toEqual({ used: false, reason: "timeout" });
  expect(waited).toBe(5_000); // 25 s budget - 20 s in the dialog
});

// ── hand-off to another origin ─────────────────────────────────────────────────

test("register: a credential for an rpId the origin does not fit is rp_id_mismatch with that rpId, not a timeout", async () => {
  const m = mk({ origin: "https://account.example.org" }, { lookup: () => null });
  const r = await passkeyRegister({ tabId: "T", name: "ex", origin: "https://account.example.org", selector: "#register" }, m.d);
  expect(r).toEqual({ saved: false, reason: "rp_id_mismatch", rpId: "example.com" });
  expect(m.stored).toHaveLength(0);
  expect(m.authenticators).toBe(0);
  noLeak(r);
});

test("register: with rpId, a hand-off credential is saved bound to the origin the ceremony ran on", async () => {
  const m = mk({ origin: "https://account.example.org", onPoll: (p) => { p.origin = "https://login.example.com"; } }, { lookup: () => null });
  const r = await passkeyRegister({ tabId: "T", name: "ex", origin: "https://account.example.org", selector: "#register", rpId: "Example.com" }, m.d);
  expect(r).toEqual({ saved: true, name: "ex", origin: "https://login.example.com", rpId: "example.com" });
  expect(m.stored[0]!.origin).toBe("https://login.example.com");
  noLeak(r);
});

test("register: with rpId and no fitting origin seen, the binding is the rpId's own https origin", async () => {
  const m = mk({ origin: "https://account.example.org" }, { lookup: () => null });
  const r = await passkeyRegister({ tabId: "T", name: "ex", origin: "https://account.example.org", selector: "#register", rpId: "example.com" }, m.d);
  expect(r).toEqual({ saved: true, name: "ex", origin: "https://example.com", rpId: "example.com" });
});

test("register: with rpId, a credential for another rpId is not saved", async () => {
  const m = mk({ origin: "https://account.example.org" }, { lookup: () => null });
  const r = await passkeyRegister({ tabId: "T", name: "ex", origin: "https://account.example.org", selector: "#register", rpId: "login.example.net" }, m.d);
  expect(r).toEqual({ saved: false, reason: "rp_id_mismatch", rpId: "example.com" });
  expect(m.stored).toHaveLength(0);
});

test("register: a bad rpId is refused before anything connects", async () => {
  for (const rpId of ["", "https://example.com", "127.0.0.1", "com", "a..b.com", ".example.com", 7]) {
    const m = mk();
    expect(await passkeyRegister({ tabId: "T", name: "ex", origin: ORIGIN, rpId }, m.d)).toEqual({ saved: false, reason: "invalid_rp_id" });
    expect(m.calls).toHaveLength(0);
  }
});

test("register: the consent names the rpId's host and the start host on a hand-off", async () => {
  const seen: any[] = [];
  const m = mk({ origin: "https://account.example.org" }, { lookup: () => null, confirm: async (...a: any[]) => { seen.push(a); return true; } });
  await passkeyRegister({ tabId: "T", name: "ex", origin: "https://account.example.org", selector: "#register", rpId: "example.com" }, m.d);
  expect(seen[0]).toEqual(["passkey_register", "https://example.com", "ex", "https://account.example.org"]);
  expect(buildKindDialogScript("passkey_register", "https://example.com", "ex", "https://account.example.org"))
    .toContain("Create an agent passkey for example.com, starting on account.example.org, (entry 'ex')?");
  expect(buildKindDialogScript("passkey_register", ORIGIN, "ex", ORIGIN)).toContain(`Create an agent passkey for login.example.com (entry 'ex')?`);
});

test("login: startOrigin gates on the start origin, then the selector hands off", async () => {
  const m = mk({ origin: "https://id.example.org", onClick: "assert" });
  const r = await passkeyLogin({ tabId: "T", name: "ex", selector: "#login", startOrigin: "https://id.example.org" }, m.d);
  expect(r).toEqual({ used: true });
  // Without startOrigin the same tab is refused before consent.
  const m2 = mk({ origin: "https://id.example.org", onClick: "assert" });
  expect(await passkeyLogin({ tabId: "T", name: "ex", selector: "#login" }, m2.d)).toEqual({ used: false, reason: "origin_mismatch" });
  expect(m2.consents).toBe(0);
});

test("login: startOrigin needs a selector and a valid origin; selector and reload are exclusive", async () => {
  expect(await passkeyLogin({ tabId: "T", name: "ex", startOrigin: "https://id.example.org" }, mk().d)).toEqual({ used: false, reason: "start_origin_needs_selector" });
  expect(await passkeyLogin({ tabId: "T", name: "ex", selector: "#l", startOrigin: "http://id.example.org" }, mk().d)).toEqual({ used: false, reason: "invalid_start_origin" });
  expect(await passkeyLogin({ tabId: "T", name: "ex", selector: "#l", reload: true }, mk().d)).toEqual({ used: false, reason: "selector_or_reload" });
});

test("login: reload re-runs a ceremony the page already started", async () => {
  const m = mk({ onClick: "assert" });
  const orig = m.d.withConn;
  m.d.withConn = async (ws, fn) => orig(ws, async (send) => fn((async (meth: string, p: any) => {
    if (meth === "Page.reload") return send("Runtime.evaluate", { expression: "x.click()" });
    return send(meth, p);
  }) as Send));
  expect(await passkeyLogin({ tabId: "T", name: "ex", reload: true }, m.d)).toEqual({ used: true });
});

test("rpId and loopback origin validation", () => {
  expect(normalizeRpId("Login.Example.COM")).toBe("login.example.com");
  expect(normalizeRpId("localhost")).toBe("localhost");
  for (const bad of ["com", "1.2.3.4", "a b.com", "x.com/", "", null]) expect(normalizeRpId(bad)).toBeNull();
  expect(normalizeSaveOrigin("http://idp.example.localhost:8080/x")).toBe("http://idp.example.localhost:8080");
  expect(normalizeSaveOrigin("http://localhost.example.com")).toBeNull();
  expect(normalizeSaveOrigin("http://a..localhost")).toBeNull();
  expect(normalizeSaveOrigin("http://example.com")).toBeNull();
});

// ── passkey_decline ──────────────────────────────────────────────────────────

type DState = { pwd: boolean; req: string; pwdLink: string | null; otherLink: string | null };

function mkDecline(over: { visible?: boolean; states?: DState[] } = {}) {
  const calls: { method: string; params: any }[] = [];
  let authenticators = 0, scripts = 0, i = 0;
  const states = over.states ?? [{ pwd: false, req: "none", pwdLink: null, otherLink: null }];
  const clicks: string[] = [];
  const send: Send = (async (method: string, params: any = {}) => {
    calls.push({ method, params });
    switch (method) {
      case "WebAuthn.addVirtualAuthenticator": authenticators++; return { authenticatorId: "A1" };
      case "WebAuthn.removeVirtualAuthenticator": authenticators--; return {};
      case "Page.addScriptToEvaluateOnNewDocument": scripts++; return { identifier: "S1" };
      case "Page.removeScriptToEvaluateOnNewDocument": scripts--; return {};
      case "Runtime.evaluate": {
        const e: string = params.expression;
        if (e === "document.visibilityState") return { result: { value: over.visible === false ? "hidden" : "visible" } };
        if (e === declineStateExpr()) return { result: { value: states[Math.min(i, states.length - 1)] } };
        const lab = e.match(/txt\(e\)===("[^"]*")/);
        // A fallback click moves the page one state on (a loaded page, not a re-read).
        if (lab) { const l = JSON.parse(lab[1]!); clicks.push(l); i++; return { result: { value: true } }; }
        if (e.includes("#next") || e === "advance") i++;
        if (e.includes(".click()")) return { result: { value: !e.includes("#nope") } };
        return { result: {} };
      }
    }
    return {};
  }) as Send;
  const d: PasskeyDeps = {
    resolveTarget: async () => ({ wsUrl: "ws://stub", url: ORIGIN }),
    withConn: async (_ws, fn) => fn(send),
    getOrigin: async () => ORIGIN, getLoaderId: async () => "L1",
    lookup: () => null, store: () => { throw new Error("decline must not store"); },
    confirm: async () => { throw new Error("decline must not prompt"); },
    sleep: async () => {},
    now: (() => { let t = 0; return () => (t += 100); })(),
  };
  return { d, calls, clicks, get authenticators() { return authenticators; }, get scripts() { return scripts; } };
}

const S = (req: string, otherLink: string | null = null, pwdLink: string | null = null, pwd = false): DState => ({ pwd, req, pwdLink, otherLink });

test("decline: arms before the selector click, walks Other ways then Use your password, and cleans up", async () => {
  const m = mkDecline({ states: [S("none"), S("rejected", "other ways to sign in"), S("rejected", null, "use your password"), S("rejected", null, null, true)] });
  const r = await passkeyDecline({ tabId: "T", selector: "#next" }, m.d);
  expect(r).toEqual({ ok: true, passwordShown: true, passkeyRequest: "rejected", clicked: ["other ways to sign in", "use your password"] });
  const ms = methods(m.calls);
  const nextClick = m.calls.findIndex((c) => c.method === "Runtime.evaluate" && String(c.params.expression).includes("#next"));
  expect(ms.indexOf("WebAuthn.addVirtualAuthenticator")).toBeLessThan(nextClick);
  expect(ms.indexOf("Page.addScriptToEvaluateOnNewDocument")).toBeLessThan(nextClick);
  expect(m.authenticators).toBe(0);
  expect(m.scripts).toBe(0);
  // The authenticator is empty: no credential is ever added.
  expect(ms).not.toContain("WebAuthn.addCredential");
});

test("decline: the probe script is installed with runImmediately and records only fixed words", async () => {
  const m = mkDecline({ states: [S("rejected", null, null, true)] });
  await passkeyDecline({ tabId: "T", reload: true }, m.d);
  const add = m.calls.find((c) => c.method === "Page.addScriptToEvaluateOnNewDocument")!;
  expect(add.params).toEqual({ source: WEBAUTHN_PROBE, runImmediately: true });
  expect(methods(m.calls)).toContain("Page.reload");
  expect(WEBAUTHN_PROBE).not.toMatch(/e\.message|e\.name|credential\.id|rawId/);
});

test("decline: toPassword:false stops at the first fallback link without clicking", async () => {
  const m = mkDecline({ states: [S("rejected", "other ways to sign in")] });
  expect(await passkeyDecline({ tabId: "T", reload: true, toPassword: false }, m.d))
    .toEqual({ ok: true, passwordShown: false, passkeyRequest: "rejected", clicked: [] });
});

test("decline: a page that never asks for a passkey times out as no_passkey_request; a stuck one as passkey_still_pending", async () => {
  expect((await passkeyDecline({ tabId: "T", timeoutMs: 1000 }, mkDecline().d)).reason).toBe("no_passkey_request");
  expect((await passkeyDecline({ tabId: "T", timeoutMs: 1000 }, mkDecline({ states: [S("pending")] }).d)).reason).toBe("passkey_still_pending");
});

test("decline: a page that keeps showing fallback links stops after a bounded number of clicks", async () => {
  const m = mkDecline({ states: [S("rejected", "other ways to sign in")] });
  const r = await passkeyDecline({ tabId: "T", reload: true, timeoutMs: 20_000 }, m.d);
  expect(r.ok).toBe(false);
  expect(r.reason).toBe("no_password_after_fallback");
  expect(m.clicks.length).toBeLessThanOrEqual(4);
});

test("decline: refusals: hidden tab, missing trigger, selector with reload, bad tab ref; each leaves nothing armed", async () => {
  const hidden = mkDecline({ visible: false });
  expect((await passkeyDecline({ tabId: "T", reload: true }, hidden.d)).reason).toBe("tab_not_visible");
  expect(methods(hidden.calls)).not.toContain("WebAuthn.addVirtualAuthenticator");
  const nope = mkDecline();
  expect((await passkeyDecline({ tabId: "T", selector: "#nope" }, nope.d)).reason).toBe("no_trigger");
  expect(nope.authenticators).toBe(0);
  expect(nope.scripts).toBe(0);
  expect((await passkeyDecline({ tabId: "T", selector: "#a", reload: true }, mkDecline().d)).reason).toBe("selector_or_reload");
  expect((await passkeyDecline({}, mkDecline().d)).reason).toBe("tab_unavailable");
});

test("decline: a passkey the page could use is reported, not walked past", async () => {
  const r = await passkeyDecline({ tabId: "T", reload: true }, mkDecline({ states: [S("resolved")] }).d);
  expect(r).toEqual({ ok: false, passwordShown: false, passkeyRequest: "resolved", clicked: [], reason: "passkey_used" });
});
