// The IdP's passkey detour, walked with the REAL page expressions (stateExpr, clickExpr,
// pickExpr, backExpr) evaluated against a small fake DOM shaped like the captured markup:
// bridge/fido (icon-only Back) -> reprocess (Pick an account) -> fido/get (Sign in another way)
// -> resume (Choose a way to sign in: Use my password) -> password -> code.
import { expect, test } from "bun:test";
import * as D from "../src/accounts/drive.ts";
import type { DriverDeps, PageState } from "../src/accounts/drive.ts";

const MS = "https://login.example.com", MSO = "https://login.example.net", APPROVE = "https://portal.example.org";
const USER = "me@example.com";

type El = { tag: string; attrs: Record<string, string>; text: string; type?: string; value?: string; go?: string };
type Page = { origin: string; path: string; body: string; els: El[] };

const back = (go: string): El => ({ tag: "button", attrs: { id: "idBtn_Back", type: "button", "aria-label": "Back" }, text: "", type: "button", go });

const PAGES: Record<string, Page> = {
  bridge: { origin: MS, path: "/organizations/bridge/fido", body: "Face, fingerprint, PIN or security key", els: [back("picker")] },
  picker: {
    origin: MSO, path: "/organizations/reprocess", body: `Pick an account\n${USER}\nUse another account`,
    els: [
      { tag: "div", attrs: { "data-test-id": USER, role: "button" }, text: USER, go: "@pick" },
      { tag: "div", attrs: { role: "button" }, text: "Use another account", go: "bad:other" },
    ],
  },
  fidoget: {
    origin: MS, path: "/common/fido/get", body: "Face, fingerprint, PIN or security key\nSign in another way",
    els: [
      { tag: "a", attrs: { id: "idA_PWD_SwitchToCredPicker", href: "#" }, text: "Sign in another way", go: "resume" },
      back("bad:fidoget-back"),
      { tag: "input", attrs: { id: "idSIButton9", type: "submit" }, text: "", type: "submit", value: "Next", go: "bad:passkey-submit" },
    ],
  },
  resume: {
    origin: MSO, path: "/common/resume", body: "Choose a way to sign in\nFace, fingerprint, PIN or security key\nUse my password",
    els: [
      { tag: "div", attrs: { class: "table", tabindex: "0", role: "button" }, text: "\t\nFace, fingerprint, PIN or security key", go: "bad:passkey-way" },
      { tag: "div", attrs: { class: "table", tabindex: "0", role: "button" }, text: "\t\nUse my password", go: "password" },
    ],
  },
  password: {
    origin: MSO, path: "/common/login", body: "Enter password",
    els: [
      { tag: "input", attrs: { type: "password", name: "passwd" }, text: "", type: "password" },
      { tag: "input", attrs: { type: "submit", id: "idSIButton9" }, text: "", type: "submit", value: "Sign in", go: "otp" },
    ],
  },
  otp: {
    origin: MSO, path: "/common/SAS/ProcessAuth", body: "Enter code",
    els: [
      { tag: "input", attrs: { type: "tel", name: "otc", autocomplete: "one-time-code" }, text: "", type: "tel" },
      { tag: "input", attrs: { type: "submit", id: "idSubmit_SAOTCC_Continue" }, text: "", type: "submit", value: "Verify", go: "approved" },
    ],
  },
  approved: { origin: APPROVE, path: "/", body: "Request approved", els: [] },
};

/** One simple selector: tag, [attr], [attr=val], #id, combined (tag[attr=val]). */
function matches(e: El, sel: string): boolean {
  const m = sel.trim().match(/^([a-z]*)(#[\w-]+)?((?:\[[^\]]+\])*)$/i);
  if (!m) return false;
  const [, tag, id, attrs] = m;
  if (tag && tag.toLowerCase() !== e.tag) return false;
  if (id && e.attrs.id !== id.slice(1)) return false;
  for (const a of attrs!.match(/\[[^\]]+\]/g) ?? []) {
    const [k, v] = a.slice(1, -1).split("=");
    if (!(k! in e.attrs)) return false;
    if (v !== undefined && e.attrs[k!] !== v.replace(/^['"]|['"]$/g, "")) return false;
  }
  return true;
}

function site(start: string) {
  let at = start;
  const clicks: string[] = [];
  const nodes = new Map<El, any>();
  const node = (e: El, onClick: () => void) => {
    if (!nodes.has(e)) nodes.set(e, {
      tagName: e.tag.toUpperCase(), innerText: e.text, type: e.type, value: e.value, name: e.attrs.name, autocomplete: e.attrs.autocomplete,
      getAttribute: (k: string) => (k in e.attrs ? e.attrs[k] : null), getBoundingClientRect: () => ({ width: 24, height: 24 }),
      click: onClick,
    });
    return nodes.get(e);
  };
  const run = <T>(expr: string): T => {
    const p = PAGES[at]!;
    const document = {
      body: { innerText: p.body },
      querySelectorAll: (sel: string) => p.els.filter((e) => sel.split(",").some((s) => matches(e, s)))
        .map((e) => node(e, () => { clicks.push(`${at}:${e.attrs.id ?? e.text.trim().toLowerCase()}`); if (e.go && e.go !== "@pick") at = e.go; })),
    };
    return new Function("document", "location", `return ${expr}`)(document, { origin: p.origin, pathname: p.path }) as T;
  };
  return { run, clicks, page: () => at, set: (p: string) => { at = p; } };
}

function deps(s: ReturnType<typeof site>) {
  let t = 0, bridges = 0;
  const fills: string[] = [], logs: string[] = [];
  const backExpr = (D as Record<string, unknown>).backExpr as (() => string) | undefined;
  const d: DriverDeps = {
    state: async () => s.run<PageState>(D.stateExpr([...new Set([...D.SIGNIN_BUTTONS, ...D.APPROVE_BUTTONS])])),
    fill: async (f) => { fills.push(f); return { filled: true }; },
    totp: async () => { fills.push("totp"); return { filled: true }; },
    click: async (x) => s.run<boolean>(D.clickExpr(x)),
    pick: async (u) => {
      const r = s.run<"tile" | "other" | false>(D.pickExpr(u));
      // The first pick lands on the bridge page, the next one on fido/get.
      if (r === "tile") s.set(bridges++ === 0 ? "bridge" : "fidoget");
      return r;
    },
    sleep: async (ms) => { t += ms; }, now: () => t, finished: () => s.page() === "approved", log: (l) => logs.push(l),
  };
  if (backExpr) d.back = async () => s.run<boolean>(backExpr());
  return { d, fills, logs };
}

const OPTS = { signinOrigin: MSO, signinAltOrigins: [MS], approveOrigins: [APPROVE], timeoutMs: 600_000, hasTotp: true, expectUser: USER };

test("captured markup: each page gets the expected kind", () => {
  const s = site("bridge");
  const kind = (p: string) => (s.set(p), s.run<PageState>(D.stateExpr(D.SIGNIN_BUTTONS)).kind);
  expect(kind("bridge")).toBe("bridge");
  expect(kind("picker")).toBe("picker");
  expect(kind("fidoget")).toBe("passkey");
  expect(kind("resume")).toBe("credpicker");
  expect(kind("password")).toBe("password");
  expect(kind("otp")).toBe("otp");
});

test("captured markup: the bridge page's icon-only Back has no text, so clickExpr('back') cannot reach it", () => {
  const s = site("bridge");
  expect(s.run<boolean>(D.clickExpr("back"))).toBe(false);
  expect(s.page()).toBe("bridge");
});

test("backExpr clicks the bridge page's icon-only Back (aria-label / #idBtn_Back)", () => {
  const backExpr = (D as Record<string, unknown>).backExpr as (() => string) | undefined;
  expect(typeof backExpr).toBe("function");
  const s = site("bridge");
  expect(s.run<boolean>(backExpr!())).toBe(true);
  expect(s.page()).toBe("picker");
});

test("backExpr refuses on any page but the bridge, so fido/get's Back is never pressed", () => {
  const backExpr = (D as Record<string, unknown>).backExpr as (() => string) | undefined;
  expect(typeof backExpr).toBe("function");
  const s = site("fidoget");
  expect(s.run<boolean>(backExpr!())).toBe(false);
  expect(s.page()).toBe("fidoget");
  expect(s.clicks).toEqual([]);
});

test("captured markup: 'Sign in another way' is the fido/get link and 'Use my password' the resume tile", () => {
  const s = site("fidoget");
  expect(s.run<boolean>(D.clickExpr("sign in another way"))).toBe(true);
  expect(s.page()).toBe("resume");
  expect(s.run<boolean>(D.clickExpr("use my password"))).toBe(true);
  expect(s.page()).toBe("password");
});

test("drive over the captured markup: bridge Back, same account, Sign in another way, Use my password, password, code", async () => {
  const s = site("picker");
  const { d, fills, logs } = deps(s);
  const r = await D.drive(d, OPTS);
  expect(r).toEqual({ ok: true });
  expect(s.clicks).toEqual([
    `picker:${USER}`, "bridge:idBtn_Back", `picker:${USER}`, "fidoget:idA_PWD_SwitchToCredPicker",
    "resume:use my password", "password:idSIButton9", "otp:idSubmit_SAOTCC_Continue",
  ]);
  expect(fills).toEqual(["password", "totp"]);
  expect(s.clicks.some((c) => c.includes("bad:") || c.startsWith("fidoget:idBtn_Back") || c.startsWith("fidoget:idSIButton9"))).toBe(false);
  expect(logs.join("\n")).not.toMatch(/no Back button yet/);
});
