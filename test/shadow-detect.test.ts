// Issue #13: a password box inside an OPEN shadow root.
//
// The shipped expressions run against a small shim (tags, attributes, open or
// closed roots), so the real serialized strings are under test. The live
// browser proof is test/live-shadow-login.ts.
import { expect, test } from "bun:test";
import { DEEP_DETECT_EXPR, DETECT_EXPR, PIERCE_FN, chooseFields, detectLoginFields } from "../src/inject.ts";
import type { Send } from "../src/cdp.ts";

class N {
  shadowRoot: R | null = null;
  attrs: Record<string, string>;
  constructor(public tag: string, attrs: Record<string, string> = {}, public kids: N[] = [], public p: { w?: number; opacity?: string } = {}) {
    this.attrs = { ...attrs };
  }
  get tagName() { return this.tag.toUpperCase(); }
  get type() { return this.attrs.type ?? "text"; }
  get offsetParent() { return {}; }
  getBoundingClientRect() { return { width: this.p.w ?? 120, height: 24 }; }
  setAttribute(k: string, v: string) { this.attrs[k] = v; }
  getAttribute(k: string) { return this.attrs[k] ?? null; }
  matches(sel: string) { return sel.split(",").some((s) => s.trim() === this.tag); }
}
/** A root (document or shadow root): querySelectorAll walks its own light tree only, in document order. */
class R {
  constructor(public kids: N[]) {}
  tree(): N[] { const out: N[] = []; const go = (ns: N[]) => { for (const n of ns) { out.push(n); go(n.kids); } }; go(this.kids); return out; }
  querySelectorAll(sel: string): N[] {
    if (sel === "*") return this.tree();
    if (sel === "input") return this.tree().filter((n) => n.tag === "input");
    const a = sel.match(/^\[([\w-]+)="([^"]+)"\]$/);
    if (a) return this.tree().filter((n) => n.attrs[a[1]] === a[2]);
    throw new Error(`unsupported ${sel}`);
  }
  querySelector(sel: string) { return this.querySelectorAll(sel)[0] ?? null; }
}
const style = (e: N) => ({ visibility: "visible", display: "block", opacity: e.p.opacity ?? "1" });
const run = (expr: string, doc: R) => new Function("document", "getComputedStyle", `return ${expr}`)(doc, style);
const pierce = (sel: string, doc: R) => new Function("document", "sel", `return (${PIERCE_FN})(sel)`)(doc, sel);

/** light: <input email> <x-password #(open root: <input password>)> <button> */
function shadowPage(mode: "open" | "closed" = "open") {
  const user = new N("input", { type: "email", id: "user" });
  const inner = new N("input", { type: "password", id: "inner" });
  const host = new N("x-password", { id: "host" });
  host.shadowRoot = mode === "open" ? new R([new N("label", {}, [inner])]) : null;
  return { doc: new R([new N("form", {}, [user, host, new N("button")])]), user, inner, host };
}

test("#13 RED witness: the shallow pass sees no password inside an open shadow root", () => {
  const { doc } = shadowPage();
  expect(chooseFields(run(DETECT_EXPR, doc))).toEqual({});
});

test("#13: the deep pass finds the shadow password AND the light username before it", () => {
  const { doc, inner, user } = shadowPage();
  const chosen = chooseFields(run(DEEP_DETECT_EXPR, doc));
  expect(chosen.pass).toBeDefined();
  expect(chosen.user).toBeDefined();
  expect(pierce(chosen.pass!, doc)).toBe(inner);
  expect(pierce(chosen.user!, doc)).toBe(user);
});

test("#13: composed-tree order: a text box AFTER the shadow host is not the username", () => {
  const { doc, user } = shadowPage();
  doc.kids[0].kids.push(new N("input", { type: "text", id: "promo" })); // after the password host
  const chosen = chooseFields(run(DEEP_DETECT_EXPR, doc));
  expect(pierce(chosen.user!, doc)).toBe(user);
});

test("#13: a username inside its OWN shadow root, before the password, is chosen", () => {
  const { doc } = shadowPage();
  const uhost = new N("x-email");
  const uinner = new N("input", { type: "email", id: "uinner" });
  uhost.shadowRoot = new R([uinner]);
  doc.kids[0].kids.splice(0, 1, uhost);
  const chosen = chooseFields(run(DEEP_DETECT_EXPR, doc));
  expect(pierce(chosen.user!, doc)).toBe(uinner);
});

test("#13: no stamp collision: a light input stamped by the shallow pass never shadows a deep stamp", () => {
  const { doc, inner } = shadowPage();
  run(DETECT_EXPR, doc);                     // stamps light inputs i0..
  const chosen = chooseFields(run(DEEP_DETECT_EXPR, doc));
  expect(chosen.pass!.startsWith('[data-apinj="d')).toBe(true);
  expect(pierce(chosen.pass!, doc)).toBe(inner);
});

test("#13: a CLOSED shadow root stays unreachable: still no password, no guess", () => {
  const { doc } = shadowPage("closed");
  expect(chooseFields(run(DEEP_DETECT_EXPR, doc)).pass).toBeUndefined();
});

test("#13: two visible shadow password boxes refuse as ambiguous", () => {
  const { doc } = shadowPage();
  const h2 = new N("x-password");
  h2.shadowRoot = new R([new N("input", { type: "password" })]);
  doc.kids[0].kids.push(h2);
  expect(chooseFields(run(DEEP_DETECT_EXPR, doc))).toEqual({ ambiguous: true });
});

test("#13: a hidden (opacity:0) shadow decoy is skipped, the visible one chosen", () => {
  const { doc, inner } = shadowPage();
  const decoy = new N("x-password");
  decoy.shadowRoot = new R([new N("input", { type: "password" }, [], { opacity: "0" })]);
  doc.kids[0].kids.unshift(decoy);
  const chosen = chooseFields(run(DEEP_DETECT_EXPR, doc));
  expect(pierce(chosen.pass!, doc)).toBe(inner);
});

const sendFor = (doc: R) => {
  const exprs: string[] = [];
  const send = (async (method: string, params: any) => {
    expect(method).toBe("Runtime.evaluate");
    exprs.push(params.expression);
    return { result: { value: run(params.expression, doc) } };
  }) as Send;
  return { send, exprs };
};

test("#13: detectLoginFields falls back to the deep pass only when the light DOM has no password", async () => {
  const { doc, inner } = shadowPage();
  const { send, exprs } = sendFor(doc);
  const got = await detectLoginFields(send);
  expect(exprs).toEqual([DETECT_EXPR, DEEP_DETECT_EXPR]);
  expect(pierce(got.pass!, doc)).toBe(inner);
});

test("#13: a light-DOM password page issues ONLY the shallow pass (unchanged behaviour)", async () => {
  const pw = new N("input", { type: "password" });
  const doc = new R([new N("input", { type: "email" }), pw]);
  const h = new N("x-password");
  h.shadowRoot = new R([new N("input", { type: "password" })]); // would be ambiguous if widened
  doc.kids.push(h);
  const { send, exprs } = sendFor(doc);
  expect(await detectLoginFields(send)).toEqual({ user: '[data-apinj="i0"]', pass: '[data-apinj="i1"]' });
  expect(exprs).toEqual([DETECT_EXPR]);
});

test("#13: an identifier-first page (no password anywhere) keeps the shallow username answer", async () => {
  const doc = new R([new N("input", { type: "email" })]);
  const { send } = sendFor(doc);
  expect(await detectLoginFields(send)).toEqual({});
});
