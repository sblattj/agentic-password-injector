import { expect, test } from "bun:test";
import { RESTORE_PASSWORD_EXPR, markPasswordExpr, withPasswordField } from "../src/submit.ts";

// withPasswordField must stamp the field before the body and restore type=password
// on EVERY exit: a normal return, a refusal result, and a throw. A send that
// itself fails (page gone) must not mask the body's own outcome.

function recorder(failSend = false) {
  const exprs: string[] = [];
  const send = (async (_m: string, p?: { expression?: string }) => {
    exprs.push(p?.expression ?? "");
    if (failSend) throw new Error("target closed");
    return { result: { value: 0 } };
  }) as any;
  return { exprs, send };
}

test("normal return: mark first, restore last", async () => {
  const r = recorder();
  const out = await withPasswordField(r.send, "#pw", async () => ({ filled: true }));
  expect(out).toEqual({ filled: true });
  expect(r.exprs[0]).toBe(markPasswordExpr("#pw"));
  expect(r.exprs.at(-1)).toBe(RESTORE_PASSWORD_EXPR);
});

test("refusal result: still restored", async () => {
  const r = recorder();
  const out = await withPasswordField(r.send, "#pw", async () => ({ filled: false, reason: "navigated" }));
  expect(out).toEqual({ filled: false, reason: "navigated" });
  expect(r.exprs.at(-1)).toBe(RESTORE_PASSWORD_EXPR);
});

test("throw inside the body: restored, and the original error surfaces", async () => {
  const r = recorder();
  await expect(withPasswordField(r.send, "#pw", async () => { throw new Error("boom"); })).rejects.toThrow("boom");
  expect(r.exprs.at(-1)).toBe(RESTORE_PASSWORD_EXPR);
});

test("a send that fails (page gone) does not replace the body's result", async () => {
  const r = recorder(true);
  const out = await withPasswordField(r.send, "#pw", async () => 7);
  expect(out).toBe(7);
  expect(r.exprs).toEqual([markPasswordExpr("#pw"), RESTORE_PASSWORD_EXPR]);
});

test("restore expression never reads a field value", () => {
  expect(RESTORE_PASSWORD_EXPR).not.toMatch(/\.value/);
});
