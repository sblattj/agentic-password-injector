// Issue #17: a code that sits far below "code:" because of blank, indented lines
// in the text/plain part. Every case runs the whole path: Gmail JSON -> text ->
// extraction -> fill_email_code. All messages are made up.
import { afterAll, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Send } from "../src/cdp.ts";
import { gmailSource } from "../src/codes/gmail.ts";
import { fillEmailCode, type CodeDeps, type Deps } from "../src/tools.ts";

const dir = mkdtempSync(join(tmpdir(), "apinj-padded-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));
const NOW = Date.parse("2026-11-20T12:00:00Z");
const tok = join(dir, "tok.json");
writeFileSync(tok, JSON.stringify({ token: "fake-access", expiry: "2026-11-20T13:00:00Z" }));

const ORIGIN = "https://login.example.com";
const b64u = (s: string) => Buffer.from(s, "utf8").toString("base64url");
const plain = (s: string) => ({ mimeType: "text/plain", body: { data: b64u(s) } });
const html = (s: string) => ({ mimeType: "text/html", body: { data: b64u(s) } });
const alt = (...parts: unknown[]) => ({ mimeType: "multipart/alternative", parts });

/** Run fill_email_code against a mailbox holding these payloads; returns the result and what was typed. */
async function run(payloads: Record<string, unknown>[], subject = "Hello from Example", at = NOW - 5_000) {
  const typed: string[] = [];
  const f = (async (u: RequestInfo | URL) => {
    const url = String(u);
    if (url.includes("/messages?")) return Response.json({ messages: payloads.map((_, i) => ({ id: String(i) })) });
    const i = Number(url.split("/messages/")[1]!.split("?")[0]);
    return Response.json({
      internalDate: String(at),
      payload: { headers: [{ name: "Subject", value: subject }, { name: "From", value: "noreply@example.com" }], ...payloads[i] },
    });
  }) as unknown as typeof fetch;
  const send: Send = (async () => ({ result: {} })) as Send;
  const d = {
    resolveCredential: async () => ({ cred: { origin: ORIGIN, username: "agent", getSecret: () => "pw" }, backend: "keychain" }),
    resolveTarget: async () => ({ wsUrl: "ws://stub", url: ORIGIN }),
    withConn: async (_ws: string, fn: (s: Send) => unknown) => fn(send),
    getOrigin: async () => ORIGIN,
    getLoaderId: async () => "L1",
    typeIntoField: async (_s: Send, _sel: string, value: string) => { typed.push(value); },
  } as unknown as Deps;
  const c: CodeDeps = {
    usedCodes: new Map(),
    sms: () => { throw new Error("not used"); },
    email: () => gmailSource({ tokenFile: tok, fetch: f, now: () => NOW }),
    sleep: async () => {},
    now: () => NOW,
    confirm: async () => true,
  };
  const r = await fillEmailCode({ tabId: "T", domain: "example.com", selector: "#code", timeoutMs: 0 }, d, c);
  return { r, typed };
}

const PAD = "\r\n        ".repeat(9); // 90 characters, nothing visible
const CSS = "body { margin: 0; } .box { width: 600px; }\r\n";
const FOOTER = `${PAD}Example Inc, 1200 Main St\r\nSpringfield, IL 62704`;

describe("issue #17: code padded away from its keyword", () => {
  test("control: the same email without the padding fills", async () => {
    const { r, typed } = await run([plain(`${CSS}Your verification code:\r\n482913\r\n${FOOTER}`)]);
    expect(r).toEqual({ filled: true });
    expect(typed).toEqual(["482913"]);
  });

  test("blank indented lines between 'code:' and the digits: fills", async () => {
    const { r, typed } = await run([plain(`${CSS}Your verification code:${PAD}482913${PAD}This code expires soon.${FOOTER}`)]);
    expect(r).toEqual({ filled: true });
    expect(typed).toEqual(["482913"]);
  });

  test("the padded code wins over a number near a later keyword", async () => {
    const { typed } = await run([plain(`Your code:${PAD}482913${PAD}Sign in help: Springfield, IL 62704`)]);
    expect(typed).toEqual(["482913"]);
  });

  test("a blank text/plain part falls back to the HTML part", async () => {
    const { typed } = await run([alt(plain(" \r\n "), html("<p>Your code is <b>482913</b></p>"))]);
    expect(typed).toEqual(["482913"]);
  });
});

describe("issue #17: padding does not turn other numbers into codes", () => {
  const refused: [string, string][] = [
    ["order number on a labelled line", `Sign in to see it.${PAD}Order 4471920 has shipped`],
    ["ZIP in an address", `Questions about security?${PAD}Springfield, IL 62704`],
    ["phone number alone on its line", `Lost your code?${PAD}555-123-4567${PAD}Bye`],
    ["phone number in parentheses", `Lost your code?${PAD}(555) 123-4567${PAD}Bye`],
    ["number alone, keyword only after it", `Order${PAD}4471920${PAD}Sign in to see it.`],
    ["number alone, more than 40 visible characters after the keyword", `Sign in to your account to see the full details of this delivery:${PAD}4471920`],
    ["digits split over padded lines", `Your code:${PAD}482${PAD}913`],
    ["code bound to another site", `Your code:${PAD}482913${PAD}\r\n@other.example.net #482913`],
  ];
  for (const [name, body] of refused) {
    test(name, async () => {
      const { r, typed } = await run([plain(body)]);
      expect(typed).toEqual([]);
      expect(r).toEqual({ filled: false, reason: "no_code", detail: "no_code_in_messages" });
    });
  }
});

describe("issue #17: no_code says which step came up empty", () => {
  test("empty mailbox: no_message", async () => {
    expect((await run([])).r).toEqual({ filled: false, reason: "no_code", detail: "no_message" });
  });
  test("only a message older than the window: no_message", async () => {
    const { r } = await run([plain("Your code is 482913")], "Hello", NOW - 5 * 60_000);
    expect(r).toEqual({ filled: false, reason: "no_code", detail: "no_message" });
  });
  test("a message without a code: no_code_in_messages, and no message text", async () => {
    const { r } = await run([plain("Lunch on Friday?")], "Plans");
    expect(r).toEqual({ filled: false, reason: "no_code", detail: "no_code_in_messages" });
  });
});
