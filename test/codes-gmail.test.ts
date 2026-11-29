import { afterAll, describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gmailSource, tokenFiles } from "../src/codes/gmail.ts";
import { delimiter } from "node:path";
import { CdpError } from "../src/cdp.ts";

const dir = mkdtempSync(join(tmpdir(), "apinj-gmail-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

const REFRESH = "refresh-SECRET-abc";
const OLD_ACCESS = "access-SECRET-old";
const NEW_ACCESS = "access-SECRET-new";
const NOW = Date.parse("2026-11-20T12:00:00Z");

function tokenFile(over: Record<string, unknown> = {}): string {
  const p = join(dir, `tok-${Math.random().toString(36).slice(2)}.json`);
  writeFileSync(
    p,
    JSON.stringify({
      client_id: "cid",
      client_secret: "csecret-SECRET",
      refresh_token: REFRESH,
      token: OLD_ACCESS,
      expiry: "2026-11-20T11:00:00", // no Z: UTC, expired
      token_uri: "https://oauth2.example.test/token",
      ...over,
    }),
  );
  return p;
}

const b64u = (s: string) => Buffer.from(s, "utf8").toString("base64url");

function fakeFetch(messages: Record<string, unknown>, opts: { status?: number } = {}) {
  const urls: string[] = [];
  const auth: (string | null)[] = [];
  const f = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    urls.push(url);
    auth.push(new Headers(init?.headers).get("authorization"));
    if (opts.status) return new Response("{}", { status: opts.status });
    if (url.startsWith("https://oauth2.example.test/token"))
      return Response.json({ access_token: NEW_ACCESS, expires_in: 3600 });
    if (url.includes("/messages?"))
      return Response.json({ messages: Object.keys(messages).map((id) => ({ id })) });
    const id = decodeURIComponent(url.split("/messages/")[1]!.split("?")[0]!);
    return Response.json(messages[id]);
  }) as unknown as typeof fetch;
  return { f, urls, auth };
}

const msg = (at: number, subject: string, payload: Record<string, unknown>) => ({
  internalDate: String(at),
  payload: { headers: [{ name: "Subject", value: subject }, { name: "From", value: "Acme <noreply@acme.test>" }], ...payload },
});

describe("gmailSource", () => {
  test("unset env and no tokenFile -> email_source_unavailable", async () => {
    const saved = process.env.APINJ_GMAIL_TOKEN_FILE;
    delete process.env.APINJ_GMAIL_TOKEN_FILE;
    try {
      const err = await gmailSource().fetchSince(0).catch((e) => e);
      expect(err).toBeInstanceOf(CdpError);
      expect(err.code).toBe("email_source_unavailable");
    } finally {
      if (saved !== undefined) process.env.APINJ_GMAIL_TOKEN_FILE = saved;
    }
  });

  test("missing file -> email_source_unavailable", async () => {
    const err = await gmailSource({ tokenFile: join(dir, "absent.json") }).fetchSince(0).catch((e) => e);
    expect(err.code).toBe("email_source_unavailable");
  });

  test("refreshes when expired, file unchanged, newer first, multipart parsed", async () => {
    const file = tokenFile();
    const before = readFileSync(file, "utf8");
    const since = NOW - 60_000;
    const { f, urls, auth } = fakeFetch({
      a: msg(NOW - 30_000, "Older", { mimeType: "text/plain", body: { data: b64u("Your code is 111222") } }),
      b: msg(NOW - 10_000, "Newer", {
        mimeType: "multipart/alternative",
        parts: [
          { mimeType: "text/html", body: { data: b64u("<p>html 999999</p>") } },
          {
            mimeType: "multipart/mixed",
            parts: [{ mimeType: "text/plain", body: { data: b64u("Use 333444 to sign in") } }],
          },
        ],
      }),
      c: msg(NOW - 120_000, "Too old", { mimeType: "text/plain", body: { data: b64u("x 555666") } }),
      d: msg(NOW - 5_000, "Html only", {
        mimeType: "multipart/alternative",
        parts: [{ mimeType: "text/html", body: { data: b64u("<div>Code: <b>777888</b><style>p{}</style></div>") } }],
      }),
    });
    const got = await gmailSource({ tokenFile: file, fetch: f, now: () => NOW }).fetchSince(since);
    expect(got.map((m) => m.body)).toEqual([
      "Html only\nCode: 777888",
      "Newer\nUse 333444 to sign in",
      "Older\nYour code is 111222",
    ]);
    expect(got[0]!.sender).toBe("Acme <noreply@acme.test>");
    expect(got.map((m) => m.at)).toEqual([NOW - 5_000, NOW - 10_000, NOW - 30_000]);
    expect(urls[0]).toStartWith("https://oauth2.example.test/token");
    const list = urls.find((u) => u.includes("/messages?"))!;
    const q = decodeURIComponent(new URL(list).searchParams.get("q")!);
    expect(q).toBe(`after:${Math.floor((since - 1000) / 1000)} newer_than:1d`);
    expect(new URL(list).searchParams.get("maxResults")).toBe("10");
    expect(urls.some((u) => u.includes("format=full"))).toBe(true);
    expect(auth.filter((a) => a).every((a) => a === `Bearer ${NEW_ACCESS}`)).toBe(true);
    expect(readFileSync(file, "utf8")).toBe(before);
  });

  test("valid token is used without a refresh", async () => {
    const file = tokenFile({ expiry: "2026-11-20T13:00:00Z" });
    const { f, urls, auth } = fakeFetch({});
    await gmailSource({ tokenFile: file, fetch: f, now: () => NOW }).fetchSince(0);
    expect(urls.some((u) => u.includes("oauth2"))).toBe(false);
    expect(auth[0]).toBe(`Bearer ${OLD_ACCESS}`);
  });

  test("HTTP 401 -> email_source_error with no token in the message", async () => {
    const file = tokenFile({ expiry: "2026-11-20T13:00:00Z" });
    const { f } = fakeFetch({}, { status: 401 });
    const err = await gmailSource({ tokenFile: file, fetch: f, now: () => NOW }).fetchSince(0).catch((e) => e);
    expect(err).toBeInstanceOf(CdpError);
    expect(err.code).toBe("email_source_error");
    for (const s of [REFRESH, OLD_ACCESS, NEW_ACCESS, "csecret-SECRET"]) expect(String(err.message)).not.toContain(s);
  });

  test("failed refresh and network throw -> email_source_error, no secrets", async () => {
    const file = tokenFile();
    const boom = (async () => {
      throw new Error(`network down ${REFRESH}`);
    }) as unknown as typeof fetch;
    const err = await gmailSource({ tokenFile: file, fetch: boom, now: () => NOW }).fetchSince(0).catch((e) => e);
    expect(err.code).toBe("email_source_error");
    expect(String(err.message)).not.toContain(REFRESH);
  });

  test("corrupt token file -> email_source_error", async () => {
    const p = join(dir, "bad.json");
    writeFileSync(p, "{not json");
    const err = await gmailSource({ tokenFile: p }).fetchSince(0).catch((e) => e);
    expect(err.code).toBe("email_source_error");
  });
});

describe("gmailSource with several mailboxes", () => {
  // Each mailbox has its own valid access token; the fake serves the messages
  // of whichever mailbox the bearer token belongs to.
  function mailboxFetch(boxes: Record<string, Record<string, unknown>>, dead: string[] = []) {
    const auth: string[] = [];
    const f = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const bearer = (new Headers(init?.headers).get("authorization") ?? "").replace("Bearer ", "");
      auth.push(bearer);
      if (dead.includes(bearer)) return new Response("{}", { status: 401 });
      const box = boxes[bearer];
      if (!box) return new Response("{}", { status: 403 });
      if (url.includes("/messages?")) return Response.json({ messages: Object.keys(box).map((id) => ({ id })) });
      const id = decodeURIComponent(url.split("/messages/")[1]!.split("?")[0]!);
      return Response.json(box[id]);
    }) as unknown as typeof fetch;
    return { f, auth };
  }
  const valid = (token: string) => tokenFile({ token, expiry: "2026-11-20T13:00:00Z" });
  const plain = (at: number, subject: string, text: string) =>
    msg(at, subject, { mimeType: "text/plain", body: { data: b64u(text) } });

  test("reads every mailbox, merged newest first, each with its own token", async () => {
    const a = valid("tok-A"), b = valid("tok-B");
    const { f, auth } = mailboxFetch({
      "tok-A": { a1: plain(NOW - 30_000, "A old", "code 111111") },
      "tok-B": { b1: plain(NOW - 10_000, "B new", "code 222222"), b2: plain(NOW - 50_000, "B older", "code 333333") },
    });
    const got = await gmailSource({ tokenFile: [a, b], fetch: f, now: () => NOW }).fetchSince(NOW - 60_000);
    expect(got.map((m) => m.body.split("\n")[0])).toEqual(["B new", "A old", "B older"]);
    expect(new Set(auth)).toEqual(new Set(["tok-A", "tok-B"]));
  });

  test("env value split on the path delimiter reads both files", async () => {
    const a = valid("tok-A"), b = valid("tok-B");
    const { f } = mailboxFetch({
      "tok-A": { a1: plain(NOW - 30_000, "A", "code 111111") },
      "tok-B": { b1: plain(NOW - 10_000, "B", "code 222222") },
    });
    const saved = process.env.APINJ_GMAIL_TOKEN_FILE;
    process.env.APINJ_GMAIL_TOKEN_FILE = `${a}${delimiter} ${b}${delimiter}`;
    try {
      const got = await gmailSource({ fetch: f, now: () => NOW }).fetchSince(NOW - 60_000);
      expect(got.map((m) => m.body.split("\n")[0])).toEqual(["B", "A"]);
    } finally {
      if (saved === undefined) delete process.env.APINJ_GMAIL_TOKEN_FILE;
      else process.env.APINJ_GMAIL_TOKEN_FILE = saved;
    }
  });

  test("a single-path env value (the pre-0.8 form) still works", async () => {
    const a = valid("tok-A");
    const { f } = mailboxFetch({ "tok-A": { a1: plain(NOW - 30_000, "A", "code 111111") } });
    const saved = process.env.APINJ_GMAIL_TOKEN_FILE;
    process.env.APINJ_GMAIL_TOKEN_FILE = a;
    try {
      expect(tokenFiles()).toEqual([a]);
      const got = await gmailSource({ fetch: f, now: () => NOW }).fetchSince(NOW - 60_000);
      expect(got.map((m) => m.body.split("\n")[0])).toEqual(["A"]);
    } finally {
      if (saved === undefined) delete process.env.APINJ_GMAIL_TOKEN_FILE;
      else process.env.APINJ_GMAIL_TOKEN_FILE = saved;
    }
  });

  test("a dead or missing mailbox does not hide the live one", async () => {
    const dead = valid("tok-dead"), live = valid("tok-B");
    const { f } = mailboxFetch({ "tok-dead": {}, "tok-B": { b1: plain(NOW - 10_000, "B", "code 222222") } }, ["tok-dead"]);
    const src = gmailSource({ tokenFile: [dead, join(dir, "absent.json"), live], fetch: f, now: () => NOW });
    const got = await src.fetchSince(NOW - 60_000);
    expect(got.map((m) => m.body.split("\n")[0])).toEqual(["B"]);
  });

  test("all mailboxes failing -> email_source_error if any was reachable, else unavailable", async () => {
    const dead = valid("tok-dead");
    const { f } = mailboxFetch({}, ["tok-dead"]);
    const err = await gmailSource({ tokenFile: [join(dir, "absent.json"), dead], fetch: f, now: () => NOW })
      .fetchSince(0)
      .catch((e) => e);
    expect(err.code).toBe("email_source_error");
    const err2 = await gmailSource({ tokenFile: [join(dir, "x.json"), join(dir, "y.json")] }).fetchSince(0).catch((e) => e);
    expect(err2.code).toBe("email_source_unavailable");
  });

  test("refreshed access tokens are cached per file, never shared", async () => {
    // Both files expired: each refresh must use that file's own refresh token,
    // and the minted access token must only be sent for that mailbox.
    const a = tokenFile({ refresh_token: "r-A" }), b = tokenFile({ refresh_token: "r-B" });
    const sent: { url: string; bearer: string | null; body?: string }[] = [];
    const f = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      sent.push({ url, bearer: new Headers(init?.headers).get("authorization"), body: init?.body ? String(init.body) : undefined });
      if (url.startsWith("https://oauth2.example.test/token")) {
        const rt = new URLSearchParams(String(init?.body)).get("refresh_token");
        return Response.json({ access_token: `acc-for-${rt}`, expires_in: 3600 });
      }
      return Response.json({ messages: [] });
    }) as unknown as typeof fetch;
    const src = gmailSource({ tokenFile: [a, b], fetch: f, now: () => NOW });
    await src.fetchSince(0);
    await src.fetchSince(0);
    const refreshes = sent.filter((s) => s.url.includes("oauth2"));
    expect(refreshes.length).toBe(2); // second call served from the per-file cache
    const bearers = new Set(sent.filter((s) => s.url.includes("/messages?")).map((s) => s.bearer));
    expect(bearers).toEqual(new Set(["Bearer acc-for-r-A", "Bearer acc-for-r-B"]));
  });

  test("tokenFiles: dedupes, trims, drops empties", () => {
    expect(tokenFiles(undefined, `/a.json${delimiter}${delimiter} /b.json ${delimiter}/a.json`)).toEqual(["/a.json", "/b.json"]);
    expect(tokenFiles(undefined, "")).toEqual([]);
    expect(tokenFiles("/one.json")).toEqual(["/one.json"]);
  });
});
