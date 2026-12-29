// test/slow-keychain.test.ts
//
// A slow Keychain call (a locked keychain, an access prompt somebody has to
// answer) must hold up only the request that made it. Counts and order, never
// seconds: the stand-in `security` stops until the test lets it go, so a server
// that waits on it cannot answer anything else and the test times out.
//
// Everything is made up: a `security` script on PATH, a fake CDP browser, an
// empty HOME. No real Keychain, browser or profile is read.
import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { chromiumLookup, HELIUM } from "../src/vault/chromium.ts";
import { keychainExisting, keychainStore, keychainStoreTotp, keychainTotpSeed } from "../src/vault/keychain.ts";
import { execSecurity } from "../src/vault/store.ts";

const ROOT = join(import.meta.dir, "..");
const ORIGIN = "https://forms.example.test";
const TABS = ["TAB1", "TAB2"];

let dir = "";
let cdp: ReturnType<typeof Bun.serve>;
let loader: Record<string, string> = {};
/** Per tab, in order: "check" (the live document was asked for), "type:<value>". */
let steps: Record<string, string[]> = {};

const at = (f: string) => join(dir, f);
const calls = () => (existsSync(at("calls")) ? readFileSync(at("calls"), "utf8").trim().split("\n") : []);
/** Makes the next secret read of `name` wait for `release(name)`. */
const hold = (name: string) => writeFileSync(at(`hold-${name}`), "");
const release = (name: string) => rmSync(at(`hold-${name}`), { force: true });
async function until(what: string, ok: () => boolean) {
  for (let i = 0; i < 500; i++) { if (ok()) return; await Bun.sleep(20); }
  throw new Error(`never happened: ${what}`);
}
const readingSecretOf = (name: string) => until(`secret read of ${name}`, () => calls().some((c) => c.includes(`apinj:${name} -a agent -w`)));

beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "apinj-slow-"));
  mkdirSync(at("home"));
  mkdirSync(at("bin"));
  writeFileSync(at("bin/security"), `#!/bin/bash
printf '%s\\n' "$*" >> "${dir}/calls"
name=""; prev=""
for a in "$@"; do [ "$prev" = "-s" ] && name="\${a#apinj:}"; prev="$a"; done
case "$name" in gone) echo "secret detail" >&2; exit 44 ;; broken) echo "secret detail" >&2; exit 51 ;; esac
case "$*" in
  *" -w"*)
    for i in $(seq 400); do [ -e "${dir}/hold-$name" ] || break; sleep 0.05; done
    printf 'value-of-%s\\n' "$name" ;;
  *find-generic-password*) printf 'attributes:\\n    "acct"<blob>="agent"\\n    "icmt"<blob>="${ORIGIN} sel=allow kind=text"\\n' ;;
  *) exit 44 ;;
esac
`);
  chmodSync(at("bin/security"), 0o755);

  cdp = Bun.serve<{ tab: string }>({
    port: 0,
    fetch(req, srv) {
      const u = new URL(req.url);
      if (u.pathname === "/json/list") {
        return Response.json(TABS.map((id) => ({ id, type: "page", url: `${ORIGIN}/login`, webSocketDebuggerUrl: `ws://127.0.0.1:${srv.port}/devtools/page/${id}` })));
      }
      if (srv.upgrade(req, { data: { tab: u.pathname.split("/").pop()! } })) return;
      return new Response("no", { status: 404 });
    },
    websocket: {
      message(ws, raw) {
        const m = JSON.parse(String(raw));
        const { tab } = ws.data;
        const reply = (result: unknown) => { ws.send(JSON.stringify({ id: m.id, result })); };
        if (m.method === "Page.getFrameTree") {
          steps[tab].push("check");
          return reply({ frameTree: { frame: { loaderId: loader[tab], securityOrigin: ORIGIN } } });
        }
        if (m.method === "Runtime.evaluate") {
          if (m.params.expression === "document.location.origin") return reply({ result: { value: ORIGIN } });
          if (m.params.returnByValue === false) return reply({ result: { objectId: "OBJ1" } });
          return reply({ result: { value: { type: "password", visible: true } } });
        }
        if (String(m.params?.functionDeclaration ?? "").includes("execCommand")) {
          steps[tab].push(`type:${m.params.arguments[0].value}`);
          return reply({ result: { value: "ok" } });
        }
        if (m.method === "Runtime.callFunctionOn") return reply({ result: { value: true } });
        return reply({});
      },
    },
  }) as ReturnType<typeof Bun.serve>;
});

beforeEach(() => {
  rmSync(at("calls"), { force: true });
  loader = { TAB1: "LOADER-1", TAB2: "LOADER-2" };
  steps = { TAB1: [], TAB2: [] };
});

afterAll(() => {
  cdp?.stop(true);
  if (dir) rmSync(dir, { recursive: true, force: true });
});

async function startServer(entry: string) {
  const env: Record<string, string> = {};
  for (const [k, v] of Object.entries(process.env)) if (v !== undefined && !k.startsWith("APINJ_") && !k.startsWith("CDP_")) env[k] = v;
  Object.assign(env, {
    PATH: `${at("bin")}:${process.env.PATH}`,
    HOME: at("home"),
    APINJ_SECRET_STORE: "keychain", // the stand-in on PATH, also off macOS
    APINJ_FILL_LOG: "off",
    CDP_BASE: `http://127.0.0.1:${cdp.port}`,
  });
  const proc = Bun.spawn([process.execPath, "run", entry], { cwd: at("home"), env, stdin: "pipe", stdout: "pipe", stderr: "ignore" });
  /** Reply ids in the order they came back. */
  const order: number[] = [];
  const replies = new Map<number, any>();
  void (async () => {
    let buf = "";
    const dec = new TextDecoder();
    for await (const chunk of proc.stdout) {
      buf += dec.decode(chunk, { stream: true });
      for (let i; (i = buf.indexOf("\n")) >= 0; buf = buf.slice(i + 1)) {
        const line = buf.slice(0, i);
        if (!line.trim()) continue;
        const m = JSON.parse(line);
        order.push(m.id);
        replies.set(m.id, m.result);
      }
    }
  })();
  const send = (msg: object) => { proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", ...msg }) + "\n"); void proc.stdin.flush(); };
  const fill = (id: number, name: string, tabId: string) =>
    send({ id, method: "tools/call", params: { name: "fill_secret", arguments: { tabId, name, selector: "#pw" } } });
  const reply = async (id: number) => { await until(`reply ${id}`, () => replies.has(id)); return replies.get(id); };
  const answer = async (id: number) => JSON.parse((await reply(id)).content[0].text);
  send({ id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "0" } } });
  await reply(1);
  send({ method: "notifications/initialized" });
  return { proc, send, fill, reply, answer, order };
}

describe.each([["src/mcp.ts"], ["the bundle"]])("%s", (which) => {
  let entry = join(ROOT, "src/mcp.ts");
  beforeAll(() => {
    if (which !== "the bundle") return;
    // Built here, by the package's own script, so a stale dist/ is never what gets tested.
    const { scripts } = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
    const args = String(scripts.build).split(" ");
    expect(args.slice(0, 2)).toEqual(["bun", "build"]);
    const out = args.findIndex((a) => a.startsWith("--outfile="));
    args[out] = `--outfile=${at("mcp.js")}`;
    const r = Bun.spawnSync([process.execPath, ...args.slice(1)], { cwd: ROOT });
    expect(r.exitCode).toBe(0);
    entry = at("mcp.js"); // alone in a temp dir: it must need nothing next to it
  }, 60_000);

  test("another request is answered while a Keychain read hangs", async () => {
    hold("slow");
    const s = await startServer(entry);
    try {
      s.fill(2, "slow", "TAB1");
      await readingSecretOf("slow"); // the read is running now, and will not end by itself
      s.send({ id: 3, method: "tools/list" });
      s.fill(4, "quick", "TAB2");
      expect((await s.reply(3)).tools.length).toBeGreaterThan(0);
      expect(await s.answer(4)).toEqual({ filled: true });
      expect(s.order).toEqual([1, 3, 4]);
      release("slow");
      expect(await s.answer(2)).toEqual({ filled: true });
      expect(steps.TAB1.at(-1)).toBe("type:value-of-slow");
      // Three runs per fill: attributes, the one secret, then the attributes again to see it is still that entry.
      expect(calls().length).toBe(6);
      expect(calls().filter((c) => c.includes(" -w")).length).toBe(2);
    } finally { release("slow"); s.proc.kill(); }
  }, 30_000);

  test("two fills at once, finishing in the other order, each check their page and type their own value", async () => {
    hold("one"); hold("two");
    const s = await startServer(entry);
    try {
      s.fill(2, "one", "TAB1");
      s.fill(3, "two", "TAB2");
      await readingSecretOf("one");
      await readingSecretOf("two");
      const before = { TAB1: steps.TAB1.length, TAB2: steps.TAB2.length };
      release("two");
      expect(await s.answer(3)).toEqual({ filled: true });
      release("one");
      expect(await s.answer(2)).toEqual({ filled: true });
      for (const [tab, name] of [["TAB1", "one"], ["TAB2", "two"]] as const) {
        const after = steps[tab].slice(before[tab]);
        expect(after.filter((x) => x.startsWith("type:"))).toEqual([`type:value-of-${name}`]);
        // The page was asked for again after the secret came back, right before the typing.
        expect(after.at(-2)).toBe("check");
      }
    } finally { release("one"); release("two"); s.proc.kill(); }
  }, 30_000);

  test("a page that navigates while the Keychain read hangs gets nothing typed", async () => {
    hold("one");
    const s = await startServer(entry);
    try {
      s.fill(2, "one", "TAB1");
      await readingSecretOf("one");
      loader.TAB1 = "LOADER-9";
      release("one");
      expect(await s.answer(2)).toMatchObject({ filled: false });
      expect(steps.TAB1.filter((x) => x.startsWith("type:"))).toEqual([]);
    } finally { release("one"); s.proc.kill(); }
  }, 30_000);
});

describe("the real runner", () => {
  const withPath = async <T>(path: string, f: () => Promise<T>) => {
    const old = process.env.PATH;
    process.env.PATH = path;
    try { return await f(); } finally { process.env.PATH = old; }
  };
  const failure = (args: string[], path = `${at("bin")}:${process.env.PATH}`, input?: string) =>
    withPath(path, () => execSecurity(args, input).then(() => null, (e: any) => e));

  test("a failed run keeps its exit code as `status`, and its message is fixed text", async () => {
    for (const [name, status] of [["gone", 44], ["broken", 51]] as const) {
      const e = await failure(["find-generic-password", "-s", `apinj:${name}`]);
      expect(e.status).toBe(status);
      expect(e.message).toBe("security failed");
    }
  });

  test("no `security` at all is a failure without an exit code, never a miss", async () => {
    const e = await failure(["find-generic-password", "-s", "apinj:x"], at("home"));
    expect(e).toBeInstanceOf(Error);
    expect(e.status).toBeNull();
  });

  test("input the child never reads does not crash the process", async () => {
    expect((await failure(["-i"], undefined, "x".repeat(2_000_000))).status).toBe(44);
  });
});

test("the browser store is copied off the event loop", async () => {
  // A profile path under HOME is all chromiumLookup takes, so walk from there to the temp dir.
  const src = at("home/Login Data");
  const db = new Database(src, { create: true });
  db.run("CREATE TABLE logins (origin_url TEXT, username_value TEXT, password_value BLOB)");
  db.run("INSERT INTO logins VALUES (?, ?, ?)", ["https://app.example.com/login", "alice", Buffer.from("v10zzzz")]);
  db.close();
  const up = homedir().split("/").filter(Boolean).map(() => "..").join("/");
  const found = chromiumLookup({ ...HELIUM, loginDataPath: `${up}${src}` }, "example.com");
  let done = false;
  void found.then(() => { done = true; });
  // Only promise callbacks run here, no I/O: a blocking copy is through by now, a real async one is not.
  for (let i = 0; i < 100; i++) await Promise.resolve();
  expect(done).toBe(false);
  expect((await found)?.username).toBe("alice");
});

test("a two-step replace is not interleaved with another write or read of the same name", async () => {
  const log: string[] = [];
  const run = async (args: string[]) => {
    const what = `${args[0].split("-")[0]} ${args[args.indexOf("-s") + 1]}`;
    log.push(what); await Bun.sleep(5); log.push(`${what} done`);
    return `"acct"<blob>="old"\n`;
  };
  const runStdin = async (line: string) => {
    const what = `add ${/apinj:\w+/.exec(line)![0]}`;
    log.push(what); await Bun.sleep(5); log.push(`${what} done`);
    return "";
  };
  const store = (name: string, username: string) =>
    keychainStore({ name, origin: "https://a.example", username, password: "pw" }, { replace: { account: "old" } }, { run, runStdin });
  await Promise.all([store("site", "ann"), store("site", "bob"), keychainExisting("site", { run }), store("other", "cat")]);
  const site = log.filter((l) => l.includes("apinj:site"));
  const replace = ["add apinj:site", "add apinj:site done", "delete apinj:site", "delete apinj:site done"];
  expect(site).toEqual([...replace, ...replace, "find apinj:site", "find apinj:site done"]);
  // Another name does not wait for it.
  expect(log.indexOf("add apinj:other")).toBeLessThan(log.indexOf("add apinj:site done"));
});

test("a replace waits for a read of the same name that is already running", async () => {
  // An entry with no account is deleted BEFORE the new one is added: a read in between would miss it.
  const log: string[] = [];
  const run = async (args: string[]) => {
    log.push(args[0]); await Bun.sleep(5); log.push(`${args[0]} done`);
    return `"acct"<blob>="old"\n`;
  };
  const read = keychainExisting("site", { run });
  const write = keychainStore({ name: "site", origin: "https://a.example", username: "ann", password: "pw" },
    { replace: { account: null } }, { run, runStdin: async () => { log.push("add"); return ""; } });
  expect(await read).toEqual({ account: "old" });
  await write;
  expect(log).toEqual(["find-generic-password", "find-generic-password done", "delete-generic-password", "delete-generic-password done", "add"]);
});

test("retries of one entry never run `security` side by side, so they cannot stack access prompts", async () => {
  let open = 0, most = 0, runs = 0;
  const run = async () => { runs++; most = Math.max(most, ++open); await Bun.sleep(2); open--; return `"acct"<blob>="ann"\n`; };
  await Promise.all(Array.from({ length: 5 }, () => keychainExisting("site", { run })));
  expect([runs, most]).toEqual([5, 1]);
  // Writes wait in the same line: a seed being saved and a code being asked for.
  runs = most = 0;
  const seed = { name: "site", account: "ann", origin: "https://a.example", seed: "JBSWY3DPEHPK3PXP" };
  await Promise.all([keychainStoreTotp(seed, { run, runStdin: run }), keychainStoreTotp(seed, { run, runStdin: run }), keychainTotpSeed("site", { run })]);
  expect([runs, most]).toEqual([3, 1]);
});

test("a failed write lets the next one go", async () => {
  const c = { name: "site", origin: "https://a.example", username: "ann", password: "pw" };
  const bad = keychainStore(c, {}, { runStdin: async () => { throw new Error("no"); } });
  const good = keychainStore(c, {}, { runStdin: async () => "" });
  await expect(bad).rejects.toThrow("keychain write failed");
  await good;
});
