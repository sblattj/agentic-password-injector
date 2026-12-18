#!/usr/bin/env bun
import { spawnSync } from "node:child_process";
import { readSync } from "node:fs";
import { defaultPassphrasePath, FileStore, openStore, selectBackend, type SecretStore } from "./vault/store.ts";

// apinj-secret-store: the Linux (and WSL) side of what `security
// add-generic-password` is on macOS. A PERSON runs it, never the model: it is
// how logins, named secrets and the Bitwarden master password get into the
// store the MCP server reads. Secrets come in on stdin (a hidden prompt on a
// terminal), never on argv, and nothing here ever prints one.

const USAGE = `apinj-secret-store: manage the secret store agentic-password-injector reads off macOS

  backend                         which store is in use, and why
  init                            create an empty encrypted file store keyed by your passphrase
  add -s SERVICE -a ACCOUNT -j COMMENT [-U]
                                  add an entry; the secret is read from stdin (hidden on a terminal)
  list                            every entry's service, account and comment (never a secret)
  delete -s SERVICE [-a ACCOUNT]  remove an entry

  SERVICE   apinj:<name> (a login or named secret), apinj-totp:<name>, apinj-bw:<entry>,
            apinj-hosts:<host> or apinj-passkey:<name>, as in docs/keychain-setup.md
  COMMENT   the bound origin plus any flags, e.g. "https://auth.example.com sel=allow"
  -U        replace the entry with the same SERVICE and ACCOUNT

  Passphrase (file store): APINJ_STORE_PASSPHRASE, else the file in
  APINJ_STORE_PASSPHRASE_FILE (default ~/.config/agentic-password-injector/passphrase,
  chmod 600). The MCP server reads the same one. Store file: APINJ_SECRET_STORE_FILE
  (default ~/.local/share/agentic-password-injector/secrets.json).
  APINJ_SECRET_STORE=file|libsecret|keychain forces a backend. See docs/linux-secret-store.md.
`;

const PRINTABLE = /^[\x20-\x7e]+$/;
const SERVICE = /^apinj(-totp|-bw|-hosts|-passkey)?:[^\s"\\]{1,253}$/;

export interface CliIo {
  store?: SecretStore;
  readSecret?: () => string;
  out?: (s: string) => void;
  err?: (s: string) => void;
}

/** One line from stdin, echo off when stdin is a terminal. */
function readSecretLine(): string {
  const tty = !!process.stdin.isTTY;
  if (tty) {
    process.stderr.write("secret (hidden): ");
    spawnSync("stty", ["-echo"], { stdio: "inherit" });
  }
  try {
    const buf = Buffer.alloc(1);
    const bytes: number[] = [];
    for (;;) {
      let n = 0;
      try { n = readSync(0, buf, 0, 1, null); } catch (e) { if ((e as { code?: string }).code === "EAGAIN") continue; throw e; }
      if (n === 0 || buf[0] === 0x0a) break;
      bytes.push(buf[0]);
    }
    return Buffer.from(bytes).toString("utf8").replace(/\r$/, "");
  } finally {
    if (tty) { spawnSync("stty", ["echo"], { stdio: "inherit" }); process.stderr.write("\n"); }
  }
}

function flags(args: string[]): { s?: string; a?: string; j?: string; U: boolean; bad?: string } {
  const f: { s?: string; a?: string; j?: string; U: boolean; bad?: string } = { U: false };
  for (let i = 0; i < args.length; i++) {
    const t = args[i];
    if (t === "-s" || t === "-a" || t === "-j") {
      const v = args[++i];
      if (v === undefined) { f.bad = `${t} needs a value`; break; }
      f[t.slice(1) as "s" | "a" | "j"] = v;
    } else if (t === "-U") f.U = true;
    else { f.bad = `unexpected argument: ${t}`; break; }
  }
  return f;
}

export function run(argv: string[], io: CliIo = {}): number {
  const out = io.out ?? ((s: string) => { process.stdout.write(s + "\n"); });
  const err = io.err ?? ((s: string) => { process.stderr.write(s + "\n"); });
  const [verb, ...rest] = argv;
  if (!verb || verb === "-h" || verb === "--help") { out(USAGE); return verb ? 0 : 2; }
  try {
    const sel = selectBackend();
    if (verb === "backend") {
      const b = sel.backend;
      out(`${b.kind}${b.kind === "file" ? ` ${b.path}` : ""} (${sel.reason})`);
      if (b.kind === "file") out(`passphrase: ${process.env.APINJ_STORE_PASSPHRASE ? "APINJ_STORE_PASSPHRASE" : defaultPassphrasePath()}`);
      return 0;
    }
    if (sel.backend.kind === "keychain" && !io.store) {
      err("this machine uses the macOS Keychain: add entries with `security add-generic-password` (docs/keychain-setup.md)");
      return 2;
    }
    const b = sel.backend.kind === "keychain" ? null : sel.backend;
    const store = io.store ?? openStore(b!);
    if (verb === "init") {
      if (!(store instanceof FileStore)) { err(`init is for the file store; the ${store.kind} store needs none`); return 2; }
      store.init();
      out(`created ${store.path}`);
      return 0;
    }
    if (verb === "list") {
      if (rest.length) { err(`unexpected argument: ${rest[0]}`); return 2; }
      for (const i of store.list()) out(`${i.service}\t${i.account ?? ""}\t${i.comment}`);
      return 0;
    }
    const f = flags(rest);
    if (f.bad) { err(f.bad); return 2; }
    if (!f.s || !SERVICE.test(f.s)) { err("refused: bad_service (want apinj:<name>, apinj-totp:<name>, apinj-bw:<entry>, ...)"); return 2; }
    if (f.a !== undefined && (!PRINTABLE.test(f.a) || /["\\]/.test(f.a) || f.a.length > 253)) { err("refused: bad_account (printable ASCII, no quotes or backslashes)"); return 2; }
    if (verb === "delete") {
      if (f.j !== undefined || f.U) { err("delete takes -s and -a only"); return 2; }
      out(store.remove(f.s, f.a) ? `deleted ${f.s}` : `no entry ${f.s}`);
      return 0;
    }
    if (verb === "add") {
      if (f.a === undefined) { err("add needs -a ACCOUNT"); return 2; }
      if (f.j !== undefined && f.j !== "" && !PRINTABLE.test(f.j)) { err("refused: bad_comment (printable ASCII)"); return 2; }
      const secret = (io.readSecret ?? readSecretLine)();
      // What the read path returns unchanged: `getSecret` trims, and a tab or
      // non-ASCII byte is refused on macOS too. The reason is never printed.
      if (!secret || secret.length > 4096 || !PRINTABLE.test(secret) || secret !== secret.trim()) { err("refused: bad_secret"); return 2; }
      store.add({ service: f.s, account: f.a, comment: f.j ?? "", secret }, f.U);
      out(`stored ${f.s} ${f.a}`);
      return 0;
    }
  } catch (e) {
    const st = (e as { status?: number }).status;
    if (st === 45) { err("refused: exists (pass -U to replace)"); return 1; }
    err(`failed: ${(e as Error).message}`);
    return 1;
  }
  err(`unknown verb: ${verb}\n${USAGE}`);
  return 2;
}

if (import.meta.main) process.exit(run(process.argv.slice(2)));
