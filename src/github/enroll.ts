// One-time enrolment: the owner types the GitHub password and the authenticator
// setup key at a hidden prompt on their own terminal (/dev/tty). Both go to the
// login keychain over `security -i` stdin as apinj:<name> and apinj-totp:<name>.
// Nothing is read from argv, the environment, or a pipe, and nothing is logged.

import { closeSync, openSync, readSync, writeSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { totpCode } from "../totp.ts";
import { keychainExisting, keychainHasTotp, keychainStore, keychainStoreTotp, isStorablePassword } from "../vault/keychain.ts";

export interface Tty {
  say: (s: string) => void;
  /** Reads one line with echo off. */
  hidden: (prompt: string) => string;
  line: (prompt: string) => string;
  close: () => void;
}

/** The controlling terminal. Throws when there is none (a pipe, a daemon, a CI job): enrolment needs a person. */
export function openTty(): Tty {
  let fd: number;
  try { fd = openSync("/dev/tty", "r+"); } catch { throw new Error("no terminal: run enroll in your own terminal window"); }
  const say = (s: string) => { writeSync(fd, s); };
  const read = (): string => {
    const buf = Buffer.alloc(1);
    const out: number[] = [];
    for (;;) {
      let n = 0;
      try { n = readSync(fd, buf, 0, 1, null); } catch (e) { if ((e as NodeJS.ErrnoException).code === "EAGAIN") continue; throw e; }
      if (n === 0 || buf[0] === 0x0a) break;
      if (buf[0] !== 0x0d) out.push(buf[0]!);
    }
    const s = Buffer.from(out).toString("utf8");
    out.fill(0);
    return s;
  };
  const stty = (arg: string) => spawnSync("stty", [arg], { stdio: [fd, "ignore", "ignore"] });
  return {
    say,
    line: (p) => { say(p); return read(); },
    hidden: (p) => {
      say(p);
      stty("-echo");
      try { return read(); } finally { stty("echo"); say("\n"); }
    },
    close: () => { try { closeSync(fd); } catch { /* closed */ } },
  };
}

/**
 * A setup key as GitHub shows it ("abcd efgh ..."), or an otpauth:// URI.
 * Returns the upper-case base32 secret, or null when it is not one.
 */
export function parseSeed(input: string): string | null {
  const t = input.trim();
  let raw = t;
  if (/^otpauth:\/\//i.test(t)) {
    try {
      const u = new URL(t);
      if (u.hostname.toLowerCase() !== "totp") return null;
      raw = u.searchParams.get("secret") ?? "";
      const algo = (u.searchParams.get("algorithm") ?? "SHA1").toUpperCase();
      const digits = u.searchParams.get("digits") ?? "6";
      const period = u.searchParams.get("period") ?? "30";
      if (algo !== "SHA1" || digits !== "6" || period !== "30") return null; // totpCode is SHA1/6/30 only
    } catch { return null; }
  }
  const s = raw.replace(/[\s-]/g, "").replace(/=+$/, "").toUpperCase();
  return /^[A-Z2-7]{16,128}$/.test(s) ? s : null;
}

export interface EnrollOptions {
  account: string;
  name: string;
  origin: string;
  seedOnly?: boolean;
  replacePassword?: boolean;
}

export interface EnrollIo {
  existing: (name: string) => { account: string | null } | null;
  hasTotp: (name: string) => boolean;
  storePassword: (c: { name: string; origin: string; username: string; password: string }, replace?: { account: string | null }) => void;
  storeSeed: (name: string, seed: string) => void;
  code: (seed: string) => string;
}

export const REAL_ENROLL_IO: EnrollIo = {
  existing: (n) => keychainExisting(n),
  hasTotp: (n) => keychainHasTotp(n),
  storePassword: (c, replace) => keychainStore(c, replace ? { replace } : {}),
  storeSeed: (n, s) => keychainStoreTotp(n, s),
  code: (s) => totpCode(s),
};

/** Returns a fixed-text summary (no values). Throws Error with fixed text on refusal. */
export function enroll(o: EnrollOptions, tty: Tty, io: EnrollIo = REAL_ENROLL_IO): string {
  const done: string[] = [];
  const prev = io.existing(o.name);
  if (prev && prev.account && prev.account.toLowerCase() !== o.account.toLowerCase()) {
    throw new Error(`apinj:${o.name} belongs to a different username; pick another --name`);
  }
  const needPassword = !o.seedOnly && (!prev || o.replacePassword);
  if (needPassword) {
    tty.say(`GitHub password for ${o.account} (typing is hidden)\n`);
    let pw = tty.hidden("password: ");
    const again = tty.hidden("again:    ");
    if (pw !== again) { pw = ""; throw new Error("the two passwords differ; nothing was saved"); }
    if (!isStorablePassword(pw)) { pw = ""; throw new Error("that password cannot be stored safely (printable ASCII, no leading or trailing space, at most 1024 characters)"); }
    io.storePassword({ name: o.name, origin: o.origin, username: o.account, password: pw }, prev ?? undefined);
    pw = "";
    done.push(`password saved as apinj:${o.name}`);
  } else if (prev) {
    done.push(`password kept (apinj:${o.name} already exists)`);
  } else {
    throw new Error(`no apinj:${o.name} yet; run without --seed-only first`);
  }

  if (io.hasTotp(o.name)) tty.say(`apinj-totp:${o.name} exists; a new key replaces it.\n`);
  tty.say("GitHub: Settings > Password and authentication > Authenticator app > Add, then click \"setup key\".\n");
  let seed = parseSeed(tty.hidden("setup key (or otpauth:// link, hidden): "));
  if (!seed) throw new Error("that is not a TOTP setup key; nothing more was saved");
  io.storeSeed(o.name, seed);
  done.push(`setup key saved as apinj-totp:${o.name}`);

  const show = tty.line("Show the current 6-digit code here, to finish GitHub's setup page? [y/N] ").trim().toLowerCase();
  if (show === "y" || show === "yes") tty.say(`code: ${io.code(seed)}  (changes every 30 s)\n`);
  seed = "";
  return done.join("; ");
}
