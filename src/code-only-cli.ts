#!/usr/bin/env bun
import { isValidSecretName, normalizeSaveOrigin } from "./validate.ts";
import {
  isStorableUsername, keychainClearCodeOnly, keychainCodeOnlyEntry, keychainStoreCodeOnly, type TotpIo,
} from "./vault/keychain.ts";

// apinj-code-only: the save side of code-only entries (issue #15). A person (or
// the operator session acting for them) runs this, never the model through an
// MCP tool: an origin binding decides where the user's emailed and texted codes
// may be typed, so it is set at storage time, like `sel=allow`, `fill=` and the
// sibling-host list. No secret passes through here; the entry holds a "-"
// placeholder that nothing ever reads.

const USAGE = `apinj-code-only: save a sign-in that uses an emailed or texted code, with no password

  set <name> <origin> <username> [--replace]   store apinj:<name> as code-only
  show <name>                                  print what apinj:<name> holds (no value)
  clear <name>                                 remove a code-only apinj:<name>

  <name>      entry name ([a-z0-9][a-z0-9._-], max 64). fill_email_code / fill_sms_code look
              the Keychain up by <domain> when no name is passed, so use the domain the
              caller will pass (e.g. example.com) to need no name at call time.
  <origin>    https://host the code is typed on, e.g. https://www.example.com.
              Other hosts of the same site: apinj-sibling-hosts set <origin> <host>...
  <username>  the account (email) the site sends the code to; fill_credential
              {field:"username"} types it.

  An apinj:<name> that holds a real login is never replaced or removed here.
  login, fill_credential {field:"password"} and fill_secret refuse a code-only
  entry with no_password.

  --keychain FILE   use that keychain file instead of the default search list
`;

const HAS_PASSWORD = (name: string) => `refused: has_password (apinj:${name} holds a real login; it is left alone)`;

export async function run(argv: string[], io: TotpIo = {}, out: (s: string) => void = (s) => { process.stdout.write(s + "\n"); }, err: (s: string) => void = (s) => { process.stderr.write(s + "\n"); }): Promise<number> {
  const args = [...argv];
  const k = args.indexOf("--keychain");
  if (k >= 0) {
    if (!args[k + 1]) { err("--keychain needs a value"); return 2; }
    io = { ...io, keychain: args[k + 1] };
    args.splice(k, 2);
  }
  const r = args.indexOf("--replace");
  const replace = r >= 0;
  if (replace) args.splice(r, 1);
  const [verb, name, rawOrigin, username, ...extra] = args;
  if (!verb || verb === "-h" || verb === "--help") { out(USAGE); return verb ? 0 : 2; }
  if (!name || !isValidSecretName(name)) { err("refused: bad_name (want [a-z0-9][a-z0-9._-], max 64)"); return 2; }
  try {
    if (verb === "set") {
      if (extra.length) { err(`unexpected argument: ${extra[0]}`); return 2; }
      const origin = normalizeSaveOrigin(rawOrigin);
      if (!origin) { err("refused: bad_origin (want https://host)"); return 2; }
      if (!username || !isStorableUsername(username)) { err("refused: bad_username (1-128 printable ASCII, no quotes or backslashes)"); return 2; }
      await keychainStoreCodeOnly({ name, origin, username }, { replace }, io);
      out(`stored apinj:${name} code-only ${origin} ${username}`);
      return 0;
    }
    if (verb === "show") {
      const e = await keychainCodeOnlyEntry(name, io);
      if (!e) { out(`no entry apinj:${name}`); return 1; }
      out(e.codeOnly ? `apinj:${name} code-only ${e.origin} ${e.account ?? ""}`.trimEnd() : `apinj:${name} is a login (not code-only)`);
      return 0;
    }
    if (verb === "clear") {
      out((await keychainClearCodeOnly(name, io)) ? `cleared apinj:${name}` : `no entry apinj:${name}`);
      return 0;
    }
  } catch (e) {
    const code = (e as { code?: string })?.code ?? "error";
    if (code === "has_password") { err(HAS_PASSWORD(name)); return 1; }
    if (code === "exists") { err("refused: exists (pass --replace to overwrite)"); return 1; }
    err(`failed: ${code}`);
    return 1;
  }
  err(`unknown verb: ${verb}\n${USAGE}`);
  return 2;
}

if (import.meta.main) process.exit(await run(process.argv.slice(2)));
