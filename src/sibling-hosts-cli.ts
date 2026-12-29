#!/usr/bin/env bun
import { checkSiblingList, listableHost } from "./siblings.ts";
import { keychainClearSiblingHosts, keychainSiblingHosts, keychainStoreSiblingHosts, type TotpIo } from "./vault/keychain.ts";

// apinj-sibling-hosts: the save side of the sibling-host opt-in (issue #12).
// A person (or the operator session acting for them) runs this, never the
// model through an MCP tool: widening where a saved login may be typed is
// decided at storage time, like `sel=allow` and `fill=`. No secret passes
// through here; the list entry holds only hostnames.

const USAGE = `apinj-sibling-hosts: let a saved login also fill on named hosts of the same site

  set <saved-origin> <host> [<host>...]   store the list (replaces any old one)
  show <saved-origin>                     print the stored list (only entries that pass the checks)
  clear <saved-origin>                    remove the list

  <saved-origin> is the credential's origin exactly as list_credentials reports it,
  e.g. https://online.example.com. Each <host> is a bare hostname on the SAME
  registrable domain (Public Suffix List, private suffixes included): no scheme,
  port, path or wildcard. A bad entry refuses the whole list.

  --keychain FILE   use that keychain file instead of the default search list
`;

export async function run(argv: string[], io: TotpIo = {}, out: (s: string) => void = (s) => { process.stdout.write(s + "\n"); }, err: (s: string) => void = (s) => { process.stderr.write(s + "\n"); }): Promise<number> {
  const args = [...argv];
  const k = args.indexOf("--keychain");
  if (k >= 0) {
    if (!args[k + 1]) { err("--keychain needs a value"); return 2; }
    io = { ...io, keychain: args[k + 1] };
    args.splice(k, 2);
  }
  const [verb, origin, ...hosts] = args;
  if (!verb || verb === "-h" || verb === "--help") { out(USAGE); return verb ? 0 : 2; }
  if (!origin || !listableHost(origin)) {
    err(`refused: bad_saved_origin (want https://host with no port, on a real registrable domain)`);
    return 2;
  }
  try {
    if (verb === "set") {
      if (hosts.length === 0) { err("set needs at least one host"); return 2; }
      const c = checkSiblingList(origin, hosts);
      if (!c.ok) { err(`refused: ${c.reason}${c.entry !== undefined ? ` (${c.entry})` : ""}`); return 1; }
      if (c.hosts.length === 0) { err("refused: nothing to store (every host is the saved host itself)"); return 1; }
      const stored = await keychainStoreSiblingHosts(origin, c.hosts, io);
      out(`stored ${origin} hosts=${stored.join(",")}`);
      return 0;
    }
    if (verb === "show") {
      const listed = checkSiblingList(origin, await keychainSiblingHosts(origin, io));
      out(listed.ok ? `${origin} hosts=${listed.hosts.join(",")}` : `${origin} (stored list fails the checks: ${listed.reason})`);
      return 0;
    }
    if (verb === "clear") {
      out((await keychainClearSiblingHosts(origin, io)) ? `cleared ${origin}` : `no list for ${origin}`);
      return 0;
    }
  } catch (e) {
    err(`failed: ${(e as { code?: string })?.code ?? "error"}`);
    return 1;
  }
  err(`unknown verb: ${verb}\n${USAGE}`);
  return 2;
}

if (import.meta.main) process.exit(await run(process.argv.slice(2)));
