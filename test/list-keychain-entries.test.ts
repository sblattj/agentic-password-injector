import { expect, test } from "bun:test";
import { listCredentials, type Deps } from "../src/tools.ts";
import { hostMatches } from "../src/vault/arc.ts";
import { keychainEntriesForDomain } from "../src/vault/keychain.ts";
import { resolveCredentialWith } from "../src/vault/index.ts";

// list_credentials{domain} must show keychain entries saved under their OWN name
// (apinj:<name>) whose bound origin is that domain. A lookup keyed on
// apinj:<domain> alone never sees them.

function entry(svce: string, acct: string, icmt: string | null, cls = "genp"): string {
  return `keychain: "/Users/u/Library/Keychains/login.keychain-db"
version: 512
class: "${cls}"
attributes:
    0x00000007 <blob>="${svce}"
    "acct"<blob>="${acct}"
    "icmt"<blob>=${icmt === null ? "<NULL>" : `"${icmt}"`}
    "svce"<blob>="${svce}"
`;
}

const DUMP = [
  entry("apinj:example-work", "alice", "https://example.com"),
  entry("apinj:example-sso", "bob", "https://login.example.com sel=allow"),
  entry("apinj-totp:example-work", "alice", "https://example.com"),
  entry("apinj:evil", "mallory", "https://evilexample.com"),
  entry("apinj:unbound", "carol", null),
  entry("apinj:other", "dave", "https://other.org"),
  entry("some-other-app", "eve", "https://example.com"),
  entry("apinj:inet", "frank", "https://example.com", "inet"),
].join("");

const run = (dump: string) => (args: string[]) => {
  if (args[0] !== "dump-keychain" || args.includes("-d")) throw new Error(`unexpected security ${args.join(" ")}`);
  return dump;
};

function deps(over: Partial<Deps> = {}): Deps {
  return {
    // The real resolve chain, with every store missing: today's apinj:<domain> lookup finds nothing.
    resolveCredential: (domain, opts) => resolveCredentialWith({ arc: async () => null, keychain: async () => null }, domain, opts),
    keychainEntries: (domain) => keychainEntriesForDomain(domain, hostMatches, { run: run(DUMP) }),
    keychainHasTotp: (n) => n === "example-work",
    ...over,
  } as Deps;
}

test("a named keychain entry bound to the domain is listed, with the name to pass", async () => {
  const r = await listCredentials({ domain: "example.com" }, deps());
  expect(r).toEqual({
    credentials: [
      { origin: "https://login.example.com", username: "bob", backend: "keychain", has_totp: false, name: "example-sso" },
      { origin: "https://example.com", username: "alice", backend: "keychain", has_totp: true, name: "example-work" },
    ],
  });
});

test("a label-boundary lookalike, a seed, an unbound entry, another app and a non-generic item are not listed", async () => {
  const names = (await listCredentials({ domain: "example.com" }, deps())).credentials.map((c) => c.name);
  for (const n of ["evil", "unbound", "other", "inet", "example-work-totp"]) expect(names).not.toContain(n);
});

test("name narrows the listing to that entry", async () => {
  const r = await listCredentials({ domain: "example.com", name: "example-work" }, deps());
  expect(r.credentials.map((c) => c.name)).toEqual(["example-work"]);
});

test("the resolve's own keychain hit is not listed twice", async () => {
  const cred = { origin: "https://example.com", username: "alice", getSecret: () => { throw new Error("no secret read"); } };
  const r = await listCredentials({ domain: "example.com", name: "example-work" }, deps({
    resolveCredential: async () => ({ cred, backend: "keychain" }),
  }));
  expect(r.credentials).toHaveLength(1);
});

test("a browser-store hit and keychain entries are both listed", async () => {
  const cred = { origin: "https://example.com", username: "zed", getSecret: () => { throw new Error("no secret read"); } };
  const r = await listCredentials({ domain: "example.com" }, deps({ resolveCredential: async () => ({ cred, backend: "vivaldi" }) }));
  expect(r.credentials.map((c) => c.backend)).toEqual(["vivaldi", "keychain", "keychain"]);
});

test("a dump that fails is a vault fault, not an empty listing", async () => {
  const r = await listCredentials({ domain: "example.com" }, deps({
    keychainEntries: (domain) => keychainEntriesForDomain(domain, hostMatches, {
      run: () => { throw Object.assign(new Error("x"), { status: 51, stderr: "denied" }); },
    }),
  }));
  expect(r).toEqual({ credentials: [], reason: "vault_locked" });
});

test("the enumeration never asks security to decrypt (-d)", () => {
  const seen: string[][] = [];
  keychainEntriesForDomain("example.com", hostMatches, { run: (a) => { seen.push(a); return DUMP; } });
  expect(seen).toEqual([["dump-keychain"]]);
});
