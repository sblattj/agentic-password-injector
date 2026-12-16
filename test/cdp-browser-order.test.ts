// Issue #25: with APINJ_BROWSER_STORES unset, the default store order and the
// accounts browser follow CDP_BROWSER_APP (the browser the agent drives). Every
// env here is injected; nothing reads process.env.
import { expect, test } from "bun:test";
import { parseStoreOrder, resolveCredentialWith } from "../src/vault/index.ts";
import * as accounts from "../src/accounts/browser.ts";
import type { Cred } from "../src/vault/chromium.ts";

const row = (u: string): Cred => ({ username: u, getSecret: async () => "s", origin: "https://x.com" } as unknown as Cred);

test("CDP_BROWSER_APP=Vivaldi puts vivaldi first, then the rest of the default", () => {
  expect(parseStoreOrder(undefined, "Vivaldi")).toEqual(["vivaldi", "helium"]);
  expect(parseStoreOrder("", "Vivaldi")).toEqual(["vivaldi", "helium"]);
});

test("case, spaces and a trailing .app are tolerated", () => {
  expect(parseStoreOrder(undefined, "  vivaldi.app ")).toEqual(["vivaldi", "helium"]);
  expect(parseStoreOrder(undefined, "HELIUM")).toEqual(["helium", "vivaldi"]);
});

test("Arc named as the CDP browser opts it in, first", () => {
  expect(parseStoreOrder(undefined, "Arc")).toEqual(["arc", "helium", "vivaldi"]);
});

test("unset or another browser keeps today's default, never throws", () => {
  for (const app of [undefined, "", "Google Chrome", "/Applications/Brave Browser.app", "bitwarden"]) {
    expect(parseStoreOrder(undefined, app)).toEqual(["helium", "vivaldi"]);
  }
});

test("APINJ_BROWSER_STORES still wins over CDP_BROWSER_APP, and still fails loud", () => {
  expect(parseStoreOrder("helium", "Vivaldi")).toEqual(["helium"]);
  expect(parseStoreOrder("arc,helium", "Vivaldi")).toEqual(["arc", "helium"]);
  expect(() => parseStoreOrder("chrome", "Vivaldi")).toThrow(/unknown store "chrome"/);
});

test("acceptance: with CDP_BROWSER_APP=Vivaldi a Vivaldi row wins over a Helium row for the same site", async () => {
  const order = parseStoreOrder(undefined, "Vivaldi");
  const r = await resolveCredentialWith({
    helium: async () => row("from-helium"),
    vivaldi: async () => row("from-vivaldi"),
    keychain: async () => null,
  }, "x.com", {}, order);
  expect("cred" in r && r.backend).toBe("vivaldi");
});

test("accounts browser: APINJ_ACCOUNTS_BROWSER wins, then the CDP browser's binary when it exists, then Vivaldi", () => {
  const has = (p: string) => p === "/Applications/Helium.app/Contents/MacOS/Helium";
  expect(accounts.browserBinary({ APINJ_ACCOUNTS_BROWSER: "/x/y", CDP_BROWSER_APP: "Helium" }, has)).toBe("/x/y");
  expect(accounts.browserBinary({ CDP_BROWSER_APP: "Helium" }, has)).toBe("/Applications/Helium.app/Contents/MacOS/Helium");
  expect(accounts.browserBinary({ CDP_BROWSER_APP: "Helium.app" }, has)).toBe("/Applications/Helium.app/Contents/MacOS/Helium");
  expect(accounts.browserBinary({ CDP_BROWSER_APP: "Missing" }, has)).toBe(accounts.DEFAULT_BROWSER);
  expect(accounts.browserBinary({}, has)).toBe(accounts.DEFAULT_BROWSER);
  // A name that tries to leave /Applications is never turned into a path.
  expect(accounts.browserBinary({ CDP_BROWSER_APP: "../../bin/sh" }, () => true)).toBe(accounts.DEFAULT_BROWSER);
});
