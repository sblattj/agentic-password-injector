import { expect, test } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { testBrowserBase } from "./test-browser-base.ts";

test("a live test script has no default browser and refuses port 9222, in one line", () => {
  for (const CDP_BASE of [undefined, "", "nonsense", "http://127.0.0.1", "http://127.0.0.1:9222", "http://localhost:9222/", "http://[::1]:9222"]) {
    let msg = "";
    try { testBrowserBase({ CDP_BASE }); } catch (e) { msg = (e as Error).message; }
    expect(msg).toContain("port 9222 is refused");
    expect(msg).not.toContain("\n");
  }
  expect(testBrowserBase({ CDP_BASE: "http://127.0.0.1:9333/" })).toBe("http://127.0.0.1:9333");
});

test("every live test script starts its own browser or asks testBrowserBase, and none names a 9222 address", () => {
  const files = readdirSync(import.meta.dir).filter((f) => /^live-.*\.ts$/.test(f));
  expect(files.length).toBeGreaterThan(0);
  for (const f of files) {
    const src = readFileSync(join(import.meta.dir, f), "utf8");
    expect([f, /:9222/.test(src)]).toEqual([f, false]);
    expect([f, src.includes("testBrowserBase()") || src.includes("--user-data-dir=")]).toEqual([f, true]);
  }
});
