// Which browser a live test script may drive. There is no default, and port 9222
// is refused: it is the usual port of the browser a person is using.
export function testBrowserBase(env: Record<string, string | undefined> = process.env): string {
  let u: URL | null = null;
  try { u = new URL(env.CDP_BASE ?? ""); } catch { /* refused below */ }
  if (!u || !/^https?:$/.test(u.protocol) || !u.port || u.port === "9222") {
    throw new Error("live test: set CDP_BASE to a throwaway test browser, e.g. http://127.0.0.1:9333 (no default; port 9222 is refused)");
  }
  return u.origin;
}
