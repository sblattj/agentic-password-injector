// A real-DOM harness for page-world expressions: one headless browser per test
// file, one fresh tab per page. Mocks cannot check querySelector semantics,
// focus, or what a click on a <button> inside a <form> really does, so the
// expressions that pick and press a page's buttons are tested here against real
// markup. Skips (DOM_AVAILABLE false) when no Chromium-family browser is
// installed, which is the case on CI.

import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { withConn, type Send } from "../src/cdp.ts";
import { browserBinary, launchAccountBrowser, openTab, type AccountBrowser } from "../src/accounts/browser.ts";

export const DOM_AVAILABLE = existsSync(browserBinary()) && process.env.APINJ_SKIP_DOM_TESTS !== "1";

let browser: AccountBrowser | null = null;
let profile = "";

export async function startBrowser(): Promise<void> {
  if (!DOM_AVAILABLE || browser) return;
  profile = mkdtempSync(join(tmpdir(), "apinj-dom-"));
  browser = await launchAccountBrowser(profile, { headed: false });
}

/** The test browser's CDP base URL (for code that resolves its own tab). */
export function browserBase(): string {
  if (!browser) throw new Error("startBrowser() first");
  return browser.base;
}

export function stopBrowser(): void {
  browser?.stop();
  browser = null;
  if (profile) rmSync(profile, { recursive: true, force: true });
}

/** Loads `html` in a new tab (a data: URL) and runs `fn` with a CDP `send` on it. */
export async function onPage<T>(html: string, fn: (send: Send) => Promise<T>): Promise<T> {
  if (!browser) throw new Error("startBrowser() first");
  // A data: URL, not Page.setDocumentContent on about:blank: input events never reach a setDocumentContent page.
  const id = await openTab(browser.base, "data:text/html;base64," + Buffer.from(html).toString("base64"));
  // An attach while the tab's first load is in flight wedges headless Vivaldi (see waitForFirstLoad).
  await Bun.sleep(700);
  const list = (await fetch(`${browser.base}/json/list`).then((r) => r.json())) as { id: string; webSocketDebuggerUrl: string }[];
  const ws = list.find((t) => t.id === id)!.webSocketDebuggerUrl;
  try {
    return await withConn(ws, async (send) => {
      // A hidden tab drops Input.insertText (typeIntoField reports input_dropped): make it the focused, visible one.
      await send("Page.bringToFront").catch(() => {});
      await send("Emulation.setFocusEmulationEnabled", { enabled: true }).catch(() => {});
      return fn(send);
    });
  } finally {
    await fetch(`${browser.base}/json/close/${id}`).catch(() => {});
  }
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any -- page values are untyped
export async function evalIn(send: Send, expression: string): Promise<any> {
  const r = await send<{ result: { value?: unknown }; exceptionDetails?: unknown }>("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
  if (r.exceptionDetails) throw new Error(`page threw: ${JSON.stringify(r.exceptionDetails).slice(0, 300)}`);
  return r.result.value;
}
