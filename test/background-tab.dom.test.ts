import { afterAll, beforeAll, expect, test } from "bun:test";
import { withConn, type Send } from "../src/cdp.ts";
import { openTab } from "../src/accounts/browser.ts";
import { detectLoginFields, typeIntoField } from "../src/inject.ts";
import { DOM_AVAILABLE, browserBase, evalIn, onPage, startBrowser, stopBrowser } from "./dom-harness.ts";

// A remembered-username sign-in form (the username is a masked widget, not an
// input) in a tab that is NOT the active one. Input.insertText into a hidden tab
// is dropped silently, so the password fill came back input_dropped until the
// tab was activated by hand.

const SENTINEL_PW = "SENTINEL-bg-pw-41c9";

const REMEMBERED = `<!doctype html><title>t</title>
<input type=text id=search placeholder="Search">
<form id=f><div>Username <span>**********abc</span> <a href=#>Enter different username</a></div>
<input type=password id=p><label><input type=checkbox id=rem> Remember</label>
<button type=submit>Log in</button></form>`;

beforeAll(startBrowser, 30_000);
afterAll(stopBrowser);

/** Opens `html` in a tab, then opens another tab over it, so the first is hidden. */
async function onHiddenPage<T>(html: string, fn: (send: Send) => Promise<T>): Promise<T> {
  const base = browserBase();
  const id = await openTab(base, "data:text/html;base64," + Buffer.from(html).toString("base64"));
  await Bun.sleep(700);
  const cover = await openTab(base, "data:text/html,<title>cover</title>cover");
  await Bun.sleep(700);
  const list = (await fetch(`${base}/json/list`).then((r) => r.json())) as { id: string; webSocketDebuggerUrl: string }[];
  const coverWs = list.find((t) => t.id === cover)!.webSocketDebuggerUrl;
  await withConn(coverWs, (s) => s("Page.bringToFront")).catch(() => {});
  await Bun.sleep(300);
  const ws = list.find((t) => t.id === id)!.webSocketDebuggerUrl;
  try {
    return await withConn(ws, fn);
  } finally {
    await fetch(`${base}/json/close/${id}`).catch(() => {});
    await fetch(`${base}/json/close/${cover}`).catch(() => {});
  }
}

test.skipIf(!DOM_AVAILABLE)("control: the covered tab really is hidden", async () => {
  const state = await onHiddenPage(REMEMBERED, (send) => evalIn(send, "document.visibilityState"));
  expect(state).toBe("hidden");
}, 30_000);

test.skipIf(!DOM_AVAILABLE)("a password typed into a background tab lands (the tab is brought to the front)", async () => {
  const r = await onHiddenPage(REMEMBERED, async (send) => {
    const f = await detectLoginFields(send);
    await typeIntoField(send, f.pass!, SENTINEL_PW, async () => {}, { events: true });
    return { len: await evalIn(send, "document.getElementById('p').value.length"), state: await evalIn(send, "document.visibilityState") };
  });
  expect(r.len).toBe(SENTINEL_PW.length);
  expect(r.state).toBe("visible");
}, 30_000);

test.skipIf(!DOM_AVAILABLE)("remembered-username form: only the password is chosen, never the search box outside the form", async () => {
  const f = await onPage(REMEMBERED, (send) => detectLoginFields(send));
  expect(f.pass).toBeDefined();
  expect(f.user).toBeUndefined();
}, 30_000);

test.skipIf(!DOM_AVAILABLE)("control: a username box inside the same form is still chosen", async () => {
  const html = REMEMBERED.replace("<div>Username", "<input type=text id=u><div>");
  const f = await onPage(html, async (send) => {
    const got = await detectLoginFields(send);
    return { user: got.user ? await evalIn(send, `document.querySelector(${JSON.stringify(got.user)}).id`) : null };
  });
  expect(f.user).toBe("u");
}, 30_000);
