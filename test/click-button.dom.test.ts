import { afterAll, beforeAll, expect, test } from "bun:test";
import { clickButton } from "../src/accounts/drive.ts";
import { DOM_AVAILABLE, evalIn, onPage, startBrowser, stopBrowser } from "./dom-harness.ts";

// A device-authorization page keeps its Authorize button disabled until the tab
// has focus and the pointer has moved over the page, and counts only trusted
// clicks. A JavaScript .click() on the disabled button did nothing and reported
// success.

const GATED = `<!doctype html><body style="margin:0">
<button id=b disabled style="position:absolute;left:40px;top:40px;width:200px;height:40px">Authorize app</button>
<script>
window.__ok = 0;
document.addEventListener('mousemove', () => { if (document.hasFocus()) b.disabled = false; });
b.addEventListener('click', (e) => { if (e.isTrusted && !b.disabled) window.__ok++; });
</script>`;

const NEVER = `<!doctype html><button id=b disabled>Authorize app</button>`;

beforeAll(startBrowser, 30_000);
afterAll(stopBrowser);

test.skipIf(!DOM_AVAILABLE)("a button that enables on focus + pointer move gets one trusted click", async () => {
  await onPage(GATED, async (send) => {
    expect(await clickButton(send, "authorize app", { enableWaitMs: 2000 })).toBe(true);
    expect(await evalIn(send, "window.__ok")).toBe(1);
  });
}, 30_000);

test.skipIf(!DOM_AVAILABLE)("a button that never enables is reported as not clicked", async () => {
  await onPage(NEVER, async (send) => {
    expect(await clickButton(send, "authorize app", { enableWaitMs: 500 })).toBe(false);
  });
}, 30_000);

test.skipIf(!DOM_AVAILABLE)("no such button: false", async () => {
  await onPage(GATED, async (send) => {
    expect(await clickButton(send, "cancel", { enableWaitMs: 200 })).toBe(false);
  });
}, 30_000);
