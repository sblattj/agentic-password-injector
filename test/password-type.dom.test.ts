import { afterAll, beforeAll, expect, test } from "bun:test";
import type { Send } from "../src/cdp.ts";
import { detectLoginFields, inspectField, typeIntoField } from "../src/inject.ts";
import { SUBMIT_CLICK_EXPR } from "../src/submit.ts";
import { login, probeFields, type Deps } from "../src/tools.ts";
import { DOM_AVAILABLE, evalIn, onPage, startBrowser, stopBrowser } from "./dom-harness.ts";

// A password field must never be left readable. Two real-DOM cases:
//  1. a show-password toggle (<button type=button>) placed BEFORE Sign in: the
//     submit click must press Sign in, not the toggle (the toggle was matched
//     first by a DOM-order selector list, which revealed the password and
//     submitted nothing);
//  2. a page whose own script reveals the field after a submit that did not go
//     through: login must put it back to type=password before it returns.

const SENTINEL_PW = "SENTINEL-pw-7f3a";

const TOGGLE_FORM = `<!doctype html><form id=f onsubmit="event.preventDefault();window.__sub=(window.__sub||0)+1">
<input name=username><input type=password id=p name=password>
<button type=button aria-label="Show password" onclick="p.type=p.type==='password'?'text':'password'">eye</button>
<button type=submit>Sign in</button></form>`;

const REVEALS_ON_FAIL = `<!doctype html><form id=f onsubmit="event.preventDefault();window.__sub=(window.__sub||0)+1;p.type='text'">
<input name=username><input type=password id=p name=password>
<button type=submit>Sign in</button></form>`;

beforeAll(startBrowser, 30_000);
afterAll(stopBrowser);

function realDeps(send: Send): Deps {
  return {
    resolveCredential: async () => ({ cred: { origin: "https://x.com", username: "alice", getSecret: () => SENTINEL_PW }, backend: "keychain" }),
    resolveSecret: async () => null,
    resolveTarget: async () => ({ wsUrl: "ws://page", url: "https://x.com/login" }),
    withConn: async (_ws, fn) => fn(send),
    // The page is a data document; the origin gate is not what is under test here.
    getOrigin: async () => "https://x.com",
    getLoaderId: async () => "LOADER-1",
    confirmInjection: async () => true,
    confirmSecret: async () => true,
    detectLoginFields, typeIntoField, probeFields, inspectField,
    totpCode: () => "000000", keychainHasTotp: () => false, keychainTotpSeed: () => null,
    sleep: (ms) => Bun.sleep(Math.min(ms, 50)),
  };
}

test.skipIf(!DOM_AVAILABLE)("submit click presses Sign in, never the show-password toggle before it", async () => {
  await onPage(TOGGLE_FORM, async (send) => {
    await evalIn(send, `document.getElementById('p').value='x'`);
    expect(typeof await evalIn(send, SUBMIT_CLICK_EXPR)).toBe("string");
    expect(await evalIn(send, `window.__sub||0`)).toBe(1);
    expect(await evalIn(send, `document.getElementById('p').type`)).toBe("password");
  });
}, 30_000);

test.skipIf(!DOM_AVAILABLE)("login with submit on a page with a show-password toggle: submitted, field still type=password", async () => {
  await onPage(TOGGLE_FORM, async (send) => {
    const r = await login({ tabId: "T", domain: "x.com", submit: true }, realDeps(send));
    expect(r).toMatchObject({ filled: true });
    expect(await evalIn(send, `window.__sub||0`)).toBeGreaterThanOrEqual(1);
    expect(await evalIn(send, `document.getElementById('p').type`)).toBe("password");
  });
}, 30_000);

test.skipIf(!DOM_AVAILABLE)("login whose submit makes the page reveal the field: type=password restored before it returns", async () => {
  await onPage(REVEALS_ON_FAIL, async (send) => {
    const r = await login({ tabId: "T", domain: "x.com", submit: true }, realDeps(send));
    expect(r).toMatchObject({ filled: true });
    expect(await evalIn(send, `window.__sub||0`)).toBeGreaterThanOrEqual(1);
    expect(await evalIn(send, `document.getElementById('p').type`)).toBe("password");
    // The restore never read the value back out: the sentinel appears nowhere in what login returned.
    expect(JSON.stringify(r)).not.toContain(SENTINEL_PW);
  });
}, 30_000);
