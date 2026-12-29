import type { Send } from "../cdp.ts";
import { NO_PASSKEY_LINKS, OTHER_WAY_LINKS, PASSWORD_WAY_LINKS, backExpr, hasButtonExpr, readState } from "./drive.ts";

// Gets the account browser past a passkey page that waits for a security window
// nobody will answer. The page's own request cannot be ended from outside, so the
// page is loaded again with navigator.credentials answering every passkey request
// with NotAllowedError, exactly what a person pressing Cancel gives it. The page
// then shows its other ways to sign in.
//
// There is no virtual authenticator here on purpose: an empty one declines a
// get(), but it would answer a create() with a new passkey. This only ever says no.

const KEY = "__apinjPasskeyOff";
const POLL_MS = 250;
/** Back alone is a poor way out (it often leads back here): wait this long for a better one first. */
const BACK_GRACE_MS = 5_000;

/** Page-world: refuse passkey requests in this document, on `origins` only, top frame only. */
export function refuseExpr(origins: string[]): string {
  return `(()=>{try{if(window!==window.top||!${JSON.stringify(origins)}.includes(location.origin)||window.${KEY})return;` +
    `const P=CredentialsContainer.prototype;const was={get:Object.getOwnPropertyDescriptor(P,'get'),create:Object.getOwnPropertyDescriptor(P,'create')};` +
    `for(const k of ['get','create']){const f=was[k].value;Object.defineProperty(P,k,{...was[k],value:function(o){` +
    `if(o&&o.publicKey)return new Promise((_,no)=>setTimeout(()=>no(new DOMException('The operation either timed out or was not allowed.','NotAllowedError')),50));` +
    `return f.apply(this,arguments)}})}` +
    `Object.defineProperty(window,'${KEY}',{configurable:true,value:()=>{for(const k of ['get','create'])Object.defineProperty(P,k,was[k]);` +
    `delete window.${KEY};return P.get===was.get.value&&P.create===was.create.value}})}catch(_){}})()`;
}

/** True when nothing of `refuseExpr` is left in the document. */
export const OFF_EXPR = `(()=>window.${KEY}?window.${KEY}()===true:true)()`;
const ARMED_EXPR = `!!window.${KEY}`;

export type OnTab = <T>(fn: (send: Send) => Promise<T>) => Promise<T>;
export type DeclineOutcome = { ok: true } | { ok: false; reason: string };
export interface DeclineClock { sleep: (ms: number) => Promise<void>; now: () => number }

const evalBool = async (send: Send, expression: string): Promise<boolean> =>
  (await send<{ result?: { value?: unknown } }>("Runtime.evaluate", { expression, returnByValue: true }))?.result?.value === true;

/** Puts the page's own functions back. False when that could not be confirmed. */
export async function passkeyOff(onTab: OnTab, clock: DeclineClock): Promise<boolean> {
  for (let i = 0; i < 4; i++) {
    if (await onTab((s) => evalBool(s, OFF_EXPR)).catch(() => false)) return true; // a page mid-load is asked again
    await clock.sleep(POLL_MS);
  }
  return false;
}

/**
 * Loads the passkey page again with its request refused, and returns once a way out
 * shows. Clicks nothing, types nothing. The caller must not have typed a password or
 * a code yet: a reload would send it a second time.
 */
export async function declinePasskey(onTab: OnTab, origins: string[], waitMs: number, clock: DeclineClock): Promise<DeclineOutcome> {
  let out: DeclineOutcome;
  try {
    out = await onTab(async (send): Promise<DeclineOutcome> => {
      const isPasskey = (k: string) => k === "passkey" || k === "bridge";
      const before = await readState(send, []);
      if (!before || !origins.includes(before.origin) || !isPasskey(before.kind)) return { ok: true }; // it moved on by itself
      let script = "";
      try {
        await send("Page.enable", {});
        script = (await send<{ identifier?: string }>("Page.addScriptToEvaluateOnNewDocument", { source: refuseExpr(origins) }))?.identifier ?? "";
        if (!script) return { ok: false, reason: "passkey_decline_failed" };
        await send("Page.reload", {});
        const end = clock.now() + waitMs;
        let armedAt: number | undefined;
        for (;;) {
          try {
            const s = await readState(send, []);
            if (s && !origins.includes(s.origin)) return { ok: true };
            if (s && !isPasskey(s.kind) && s.kind !== "unknown") return { ok: true };
            // Until the reload lands, reads still see the old page: only an armed one counts.
            if (s && await evalBool(send, ARMED_EXPR)) {
              armedAt ??= clock.now();
              if (await evalBool(send, hasButtonExpr([...OTHER_WAY_LINKS, ...PASSWORD_WAY_LINKS, ...NO_PASSKEY_LINKS]))) return { ok: true };
              if (clock.now() - armedAt >= BACK_GRACE_MS && await evalBool(send, backExpr(false))) return { ok: true };
            }
          } catch { /* mid-load: read again */ }
          if (clock.now() >= end) return { ok: false, reason: "passkey_page_no_way_out" };
          await clock.sleep(POLL_MS);
        }
      } finally {
        if (script) await send("Page.removeScriptToEvaluateOnNewDocument", { identifier: script }).catch(() => {}); // closing the session drops it too
      }
    });
  } catch { out = { ok: false, reason: "passkey_decline_failed" }; }
  // On a new connection, so it also runs when the first one broke.
  if (!(await passkeyOff(onTab, clock))) return { ok: false, reason: "passkey_decline_not_undone" };
  return out;
}
