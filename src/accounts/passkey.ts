import { CdpError, getLoaderId, type Send } from "../cdp.ts";
import { UNDO_MS, backExpr, findButton, readState } from "./drive.ts";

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
/** One read of the page, so a lost answer is asked again while there is time. */
const READ_MS = 5_000;
const REMOVE_MS = 2_000;

/** Page-world: refuse passkey requests in this document, on `origins` only, top frame only. */
export function refuseExpr(origins: string[]): string {
  return `(()=>{try{if(window!==window.top||!${JSON.stringify(origins)}.includes(location.origin)||window.${KEY})return;` +
    `const P=CredentialsContainer.prototype;const was={get:Object.getOwnPropertyDescriptor(P,'get'),create:Object.getOwnPropertyDescriptor(P,'create')};let on=true;` +
    `for(const k of ['get','create']){const f=was[k].value;Object.defineProperty(P,k,{...was[k],value:function(o){` +
    `if(on&&o&&o.publicKey)return new Promise((_,no)=>setTimeout(()=>no(new DOMException('The operation either timed out or was not allowed.','NotAllowedError')),50));` +
    `return f.apply(this,arguments)}})}` +
    `Object.defineProperty(window,'${KEY}',{configurable:true,value:()=>{on=false;for(const k of ['get','create'])Object.defineProperty(P,k,was[k]);` +
    `delete window.${KEY};return P.get===was.get.value&&P.create===was.create.value}})}catch(_){}})()`;
}

/** True when `refuseExpr` no longer acts in the document, not even through a copy of its functions the page kept. */
export const OFF_EXPR = `(()=>window.${KEY}?window.${KEY}()===true:true)()`;

export type OnTab = <T>(fn: (send: Send) => Promise<T>) => Promise<T>;
export type DeclineOutcome = { ok: true } | { ok: false; reason: string };
export interface DeclineClock {
  sleep: (ms: number) => Promise<void>;
  now: () => number;
  /** Runs `fn`, and rejects once `ms` are over (at once, without running it, when none are left). */
  within: <T>(fn: () => Promise<T>, ms: number) => Promise<T>;
}

export const realClock: DeclineClock = {
  sleep: (ms) => Bun.sleep(ms),
  now: () => Date.now(),
  within: (fn, ms) => {
    if (ms <= 0) return Promise.reject(new Error("out of time"));
    let timer: ReturnType<typeof setTimeout>;
    return Promise.race([fn(), new Promise<never>((_, no) => { timer = setTimeout(() => no(new Error("out of time")), ms); })]).finally(() => clearTimeout(timer));
  },
};

const evalBool = async (send: Send, expression: string): Promise<boolean> =>
  (await send<{ result?: { value?: unknown } }>("Runtime.evaluate", { expression, returnByValue: true }))?.result?.value === true;

/** Puts the page's own functions back. False when that could not be confirmed. */
export async function passkeyOff(onTab: OnTab, clock: DeclineClock): Promise<boolean> {
  const end = clock.now() + UNDO_MS - REMOVE_MS;
  while (clock.now() < end) {
    const ms = Math.min(READ_MS, end - clock.now());
    if (await clock.within(() => onTab((s) => evalBool(s, OFF_EXPR)), ms).catch(() => false)) return true; // a page mid-load is asked again
    await clock.sleep(POLL_MS);
  }
  return false;
}

/**
 * Loads the passkey page again with its request refused, and returns once one of
 * `ways` (or Back, on the bridge page) shows. Clicks nothing, types nothing. The
 * caller must not have typed a password or a code yet: a reload would send it a
 * second time. Takes at most `waitMs` plus UNDO_MS, also on a tab that stopped answering.
 */
export async function declinePasskey(onTab: OnTab, origins: string[], waitMs: number, ways: string[], clock: DeclineClock): Promise<DeclineOutcome> {
  const end = clock.now() + waitMs;
  let out: DeclineOutcome;
  try {
    out = await clock.within(() => onTab(async (raw): Promise<DeclineOutcome> => {
      const capped = (ms: number) => ((method, params) => clock.within(() => raw(method, params), Math.min(ms, end - clock.now()))) as Send;
      const send = capped(waitMs), read = capped(READ_MS);
      const isPasskey = (k: string) => k === "passkey" || k === "bridge";
      const old = await getLoaderId(send);
      const before = await readState(send, []);
      if (!before || !origins.includes(before.origin) || !isPasskey(before.kind)) return { ok: true }; // it moved on by itself
      let script = "";
      try {
        await send("Page.enable", {});
        script = (await send<{ identifier?: string }>("Page.addScriptToEvaluateOnNewDocument", { source: refuseExpr(origins) }))?.identifier ?? "";
        if (!old || !script) return { ok: false, reason: "passkey_decline_failed" };
        try { await send("Page.reload", { loaderId: old }); } catch (e) {
          // The browser refuses when the tab has moved on by itself since: that page is not ours to
          // reload, and the driver reads it afresh. No answer at all is a failure: the reload may still come.
          if (e instanceof CdpError && e.code === "cdp_error" && ![old, ""].includes(await getLoaderId(send))) return { ok: true };
          throw e;
        }
        let landedAt: number | undefined;
        for (;;) {
          try {
            // Until the reload lands, reads still see the old page. Going on from there could
            // type a password that the reload then sends again, so only a new document counts.
            const now = await getLoaderId(read);
            const s = now && now !== old ? await readState(read, []) : null;
            if (s && !origins.includes(s.origin)) return { ok: true };
            if (s && !isPasskey(s.kind) && s.kind !== "unknown") return { ok: true };
            if (s) {
              landedAt ??= clock.now();
              if (await findButton(read, ways)) return { ok: true };
              if (clock.now() - landedAt >= BACK_GRACE_MS && await evalBool(read, backExpr(false))) return { ok: true };
            }
          } catch { /* mid-load: read again */ }
          if (clock.now() >= end) return { ok: false, reason: "passkey_page_no_way_out" };
          await clock.sleep(POLL_MS);
        }
      } finally {
        // Closing the session drops it too.
        if (script) await clock.within(() => raw("Page.removeScriptToEvaluateOnNewDocument", { identifier: script }), REMOVE_MS).catch(() => {});
      }
    }), waitMs + REMOVE_MS);
  } catch { out = { ok: false, reason: "passkey_decline_failed" }; }
  // On a new connection, so it also runs when the first one broke.
  if (!(await passkeyOff(onTab, clock))) return { ok: false, reason: "passkey_decline_not_undone" };
  return out;
}
