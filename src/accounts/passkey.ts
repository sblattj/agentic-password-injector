import { CdpError, getLoaderId, type Send } from "../cdp.ts";
import { UNDO_MS, backExpr, findButton, readState } from "./drive.ts";

// Gets the account browser past a passkey page that waits for a security window
// nobody will answer. From before the user name is sent until just before a password
// or code is typed, navigator.credentials answers every passkey request but autofill on the IdP's
// own origins with NotAllowedError, exactly what a person pressing Cancel gives it.
// The page then shows its other ways to sign in, on its first and only load.
//
// A request that was already waiting before that cannot be ended from outside. Only
// then is the page loaded again, as the last way: a page that was reached by a form
// POST can answer a reload with an error page.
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
/** Letting go of the held refusal: its own calls, and all of it. The rest of UNDO_MS is for the open page. */
const LET_GO_MS = 4_000, GONE_MS = 6_000;
/** Connections one run may open to hold the refusal (a new one only when the last one ended). */
const MAX_HOLDS = 3;

/**
 * Page-world: refuse passkey requests in this document, on `origins` only, top frame only.
 * Autofill requests (get() with mediation "conditional") open no window and go through.
 * `early`: runs before the page's own scripts, so none of its requests can be older. Ends by
 * itself when the page is left, so a page the browser keeps for Back does not come back refusing.
 * All or nothing: when one of the two functions cannot be replaced, the other is put back.
 */
export function refuseExpr(origins: string[], early = false): string {
  return `(()=>{try{if(window!==window.top||!${JSON.stringify(origins)}.includes(location.origin)||window.${KEY})return;` +
    `const P=CredentialsContainer.prototype;const was={get:Object.getOwnPropertyDescriptor(P,'get'),create:Object.getOwnPropertyDescriptor(P,'create')};let on=true,n=0;` +
    `const off=()=>{on=false;for(const k of ['get','create'])try{Object.defineProperty(P,k,was[k])}catch(_){}window.removeEventListener('pagehide',off);` +
    `delete window.${KEY};return P.get===was.get.value&&P.create===was.create.value};off.refused=()=>${early}?'all':n?'some':'';` +
    `Object.defineProperty(window,'${KEY}',{configurable:true,value:off});window.addEventListener('pagehide',off);try{` +
    `for(const k of ['get','create']){const f=was[k].value;Object.defineProperty(P,k,{...was[k],value:function(o){` +
    `if(on&&o&&o.publicKey&&!(k==='get'&&o.mediation==='conditional')){n++;return new Promise((_,no)=>setTimeout(()=>no(new DOMException('The operation either timed out or was not allowed.','NotAllowedError')),50))}` +
    `return f.apply(this,arguments)}})}}catch(_){off()}}catch(_){}})()`;
}

/** True when `refuseExpr` no longer acts in the document, not even through a copy of its functions the page kept. */
export const OFF_EXPR = `(()=>window.${KEY}?window.${KEY}()===true:true)()`;

/**
 * "all": this document's passkey requests were refused from its start, so none is waiting. "some": one was
 * refused since, which proves nothing about an older one: worth a wait before the page is loaded again.
 * "": none was. That is a page that was open before the run, or came back by Back and may have asked before
 * it was covered again.
 */
const REFUSED_EXPR = `(()=>window.${KEY}?window.${KEY}.refused():'')()`;

/** Read-only: did a reload end on the browser's or the server's error page? */
export const ERROR_PAGE_EXPR =
  `(()=>{const n=performance.getEntriesByType('navigation')[0];const t=(document.body&&document.body.innerText||'').slice(0,4000);` +
  `return location.protocol==='chrome-error:'||!!n&&n.responseStatus>=400||/\\bAADSTS\\d{4,}|only accepts? POST|method not allowed/i.test(t)})()`;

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
export async function passkeyOff(onTab: OnTab, clock: DeclineClock, forMs = UNDO_MS - REMOVE_MS): Promise<boolean> {
  const end = clock.now() + forMs;
  while (clock.now() < end) {
    const ms = Math.min(READ_MS, end - clock.now());
    if (await clock.within(() => onTab((s) => evalBool(s, OFF_EXPR)), ms).catch(() => false)) return true; // a page mid-load is asked again
    await clock.sleep(POLL_MS);
  }
  return false;
}

export interface Refusal {
  /** Refuse from now on, in the open page and every later one. Cheap to call again. False when it is not in place. */
  on: () => Promise<boolean>;
  /** Ends it for good and undoes it in the open page. True only when both are confirmed. Takes at most UNDO_MS. */
  off: () => Promise<boolean>;
  /** Was it ever asked for? Then `off` is owed. */
  used: () => boolean;
}

interface Hold { send?: Send; id: string; asked: boolean; evals: number; removed: boolean; over: boolean; letGo: () => void }

/**
 * Refuses passkey requests from the first moment of every page of `origins`. The browser
 * runs such a script only for as long as the connection that registered it stays open, so
 * one is held open from `on` to `off`. `tabGone`: is it certain that the tab no longer exists?
 * Then no page of it is left to undo anything in.
 */
export function passkeyRefusal(onTab: OnTab, origins: string[], clock: DeclineClock, tabGone?: () => Promise<boolean>): Refusal {
  const holds: Hold[] = [];
  let stopped = false;
  const noTab = () => tabGone ? clock.within(tabGone, REMOVE_MS / 2).catch(() => false) : Promise.resolve(false);
  const closed = (h: Hold) => h.send?.closed?.() === true;
  // Gone: never registered, or taken out by name, or its connection has ended. In the last case an
  // unanswered evaluate could still run, and refuse again after the undo: then nothing is certain.
  const gone = (h: Hold) => !h.asked || h.removed || (closed(h) && h.evals === 0);
  const evaluate = async (h: Hold, expression: string) => {
    h.evals++;
    try { await h.send!("Runtime.evaluate", { expression, returnByValue: true }); } catch (e) {
      if (!(e instanceof CdpError && e.code === "cdp_error")) throw e; // an error from the browser is an answer too
    }
    h.evals--;
  };
  const open = () => new Promise<boolean>((done) => {
    let letGo = () => {};
    const until = new Promise<void>((r) => { letGo = r; });
    const h: Hold = { id: "", asked: false, evals: 0, removed: false, over: false, letGo };
    holds.push(h);
    onTab(async (send) => {
      h.send = send;
      if (stopped) return;
      // With the Page domain on, the browser leaves a page's dialogs to us, and the page stands still until one is answered.
      send.on?.((m, p) => { if (m === "Page.javascriptDialogOpening") send("Page.handleJavaScriptDialog", { accept: p?.type === "alert" || p?.type === "beforeunload" }).catch(() => {}); });
      await send("Page.enable", {}); // without it the script is not run
      if (stopped) return;
      h.asked = true;
      h.id = (await send<{ identifier?: string }>("Page.addScriptToEvaluateOnNewDocument", { source: refuseExpr(origins, true) }))?.identifier ?? "";
      if (!h.id) return;
      done(true);
      await until;
      await clock.within(async () => {
        await send("Page.removeScriptToEvaluateOnNewDocument", { identifier: h.id });
        await evaluate(h, OFF_EXPR); // answered in order: no earlier evaluate of this connection is left to run
        h.removed = true;
      }, LET_GO_MS);
    }).catch(() => {}).finally(() => { h.over = true; done(false); });
  });
  return {
    used: () => holds.length > 0,
    on: async () => {
      if (stopped) return false;
      let h = holds.at(-1);
      if (h && closed(h)) h.letGo();
      if (!h || h.over || closed(h)) {
        if (holds.length >= MAX_HOLDS || !(await clock.within(open, READ_MS).catch(() => false))) return false;
        h = holds.at(-1)!;
      }
      if (!h.id) return false;
      const held = h;
      await clock.within(() => evaluate(held, refuseExpr(origins)), READ_MS).catch(() => {}); // the open page, once per page
      return !closed(held);
    },
    off: async () => {
      stopped = true;
      const end = clock.now() + UNDO_MS;
      for (const h of holds) h.letGo();
      if (await noTab()) return true;
      while (!holds.every(gone)) {
        if (clock.now() >= end - UNDO_MS + GONE_MS) return noTab();
        await clock.sleep(50);
      }
      return await passkeyOff(onTab, clock, end - REMOVE_MS - clock.now()) || noTab();
    },
  };
}

export interface DeclineOptions {
  /** A refusal is held for the run (`passkeyRefusal`), and its owner undoes it: leave it in place at the end. */
  held?: boolean;
  onReload?: () => void;
}

/**
 * Waits until the passkey page, its request refused, shows one of `ways` (or Back, on the
 * bridge page). A page whose request was waiting before anything was refused is loaded
 * again first. Clicks nothing, types nothing. The caller must not have typed a password or
 * a code yet: a reload would send it a second time. Takes at most `waitMs` plus UNDO_MS,
 * also on a tab that stopped answering.
 */
export async function declinePasskey(onTab: OnTab, origins: string[], waitMs: number, ways: string[], clock: DeclineClock, o: DeclineOptions = {}): Promise<DeclineOutcome> {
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
      const refused = (await send<{ result: { value?: string } }>("Runtime.evaluate", { expression: REFUSED_EXPR, returnByValue: true }))?.result?.value;
      /** Null when no way out showed by `until`. */
      const wayOut = async (until: number, reload: boolean): Promise<DeclineOutcome | null> => {
        let landedAt: number | undefined;
        for (;;) {
          try {
            // Until the reload lands, reads still see the old page. Going on from there could
            // type a password that the reload then sends again, so only a new document counts.
            const now = reload ? await getLoaderId(read) : "";
            const s = !reload || (now && now !== old) ? await readState(read, []) : null;
            if (reload && s?.origin === "null" && await evalBool(read, ERROR_PAGE_EXPR)) return { ok: false, reason: "passkey_reload_error_page" };
            if (s && !origins.includes(s.origin)) return { ok: true };
            if (s && !isPasskey(s.kind) && s.kind !== "unknown") return { ok: true };
            if (s) {
              landedAt ??= clock.now();
              if (await findButton(read, ways)) return { ok: true };
              if (clock.now() - landedAt >= BACK_GRACE_MS) {
                if (await evalBool(read, backExpr(false))) return { ok: true };
                if (reload && await evalBool(read, ERROR_PAGE_EXPR)) return { ok: false, reason: "passkey_reload_error_page" };
              }
            }
          } catch { /* mid-load: read again */ }
          if (clock.now() >= until) return null;
          await clock.sleep(POLL_MS);
        }
      };
      const none: DeclineOutcome = { ok: false, reason: "passkey_page_no_way_out" };
      if (refused === "all") return await wayOut(end, false) ?? none;
      if (refused === "some") {
        const out = await wayOut(clock.now() + waitMs / 2, false);
        if (out) return out;
      }
      let script = "";
      try {
        await send("Page.enable", {});
        script = (await send<{ identifier?: string }>("Page.addScriptToEvaluateOnNewDocument", { source: refuseExpr(origins, true) }))?.identifier ?? "";
        if (!old || !script) return { ok: false, reason: "passkey_decline_failed" };
        o.onReload?.();
        try { await send("Page.reload", { loaderId: old }); } catch (e) {
          // The browser refuses when the tab has moved on by itself since: that page is not ours to
          // reload, and the driver reads it afresh. No answer at all is a failure: the reload may still come.
          if (e instanceof CdpError && e.code === "cdp_error" && ![old, ""].includes(await getLoaderId(send))) return { ok: true };
          throw e;
        }
        return await wayOut(end, true) ?? none;
      } finally {
        // Closing the session drops it too.
        if (script) await clock.within(() => raw("Page.removeScriptToEvaluateOnNewDocument", { identifier: script }), REMOVE_MS).catch(() => {});
      }
    }), waitMs + REMOVE_MS);
  } catch { out = { ok: false, reason: "passkey_decline_failed" }; }
  // On a new connection, so it also runs when the first one broke.
  if (!o.held && !(await passkeyOff(onTab, clock))) return { ok: false, reason: "passkey_decline_not_undone" };
  return out;
}
