// Keeping a browser password manager from offering to SAVE what the injector typed (issue #23).
//
// Apple's iCloud Passwords extension for Chromium (id pejdijmoenmkgeppbflobdenhhabjlaj)
// watches every password box through its content script: a document-level `input`
// listener and a `change` listener on the box record the value, and when the page
// navigates (beforeunload, navigate, or the box being removed) it sends the pair to
// its macOS helper, which raises "Save Password?". On a sign-up or set-password
// form with no username box the dialog even asks the human for a user name. That
// is a native window over the human's screen, and a second copy of the secret
// offered to a store nobody chose.
//
// Its content script runs in an isolated world we can reach over CDP, and the
// decision at navigation time is gated on one flag of its own,
// `g_shouldAttemptToSavePasswords`, which it already sets to false for a page the
// human marked "never save". So around every keystroke we set that flag to false
// in each of its worlds on the tab, and line its "already known" pair up with what
// it tracked, so that a later re-arm of the flag (its background re-sends the page
// setting) still finds nothing new to offer.
//
// What this does NOT do: read anything. The expressions write booleans and copy
// one of the extension's own variables onto another inside its world; nothing
// comes back but a status word. The page's own world is not touched, the page's
// events still fire, and the value still lands. Everything is best effort: a
// browser without the extension, a renamed variable or a CDP error leaves the fill
// exactly as it was before this module existed.
//
// APINJ_ALLOW_SAVE_OFFERS=1 turns it off (the extension then behaves as it would
// for a human typing).

import type { Send } from "./cdp.ts";

/** Chrome Web Store id of Apple's "iCloud Passwords" extension. */
export const ICLOUD_PASSWORDS_EXTENSION_ORIGIN = "chrome-extension://pejdijmoenmkgeppbflobdenhhabjlaj";

/**
 * Runs inside the extension's isolated world. Each step in its own try, so one
 * renamed variable does not undo the others. Returns a status word only.
 * `typeof` on an undeclared name is safe; on a top-level `let` still in its
 * temporal dead zone it throws, which the try turns into "absent".
 */
export const QUIET_EXPR =
  `(()=>{try{if(typeof g_shouldAttemptToSavePasswords==='undefined')return'absent'}catch(_){return'absent'}` +
  `try{g_shouldAttemptToSavePasswords=false}catch(_){}` +
  // The pair it tracks can lag the box (its input handler is rate-limited and the
  // change event waits for a blur), so read the boxes it follows, in its own world,
  // and record that value as both "tracked" and "already known".
  `const pin=(get,cur,sel)=>{let v;try{const c=get();v=c&&c.ForPageWideFill&&c.ForPageWideFill.value}catch(_){}` +
  `if(typeof v==='string'&&v.length){cur(v);sel(v)}else{try{sel(undefined)}catch(_){}}};` +
  `const align=()=>{` +
  `try{pin(()=>g_passwordControls,v=>{g_currentPassword=v},v=>{g_selectedPassword=v===undefined?g_currentPassword:v})}catch(_){}` +
  `try{pin(()=>g_usernameControls,v=>{g_currentUserName=v},v=>{g_selectedUserName=v===undefined?g_currentUserName:v})}catch(_){}};` +
  `align();try{setTimeout(align,0);setTimeout(align,300)}catch(_){}` +
  `try{return g_shouldAttemptToSavePasswords===false?'quiet':'armed'}catch(_){return'armed'}})()`;

export function saveOffersAllowed(env: Record<string, string | undefined> = process.env): boolean {
  return env.APINJ_ALLOW_SAVE_OFFERS === "1";
}

export interface SaveOfferQuieter {
  /** Quiet every known extension world on the tab. Never throws. Returns how many answered "quiet". */
  apply(): Promise<number>;
  /** Stop following new execution contexts. */
  close(): void;
}

const NOOP: SaveOfferQuieter = { apply: async () => 0, close: () => {} };

/**
 * The extension's worlds seen on one CDP connection. Chrome replays every live
 * execution context as an event only on the FIRST Runtime.enable of a
 * connection; a second enable (the password step after the username step of one
 * login) replays nothing. So the list lives as long as the connection's `send`,
 * and its listener with it.
 */
const tracked = new WeakMap<Send, Map<number, true>>();

function trackContexts(send: Send & { on: NonNullable<Send["on"]> }): { contexts: Map<number, true>; fresh: boolean } {
  const have = tracked.get(send);
  if (have) return { contexts: have, fresh: false };
  const contexts = new Map<number, true>();
  send.on((method, params) => {
    if (method === "Runtime.executionContextCreated") {
      const c = params?.context;
      if (c && typeof c.id === "number" && c.origin === ICLOUD_PASSWORDS_EXTENSION_ORIGIN) contexts.set(c.id, true);
    } else if (method === "Runtime.executionContextDestroyed") {
      contexts.delete(params?.executionContextId);
    } else if (method === "Runtime.executionContextsCleared") {
      contexts.clear();
    }
  });
  tracked.set(send, contexts);
  return { contexts, fresh: true };
}

/**
 * Find the extension's worlds on this tab (the connection's first Runtime.enable
 * replays every live execution context as an event before it answers) and keep
 * following new ones for the connection's life, so a frame that loads mid-fill
 * is covered on the next `apply`, and a second fill on the same connection sees
 * the worlds the first one found.
 *
 * A connection with no event stream (`send.on` absent, as in unit tests that pin
 * the exact CDP call order) gets a no-op and sends nothing.
 */
export async function openSaveOfferQuieter(send: Send, env: Record<string, string | undefined> = process.env): Promise<SaveOfferQuieter> {
  if (saveOffersAllowed(env) || typeof send.on !== "function") return NOOP;
  // One list per connection: a frame's scoped `Send` shares its tab's.
  send = send.root ?? send;
  const { contexts, fresh } = trackContexts(send as Send & { on: NonNullable<Send["on"]> });
  if (fresh) {
    try {
      await send("Runtime.enable");
    } catch {
      tracked.delete(send);
      return NOOP;
    }
  }
  return {
    async apply() {
      let n = 0;
      for (const id of [...contexts.keys()]) {
        try {
          const r = await send<{ result?: { value?: unknown } }>("Runtime.evaluate", {
            expression: QUIET_EXPR,
            contextId: id,
            returnByValue: true,
          });
          if (r?.result?.value === "quiet") n++;
        } catch { /* a context that went away mid-loop */ }
      }
      return n;
    },
    close: () => {},
  };
}
