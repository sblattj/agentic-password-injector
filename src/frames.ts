// Filling a sign-in form that sits inside a frame of the page's own origin.
//
// Some sites keep the name and password boxes in an <iframe> of their own
// origin. Field detection sees one document, so such a page answered
// `no_password_field`. This module finds the frames a fill may enter and hands
// out a `Send` whose page-world lookups run in that frame, so the detection,
// typing and submit code is the same code as for the top document.
//
// WHICH FRAMES. The browser's own frame tree decides (`Page.getFrameTree`:
// `securityOrigin`, the document's address, `loaderId`), never the page, the
// frame's `src` or `document.location`: a sandboxed frame has an opaque origin
// while its `location.origin` still reads as the real site. A frame is allowed
// only when it, and EVERY frame above it, has the origin the fill is bound to
// and a http(s) address of its own on that origin. So a foreign or opaque frame, anything
// under one, and about:blank, srcdoc, data: and blob: documents, and ones the page
// wrote itself, are refused. A
// frame in another process is not in the tree at all, which refuses it too. An
// element with a `sandbox` attribute is refused even with allow-same-origin. A
// document sandboxed only by its own response header, with allow-same-origin,
// keeps the real origin and is not told apart.
//
// WHEN. The tab's guard and the frame's own (`guard` below: same frame, same
// origin and same `loaderId`, all the way up) run right before every insert,
// and the insert itself (`FRAME_INSERT`) re-checks origin, parents, visibility
// and focus in the same synchronous step that types. `Input.insertText` goes to
// whatever holds focus when it arrives, which with several frames can be a
// document of another origin; this insert is tied to the element, and its
// execution context dies with the document, so there is no gap to swap into.

import type { Send } from "./cdp.ts";
import { GateAbort, type Guard } from "./gated.ts";
import { FRAME_STATE_FN, VISIBLE_FN } from "./inject.ts";
import { originMatches } from "./origin.ts";

/** One frame of `Page.getFrameTree`. */
export interface FrameNode {
  frame: { id: string; url?: string; loaderId?: string; securityOrigin?: string };
  childFrames?: FrameNode[];
}

/** An allowed frame, with the identity of each document from the top one down to it. */
export interface FrameRef { frameId: string; path: { id: string; loaderId: string }[] }

/** More same-origin frames than this and "only one matches" is not worth proving. */
export const MAX_FRAMES = 40;

const noHash = (u: string | undefined) => (u ?? "").split("#")[0];

function ownOrigin(n: FrameNode, origin: string): boolean {
  const f = n.frame;
  if (!f?.id || !f.loaderId || !f.securityOrigin || !originMatches(f.securityOrigin, origin)) return false;
  try {
    const u = new URL(f.url ?? "");
    return (u.protocol === "https:" || u.protocol === "http:") && originMatches(u.origin, origin);
  } catch { return false; }
}

/** The frames under `tree` a value bound to `origin` may be typed into. Pure; the top document itself is not one. */
export function allowedFrames(tree: FrameNode | undefined, origin: string): FrameRef[] {
  const out: FrameRef[] = [];
  const walk = (n: FrameNode, above: FrameRef["path"], urls: string[]) => {
    if (!ownOrigin(n, origin)) return; // and nothing under it either
    // A document written by a page above it carries that page's address. No
    // loaded frame can: browsers do not load a page inside itself.
    const url = noHash(n.frame.url);
    if (urls.includes(url)) return;
    const path = [...above, { id: n.frame.id, loaderId: n.frame.loaderId! }];
    if (above.length) out.push({ frameId: n.frame.id, path });
    for (const c of n.childFrames ?? []) walk(c, path, [...urls, url]);
  };
  if (tree) walk(tree, [], []);
  return out;
}

const samePath = (a: FrameRef["path"], b: FrameRef["path"]) =>
  a.length === b.length && a.every((x, i) => x.id === b[i].id && x.loaderId === b[i].loaderId);

async function readTree(send: Send): Promise<FrameNode | undefined> {
  return (await send<{ frameTree?: FrameNode }>("Page.getFrameTree"))?.frameTree;
}

/** Why a frame on the page was not searched. Fixed words; read from the page, so for the message only. */
export type RefusedFrame = "other_origin" | "sandboxed" | "no_own_address";

/** Visible frames of this document (open shadow roots included) that a fill never enters, by reason. */
const REFUSED_EXPR =
  `(()=>{const vis=${VISIBLE_FN};const out=[];const walk=(r)=>{for(const e of r.querySelectorAll('*')){` +
  `if(e.shadowRoot)walk(e.shadowRoot);if((e.tagName!=='IFRAME'&&e.tagName!=='FRAME')||!vis(e))continue;` +
  `const b=e.getBoundingClientRect();if(b.width<20||b.height<10)continue;` +
  `if(e.hasAttribute('sandbox')){out.push('sandboxed');continue}` +
  `let d=null;try{d=e.contentDocument}catch(_){}` +
  `if(!d)out.push('other_origin');else if(!/^https?:/.test(d.URL)||d.URL.split('#')[0]===document.URL.split('#')[0])out.push('no_own_address')}};` +
  `try{walk(document)}catch(_){}return [...new Set(out)]})()`;

const REFUSED_WORDS = new Set<string>(["other_origin", "sandboxed", "no_own_address"]);

/** One allowed frame, ready to be searched and typed into. */
export interface FramePlace {
  /** Page-world lookups run in this frame; everything else goes to the tab. */
  send: Send;
  /** The tab's guard, then this frame's. Throws `frame_changed`. */
  guard: Guard;
}
export interface FrameScan { places: FramePlace[]; refused: RefusedFrame[]; tooMany?: boolean }

async function refusedIn(send: Send): Promise<RefusedFrame[]> {
  try {
    const r = await send<{ result?: { value?: unknown } }>("Runtime.evaluate", { expression: REFUSED_EXPR, returnByValue: true });
    const v = r?.result?.value;
    return Array.isArray(v) ? v.filter((x): x is RefusedFrame => REFUSED_WORDS.has(x)) : [];
  } catch { return []; }
}

/** `send`, with every page-world lookup that names no context of its own moved into the frame's. */
function scopedSend(send: Send, contextId: number, origin: string): Send {
  const scoped = ((method: string, params: Record<string, unknown> = {}) =>
    send(method, method === "Runtime.evaluate" && params.contextId === undefined ? { ...params, contextId } : params)) as Send;
  scoped.on = send.on;
  scoped.root = send.root ?? send;
  scoped.frameOrigin = origin;
  return scoped;
}

/**
 * The visible frames a value bound to `bound` may be typed into. Never throws
 * for a frame that went away; that frame is simply not offered.
 */
export async function scanFrames(send: Send, guard: Guard, bound: string): Promise<FrameScan> {
  const origin = new URL(bound).origin;
  const refs = allowedFrames(await readTree(send), origin);
  const refused = new Set(await refusedIn(send));
  if (refs.length > MAX_FRAMES) return { places: [], refused: [...refused], tooMany: true };

  const places: FramePlace[] = [];
  for (const ref of refs) {
    const frameGuard: Guard = async () => {
      await guard();
      let now: FrameRef | undefined;
      try { now = allowedFrames(await readTree(send), origin).find((r) => r.frameId === ref.frameId); }
      catch { throw new GateAbort("tab_unavailable"); }
      if (!now || !samePath(now.path, ref.path)) throw new GateAbort("frame_changed");
    };
    try {
      // Our own world: the page cannot redefine the lookups that run in it.
      const w = await send<{ executionContextId?: number }>("Page.createIsolatedWorld", { frameId: ref.frameId, worldName: "apinj" });
      if (typeof w?.executionContextId !== "number") continue;
      const scoped = scopedSend(send, w.executionContextId, origin);
      const s = await scoped<{ result?: { value?: unknown } }>("Runtime.evaluate", {
        expression: `${FRAME_STATE_FN}(null,${JSON.stringify(origin)})`, returnByValue: true,
      });
      if (s?.result?.value !== "ok") continue;
      for (const r of await refusedIn(scoped)) refused.add(r);
      places.push({ send: scoped, guard: frameGuard });
    } catch { /* gone, or still loading */ }
  }
  return { places, refused: [...refused] };
}

export const REFUSED_FRAMES_HINT =
  "The page shows a frame that is never searched or filled (see refusedFrames): other_origin = another site's or an " +
  "opaque origin, sandboxed = a sandboxed frame, no_own_address = about:blank, srcdoc, blob or written by the page. A form in it has to be filled by a person.";
