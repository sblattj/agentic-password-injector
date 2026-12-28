import type { Send } from "./cdp.ts";

/**
 * A sign-in page that draws nothing while its tab is hidden.
 *
 * THE FAILURE. Some identity-provider login pages render their form only once the
 * page is visible: they wait for `visibilitychange` to "visible", or draw from
 * requestAnimationFrame, which a hidden page never runs. In a background tab such a
 * page loads and stays blank, so `login` refused with `no_password_field` and
 * `fill_credential {field:"username"}` with `no_username_field`, with nothing saying
 * why.
 *
 * WHAT WAS MEASURED (headless Helium; a fake page that draws its form from a rAF
 * scheduled only while document.visibilityState is "visible"): in a background tab,
 * `Emulation.setFocusEmulationEnabled {enabled:true}` on the page session made it
 * "visible" and the form drew within a few ms. Turning the emulation off put it back
 * to "hidden" and the form STAYED drawn. No tab or window moved.
 *
 * THE FLOW. Only after detection found no field. Probe: the main document is
 * "hidden". Then emulate focus on this page only, wait for the count of form
 * controls to GROW, and switch the emulation back off, whatever happened. The
 * caller then detects again. A visible page returns undefined: nothing happens and
 * nothing is reported.
 *
 * Issue #19: an earlier version also required the hidden page to have NO controls
 * and under 300 characters of text. A real site's sign-in shell already shows its
 * header, footer and a menu button before the form draws, so that page was taken
 * for a content page, never drawn, and the username box was never found. The
 * caller only gets here after its field search failed on an origin-matched tab,
 * so a short, switched-off-again emulation is the cheaper mistake.
 *
 * Identity-provider neutral: nothing here looks at a host name.
 */

export interface HiddenFormProbe {
  visibility: string;
  /** Form controls in the document (open shadow roots and same-origin frames included). */
  controls: number;
  /** Length of the body's text, trimmed and capped. */
  textLength: number;
}

/** How long to wait for a control while focus is emulated (the measured draw took a few ms). */
export const HIDDEN_FORM_WAIT_MS = 1_500;

export const HIDDEN_FORM_PROBE_EXPRESSION =
  "(function(){var Q='input:not([type=hidden]),textarea,select,button,[contenteditable]:not([contenteditable=false])';" +
  "var n=0;var walk=function(root){n+=root.querySelectorAll(Q).length;var all=root.querySelectorAll('*');" +
  "for(var i=0;i<all.length&&i<5000;i++){if(all[i].shadowRoot)walk(all[i].shadowRoot);" +
  // Same-origin frames count too: a sign-in form can sit in one (src/frames.ts).
  "if(all[i].tagName==='IFRAME'){var d=null;try{d=all[i].contentDocument;}catch(e){}if(d)walk(d);}}};" +
  "try{walk(document);}catch(e){}" +
  "var t=0;try{t=(document.body?document.body.innerText||'':'').replace(/\\s+/g,' ').trim().length;}catch(e){}" +
  "return {visibility:document.visibilityState,controls:n,textLength:Math.min(t,100000)};})()";

/** What happened, when the page was hidden and blank. Never carries page text. */
export interface HiddenFormReport {
  /** New form controls showed up under focus emulation and were still there after it was switched off. */
  drawn: boolean;
  /** Fixed text for the tool result: the cause and the fix. */
  hint: string;
}

const CAUSE =
  "This tab is hidden (document.visibilityState \"hidden\") and the field was not on the page: " +
  "some sign-in pages only draw their form while the tab is visible.";

/** The fix, phrased for cdp-toolkit, the browser driver this server is used beside. */
export const SHOW_THE_TAB =
  "Show the tab and retry: select_page {focus:true}, or open the page with new_page {focus:true}.";

export const HIDDEN_FORM_HINTS = {
  /** Emulation drew a form, but not the field that was asked for. */
  drawn: `${CAUSE} Focus was emulated for a moment and the page drew, but not the field asked for. ${SHOW_THE_TAB}`,
  /** Emulation drew nothing, or what it drew went away again. */
  notDrawn: `${CAUSE} Focus was emulated for a moment and it drew nothing new. ${SHOW_THE_TAB}`,
} as const;

export interface DrawHiddenFormOptions {
  waitMs?: number;
  pollMs?: number;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
}

async function probe(send: Send): Promise<HiddenFormProbe | undefined> {
  try {
    const r = await send<{ result?: { value?: HiddenFormProbe } }>("Runtime.evaluate", {
      expression: HIDDEN_FORM_PROBE_EXPRESSION,
      returnByValue: true,
    });
    const v = r?.result?.value;
    return v && typeof v.visibility === "string" && typeof v.controls === "number" ? v : undefined;
  } catch {
    return undefined;
  }
}

/**
 * When the page is hidden, emulate focus briefly so it draws, then switch the
 * emulation back off. `drawn` means the control count grew and stayed grown.
 * Returns undefined when the page is not hidden (nothing was done). Never throws.
 */
export async function drawHiddenForm(send: Send, o: DrawHiddenFormOptions = {}): Promise<HiddenFormReport | undefined> {
  const now = o.now ?? Date.now;
  const sleep = o.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const waitMs = o.waitMs ?? HIDDEN_FORM_WAIT_MS;
  const pollMs = o.pollMs ?? 50;

  const first = await probe(send);
  if (!first || first.visibility !== "hidden") return undefined;
  const base = first.controls;

  let drew = false;
  let emulated = false;
  try {
    await send("Emulation.setFocusEmulationEnabled", { enabled: true });
    emulated = true;
    const until = now() + waitMs;
    for (;;) {
      const p = await probe(send);
      if (p && p.controls > base) { drew = true; break; }
      if (now() >= until) break;
      await sleep(pollMs);
    }
  } catch {
    drew = false;
  } finally {
    if (emulated) await send("Emulation.setFocusEmulationEnabled", { enabled: false }).catch(() => undefined);
  }
  if (drew) {
    const p = await probe(send);
    drew = !!p && p.controls > base;
  }
  return { drawn: drew, hint: drew ? HIDDEN_FORM_HINTS.drawn : HIDDEN_FORM_HINTS.notDrawn };
}
