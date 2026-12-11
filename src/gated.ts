import type { CdpError, Send } from "./cdp.ts";
import { ENDPOINT_REASONS } from "./endpoints.ts";
import { decideGate } from "./gate.ts";
import { originMatches } from "./origin.ts";
import type { ConsentOutcome } from "./consent.ts";
import { requestCancelled } from "./request.ts";

// The origin gate shared by every injecting tool. Split out of tools.ts so the
// passkey and one-time-code tools get these guarantees verbatim, without an
// import cycle through the tool registry.

/** What `gatedOnOrigin` needs: the tab, the socket, and the two live identities. */
export interface GateDeps {
  resolveTarget: (tabId: string) => Promise<{ wsUrl: string; url: string }>;
  withConn: <T>(wsUrl: string, fn: (send: Send) => Promise<T>) => Promise<T>;
  getOrigin: (send: Send) => Promise<string>;
  getLoaderId: (send: Send) => Promise<string>;
}

export type FillResult = {
  filled: boolean; submitted?: boolean; submitVia?: "click" | "trustedClick" | "requestSubmit"; reason?: string; hint?: string;
  /** `no_code` only: which step came up empty (issue #17). One of two fixed words, never message text. */
  detail?: "no_message" | "no_code_in_messages";
  /** `login` only: the password box was readable (type=text) after the submit and was set back to type=password. */
  passwordRemasked?: boolean;
  /** `login` only: the password box is readable and could not be set back. Do not snapshot the page. */
  passwordVisible?: boolean;
  /** `fill_totp` only: set when the code went to a STORED mapped origin, not the credential's (issue #10). */
  mappedOrigin?: string;
  /** Set when the tab matched a host on the credential's stored sibling list, not its saved origin (issue #12). */
  siblingHost?: string;
};

export const fail = (reason: string): FillResult => ({ filled: false, reason });

/**
 * Thrown by `guard` to abort a fill from deep inside `run` without typing.
 * Carries a fixed reason code, never a message that could echo page state.
 */
export class GateAbort extends Error {
  constructor(public reason: string) { super(reason); }
}

/**
 * A pre-keystroke check: resolves if the tab is still what was authorised, else
 * throws. Passed down into `typeIntoField` so the LAST thing before the keystroke
 * is another assertion, not a stale one from three round-trips ago (M3).
 */
export type Guard = () => Promise<void>;

// Reason codes raised as exceptions from inside `run` that must survive the outer
// catch verbatim instead of collapsing to `tab_unavailable` — the user needs to
// see WHY nothing was typed.
export const PASSTHROUGH_REASONS = new Set(["focus_lost", "input_dropped", "navigated_during_consent", "request_cancelled"]);

/**
 * A consent callback answers with an outcome, or a plain boolean (auto-approve
 * returns `true`; test doubles return either). Only `allow` / `true` proceeds.
 */
export type Consent = (boundOrigin: string) => Promise<boolean | ConsentOutcome>;

function outcomeOf(v: boolean | ConsentOutcome): ConsentOutcome {
  if (v === true) return "allow";
  if (v === false) return "deny";
  return v === "allow" || v === "timeout" || v === "cancelled" ? v : "deny";
}

/**
 * Everything after "which secret" is settled: connect, origin-check, consent,
 * gate, and hand `run` a guard that re-asserts before every keystroke.
 *
 * Split out of `gated` so a NAMED SECRET gets these guarantees verbatim rather
 * than in a second, subtly-different copy. What differs between a credential and
 * a secret is entirely upstream of here — which vault answers, what the dialog
 * says, which field is legal — and none of that belongs in the TOCTOU path.
 */
export async function gatedOnOrigin(
  d: GateDeps,
  tabId: string,
  savedOrigin: string | readonly string[],
  consent: Consent,
  run: (send: Send, guard: Guard, boundOrigin: string) => Promise<FillResult>,
  /** Issue #20: a fixed-shape hint for an `origin_mismatch`, given the tab's origin. Never page text. */
  mismatchHint?: (tabOrigin: string) => string | undefined,
): Promise<FillResult> {
  // A LIST of origins is only ever the credential's own origin plus a mapping
  // the human STORED with the entry (`fill_totp`, issue #10). Whichever one the
  // live tab matches becomes THE binding for the rest of the call: consent names
  // it, `decideGate` checks it, and `guard` re-checks it before every keystroke.
  const allowed = (typeof savedOrigin === "string" ? [savedOrigin] : [...savedOrigin]).filter(Boolean);
  let target: { wsUrl: string };
  try { target = await d.resolveTarget(tabId); } catch (e) {
    // An endpoint refusal says WHY (wrong name, read-only browser, bad config);
    // everything else, including a fetch failure, is still `tab_unavailable`.
    const code = (e as { code?: string })?.code;
    return fail(code && ENDPOINT_REASONS.has(code) ? code : "tab_unavailable");
  }

  try {
    return await d.withConn(target.wsUrl, async (send) => {
      let tabOrigin: string;
      let loaderId: string;
      try {
        tabOrigin = await d.getOrigin(send);
        loaderId = await d.getLoaderId(send);
      } catch { return fail("tab_unavailable"); }

      // Pre-consent short-circuit: never prompt about a tab we would refuse anyway.
      const bound = allowed.find((o) => originMatches(tabOrigin, o));
      if (!bound) {
        let hint: string | undefined;
        try { hint = mismatchHint?.(tabOrigin); } catch { hint = undefined; }
        return hint ? { ...fail("origin_mismatch"), hint } : fail("origin_mismatch");
      }
      // Fail closed: with no loaderId there is no way to prove the document did
      // not change under the dialog, so the fill is unverifiable, not "fine".
      if (!loaderId) return fail("tab_unavailable");

      /**
       * Called immediately before EVERY keystroke. Both facts must still hold:
       * the live origin still matches what the human authorised, AND the document
       * is the same load it was when they authorised it.
       */
      const guard: Guard = async () => {
        // The caller is gone (cancelled, or the transport closed): nothing it
        // asked for may still be typed (issue #1).
        if (requestCancelled()) throw new GateAbort("request_cancelled");
        let liveOrigin: string;
        let liveLoader: string;
        try {
          liveOrigin = await d.getOrigin(send);
          liveLoader = await d.getLoaderId(send);
        } catch { throw new GateAbort("tab_unavailable"); }
        if (liveOrigin !== tabOrigin || !originMatches(liveOrigin, bound)) {
          throw new GateAbort("navigated_during_consent");
        }
        if (!liveLoader || liveLoader !== loaderId) {
          throw new GateAbort("navigated_during_consent");
        }
      };

      const outcome = outcomeOf(await consent(bound));
      // A late Allow after the caller went away is dropped, not typed (issue #1).
      if (outcome === "cancelled" || requestCancelled()) return fail("request_cancelled");
      const g = decideGate({ tabOrigin, savedOrigin: bound, allow: outcome === "allow" });
      if (!g.ok) return fail(g.reason === "user_denied" && outcome === "timeout" ? "consent_timeout" : g.reason);

      // The dialog was open for up to APINJ_CONSENT_TIMEOUT_S seconds. Nothing below may assume the
      // tab is still the tab, hence the post-consent re-check and the per-keystroke
      // ones inside `run`.
      try { await guard(); } catch (e) { return fail((e as GateAbort).reason); }

      return await run(send, guard, bound);
    });
  } catch (e) {
    // Nothing past the gate should throw, but a socket death mid-flight must not
    // surface a raw message — collapse to a fixed reason.
    if (e instanceof GateAbort) return fail(e.reason);
    const code = (e as CdpError)?.code;
    if (code === "vault_locked" || code === "decrypt_failed" || PASSTHROUGH_REASONS.has(code)) return fail(code);
    return fail("tab_unavailable");
  }
}

