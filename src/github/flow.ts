// The github.com state machine: sign in (password, then TOTP from a stored seed
// or a GitHub Mobile approval), pass a sudo "Confirm access" page, then fill a
// token form and read the new token back. Every keystroke that carries an
// account fact goes through the injector's gated fills (`fill`, `totp`), so this
// module never holds the password or a one-time code. It does hold the new
// token for as long as it takes to hand it to the caller, and never logs it.
//
// The identity guard: before ANY click that creates or regenerates a token, the
// page's signed-in login (<meta name=user-login>) must equal the expected one.

import type { FillResult } from "../gated.ts";
import { LIST_TOKENS_EXPR, dateIn, setExpiryExpr, setRepoAccessExpr, setScopesExpr, setTextExpr, type GhState } from "./pages.ts";

export type TokenKind = "classic" | "fine-grained";

export interface TokenRequest {
  kind: TokenKind;
  name: string;
  /** Classic scopes. Fine-grained tokens take repository access instead. */
  scopes: string[];
  expiresDays: number;
  /** Fine-grained only: "none" = public repositories, read-only (GitHub's default). */
  repoAccess: "none" | "all";
}

export interface FlowDeps {
  origin: string;
  state: () => Promise<GhState | null>;
  navigate: (url: string) => Promise<void>;
  fill: (field: "username" | "password") => Promise<FillResult>;
  totp: () => Promise<FillResult>;
  click: (text: string) => Promise<boolean>;
  /** Runs a page-world expression and returns its value. Never used to read a secret except via `readToken`. */
  evaluate: <T>(expr: string) => Promise<T>;
  readToken: () => Promise<string | null>;
  onNumber: (n: string) => void;
  hasSeed: boolean;
  sleep: (ms: number) => Promise<void>;
  now: () => number;
  log: (line: string) => void;
}

export type FlowResult<T = undefined> = ({ ok: true } & (T extends undefined ? {} : { value: T })) | { ok: false; reason: string };

const STEP_MS = 30_000;
const POLL_MS = 700;

/** Reasons a run stops with. Fixed text; never page text that could carry a value. */
export const R = {
  wrongIdentity: "wrong_identity",
  timeout: "timeout",
  passwordRefused: "password_refused",
  otpRefused: "otp_refused",
  noSecondFactor: "no_supported_second_factor",
  fillFailed: (why?: string) => `fill_failed${why ? `:${why}` : ""}`,
  stuck: (kind: string) => `stuck_on_${kind}`,
} as const;

/** One TOTP code per 30 s window: a code GitHub just accepted is refused if typed again (sign-in, then sudo). */
export class TotpPacer {
  private last = -1;
  constructor(private d: Pick<FlowDeps, "now" | "sleep">) {}
  async ready(): Promise<void> {
    const step = Math.floor(this.d.now() / STEP_MS);
    if (step === this.last) await this.d.sleep((step + 1) * STEP_MS - this.d.now() + 1000);
  }
  used(): void { this.last = Math.floor(this.d.now() / STEP_MS); }
}

/**
 * Handles every authentication page until `done(state)` is true. Shared by the
 * sign-in and by sudo prompts on the token pages. `expect` is the lower-cased
 * login; a page signed in as anyone else stops the run.
 */
export async function authenticate(
  d: FlowDeps, expect: string, deadline: number, pacer: TotpPacer,
  done: (s: GhState) => boolean,
): Promise<FlowResult<GhState>> {
  let passwordTyped = 0, otpTyped = 0, numberShown: string | undefined, redirectedTo2fa = 0, sudoWalks = 0;
  const seen = new Map<string, number>();
  while (d.now() < deadline) {
    const s = await d.state().catch(() => null);
    if (!s) { await d.sleep(POLL_MS); continue; }
    if (s.login && s.login !== expect) return { ok: false, reason: R.wrongIdentity };
    if (done(s)) return { ok: true, value: s };
    const key = `${s.kind}:${s.path}`;
    seen.set(key, (seen.get(key) ?? 0) + 1);

    switch (s.kind) {
      case "login":
      case "sudo_password": {
        if (passwordTyped >= 1) {
          // The same password page again after a submit: wait a little for the redirect, then call it refused.
          if ((seen.get(key) ?? 0) > 12) return { ok: false, reason: R.passwordRefused };
          break;
        }
        if (s.kind === "login") {
          const u = await d.fill("username");
          if (!u.filled) return { ok: false, reason: R.fillFailed(u.reason) };
        }
        const p = await d.fill("password");
        if (!p.filled) return { ok: false, reason: R.fillFailed(p.reason) };
        passwordTyped++;
        d.log(s.kind === "login" ? "password typed; signing in" : "password typed; confirming access");
        const btn = s.kind === "login" ? "sign in" : "confirm";
        if (!(await d.click(btn))) d.log(`no "${btn}" button found; waiting for the page`);
        break;
      }
      case "otp":
      case "sudo_otp": {
        if (!d.hasSeed) {
          if (s.kind === "otp" && redirectedTo2fa < 2) { redirectedTo2fa++; await d.navigate(`${d.origin}/sessions/two-factor/mobile`); break; }
          return { ok: false, reason: R.noSecondFactor };
        }
        if (otpTyped >= 2) return { ok: false, reason: R.otpRefused };
        await pacer.ready();
        const t = await d.totp();
        if (!t.filled) return { ok: false, reason: R.fillFailed(t.reason) };
        pacer.used();
        otpTyped++;
        d.log("one-time code typed from the stored seed");
        // GitHub submits a complete code by itself; press Verify only if the page is still there.
        await d.sleep(2000);
        const again = await d.state().catch(() => null);
        if (again && again.kind === s.kind) await d.click("verify");
        break;
      }
      case "mobile":
      case "sudo_mobile": {
        if (d.hasSeed && s.kind === "mobile" && redirectedTo2fa < 2) {
          redirectedTo2fa++;
          await d.navigate(`${d.origin}/sessions/two-factor/app`);
          break;
        }
        if (s.number && s.number !== numberShown) { numberShown = s.number; d.onNumber(s.number); }
        break; // wait for the approval on the phone
      }
      case "twofa_other": {
        if (redirectedTo2fa >= 2) return { ok: false, reason: R.noSecondFactor };
        redirectedTo2fa++;
        await d.navigate(`${d.origin}/sessions/two-factor/${d.hasSeed ? "app" : "mobile"}`);
        break;
      }
      case "sudo_other": {
        // Passkey offered first: switch to a method this run can use. Captions only, at most 3 tries.
        if (sudoWalks >= 3) return { ok: false, reason: R.stuck(s.kind) };
        sudoWalks++;
        const ways = d.hasSeed
          ? ["use your authenticator app", "authenticator app", "use your password", "use password"]
          : ["use your password", "use password", "use github mobile", "github mobile"];
        for (const w of ways) if (await d.click(w)) break;
        break;
      }
      default:
        if ((seen.get(key) ?? 0) > 40) return { ok: false, reason: R.stuck(s.kind) };
    }
    await d.sleep(POLL_MS);
  }
  return { ok: false, reason: R.timeout };
}

const isAuthPage = (s: GhState) => ["login", "otp", "mobile", "twofa_other"].includes(s.kind);

/** Signs in on a fresh profile. Done once GitHub shows a signed-in page that is not an auth page. */
export async function signIn(d: FlowDeps, expect: string, deadline: number, pacer: TotpPacer): Promise<FlowResult> {
  await d.navigate(`${d.origin}/login`);
  const r = await authenticate(d, expect, deadline, pacer, (s) => s.login === expect && !isAuthPage(s));
  return r.ok ? { ok: true } : r;
}

/** Reads the signed-in login of the browser (any github page). "" when signed out. */
export async function whoami(d: FlowDeps, deadline: number): Promise<FlowResult<string>> {
  await d.navigate(`${d.origin}/settings/profile`);
  while (d.now() < deadline) {
    const s = await d.state().catch(() => null);
    if (s) return { ok: true, value: s.login };
    await d.sleep(POLL_MS);
  }
  return { ok: false, reason: R.timeout };
}

export interface Minted { token: string; regenerated: boolean }

/**
 * Creates the token, or regenerates the one already named `req.name`. The
 * session must already be signed in as `expect` (a sudo prompt is handled).
 * Never deletes or revokes any token or grant.
 */
export async function mintToken(d: FlowDeps, expect: string, req: TokenRequest, deadline: number, pacer: TotpPacer): Promise<FlowResult<Minted>> {
  const base = req.kind === "classic" ? "/settings/tokens" : "/settings/personal-access-tokens";
  const onForm = (kinds: string[]) => (s: GhState) => kinds.includes(s.kind);

  // 1. An existing token with this exact name is regenerated, not duplicated.
  await d.navigate(`${d.origin}${base}`);
  const listed = await authenticate(d, expect, deadline, pacer, (s) => s.path.replace(/\/$/, "") === base && s.login === expect);
  if (!listed.ok) return listed;
  const tokens = (await d.evaluate<{ name: string; href: string }[]>(LIST_TOKENS_EXPR).catch(() => [])) ?? [];
  const same = tokens.filter((t) => t.name === req.name && t.href.startsWith(`${base}/`));
  if (same.length > 1) return { ok: false, reason: "several_tokens_with_that_name" };
  const regenerate = same.length === 1;

  await d.navigate(`${d.origin}${regenerate ? `${same[0]!.href}/regenerate` : `${base}/new`}`);
  const want = regenerate ? ["regenerate"] : [req.kind === "classic" ? "token_new_classic" : "token_new_fine"];
  const form = await authenticate(d, expect, deadline, pacer, onForm(want));
  if (!form.ok) return form;

  // 2. Fill the form. Names and dates are not secrets; they are set directly.
  if (!regenerate) {
    const nameSel = req.kind === "classic" ? "#oauth_access_description" : "#user_programmatic_access_name";
    if (!(await d.evaluate<boolean>(setTextExpr(nameSel, req.name)))) return { ok: false, reason: "name_field_not_set" };
  }
  const exp = await d.evaluate<string | false>(setExpiryExpr(req.expiresDays, dateIn(req.expiresDays)));
  if (!exp) return { ok: false, reason: "expiry_control_not_found" };
  if (!regenerate && req.kind === "classic") {
    const missing = await d.evaluate<string[]>(setScopesExpr(req.scopes));
    if (missing.length) return { ok: false, reason: `unknown_scopes:${missing.join(",")}` };
  }
  if (!regenerate && req.kind === "fine-grained") {
    if (!(await d.evaluate<boolean>(setRepoAccessExpr(req.repoAccess)))) return { ok: false, reason: "repo_access_not_set" };
  }

  // 3. Identity guard, read fresh off the page right before the click.
  const before = await d.state().catch(() => null);
  if (!before || before.login !== expect) return { ok: false, reason: R.wrongIdentity };

  const button = regenerate ? "regenerate token" : "generate token";
  if (!(await d.click(button))) return { ok: false, reason: "generate_button_not_found" };

  // 4. Wait for the token. A confirm dialog (fine-grained) or a sudo prompt may come first.
  let confirmClicks = 0, onFormPolls = 0;
  while (d.now() < deadline) {
    await d.sleep(POLL_MS);
    const s = await d.state().catch(() => null);
    if (!s) continue;
    if (s.login && s.login !== expect) return { ok: false, reason: R.wrongIdentity };
    if (s.kind === "token_shown") {
      const token = await d.readToken();
      if (!token) return { ok: false, reason: "token_not_readable" };
      return { ok: true, value: { token, regenerated: regenerate } };
    }
    if (s.kind.startsWith("sudo_")) {
      const r = await authenticate(d, expect, deadline, pacer, (x) => !x.kind.startsWith("sudo_"));
      if (!r.ok) return r;
      continue;
    }
    if (s.error) return { ok: false, reason: `github_refused: ${s.error}` };
    // Still on the form after ~2 s: a confirmation dialog repeats the caption. Never a fast double submit.
    if (want.includes(s.kind) && ++onFormPolls % 3 === 0 && confirmClicks < 2) {
      const again = await d.state().catch(() => null);
      if (!again || again.login !== expect) return { ok: false, reason: R.wrongIdentity };
      if (await d.click(button)) confirmClicks++;
    }
  }
  return { ok: false, reason: R.timeout };
}

