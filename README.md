# agentic-password-injector

**A self-hosted version of 1Password's Secure Agentic Autofill / Infisical's Agent Vault — built on the password store your browser already has, the macOS Keychain, and a CDP connection. No subscription, no credential migration, and the model never sees the secret.**

It is an [MCP](https://modelcontextprotocol.io) server with eleven tools. When your agent hits a login wall, it calls `login({tabId, domain})`; the credential is read from a local vault and typed straight into the page's DOM inside *this* process. The only thing that crosses back into the model's context is `{filled: true}`.

---

## Why

Any secret that enters an LLM's context window must be treated as compromised. Transcripts are logged and cached, tool results are replayed on every subsequent turn, and a prompt injection on the page you're automating can ask the model to repeat what it just read. So the naive fix — decrypt a saved password, then type it with a normal `type_text` tool call — leaks it twice over (once in the tool call's arguments, once in the transcript) and ends with a password rotation.

The industry answer is **credential injection by a non-model component**: a separate process holds the secret and puts it into the page on the agent's behalf. That is exactly what this is, except the "vault" is the one already on your machine.

---

## Security model

This is the part that matters, so every claim below points at the code that implements it. If you're evaluating this, read those symbols rather than trusting this list.

### 1. No tool ever returns a secret

The secret is fetched from the vault and typed into the box as the browser's own text input (`CHECKED_INSERT`, `src/inject.ts`) entirely inside the MCP process. Every fill tool's return type is `FillResult = { filled: boolean; submitted?: boolean; submitVia?: "click" | "trustedClick" | "requestSubmit"; passwordRemasked?: boolean; passwordVisible?: boolean; mayHaveTyped?: string; reason?: string; hint?: string }` (`src/gated.ts`), and the passkey tools return `{ saved, name, origin, rpId }` / `{ used, reason? }` / `{ ok, passwordShown, passkeyRequest, clicked, reason? }` (`src/passkeys.ts`): there is no field a password, code or private key could travel in, and no reveal tool exists. Failure `reason`s come from a **fixed vocabulary** (`origin_mismatch`, `user_denied`, `vault_locked`, …); raw error text never escapes a tool, because a decrypt/Keychain error message can carry unaudited state (`secretFailReason` / `vaultFailReason` in `src/tools.ts`).

`test/leak.test.ts` is the load-bearing test for the password tools, with the same sentinel pattern for passkeys in `test/passkeys.test.ts` (the private key) and for one-time codes in `test/codes-tools.test.ts` (the code, the message text and the sender): it drives `login`, `fill_totp` and `fill_secret` through *every* return branch with a sentinel secret and asserts the sentinel — and, for `fill_secret`, its length and any mask of it — appears in no return value and no thrown message — and then asserts the sentinel *did* reach `typeIntoField`, so the absence-assertions are provably non-vacuous rather than testing nothing.

The plaintext's lifetime is also bounded on purpose: it is zeroed in a `finally` the moment the keystrokes are out (`login` / `fillCredential` in `src/tools.ts`), and the CDP dispatcher clears each command's timeout on settle, so a stale timer closure cannot keep the insert's params (the password) reachable for the timeout window (`createDispatcher`, `src/cdp.ts`).

### 2. Mandatory origin match, checked *before* the consent dialog

Every credential is bound to an origin **that comes from the vault, never from the request** (`savedOriginFor`, `src/tools.ts`). Before anything is typed, the tool reads the tab's **live** origin over CDP (`getOrigin`, `src/cdp.ts` — evaluated in the tab, never taken from the cached target-list URL) and compares it with `originMatches` (`src/origin.ts`, a normalized scheme+host+port equality, not a substring test).

That comparison happens **before** `confirmInjection` is called, so a mismatched tab cannot even raise a dialog — an attacker-controlled page must not be able to make you answer a prompt about someone else's domain. `decideGate` (`src/gate.ts`) is then the second, authoritative check, and it evaluates origin-match *first*, so a mismatch is refused regardless of what the user answered.

**Sibling hosts (opt-in).** A site that moves its sign-in page from `online.example.com` to `www.example.com` (or to an `identity.` host) would otherwise strand every login saved in the browser. A credential may carry a **stored** list of other hosts on the **same registrable domain** where it may also fill (`src/siblings.ts`). The list is keyed by the credential's saved origin and written by a person with `apinj-sibling-hosts set`, never by a tool call. It takes exact https hosts only (no wildcard, port or path), and "same registrable domain" is decided by the real Public Suffix List (`tldts`) with private suffixes included, so `a.github.io` and `b.github.io`, or `x.co.uk` and `y.co.uk`, never count as siblings. A bad entry is refused at save time and dropped again at fill time. With no list, nothing changes. A refusal on a host of the same site that is not on the list says so: the `origin_mismatch` result carries a `hint` with the exact `apinj-sibling-hosts set` command (hosts already listed kept), for a person to run if the host is real; a tab on any other site gets no hint. A sibling fill names the sibling host in the consent dialog, logs one stderr line (sibling host and saved origin, never a value), and returns `siblingHost`. Every guard above still binds to the exact host the tab matched. See [Sibling hosts](docs/keychain-setup.md#sibling-hosts-same-site-sign-in-pages).

### 3. The origin is re-asserted immediately before every keystroke (the TOCTOU close)

The consent dialog stays open for up to `APINJ_CONSENT_TIMEOUT_S` seconds (default 25). In that window the tab can be navigated away: by a page timer, a meta-refresh, a subframe navigating the top, or, most directly, the same prompt-injected model calling `navigate_page` through its own browser MCP. You truthfully approved `mybank.com`; the password lands on `evil.com`.

So a `Guard` (`src/tools.ts`) re-reads **both** the live origin **and** the main frame's `loaderId` (`getLoaderId`, `src/cdp.ts` — a browser-side identity for the current document load, read from the `Page` domain rather than from page-world JS) and runs immediately before *every* keystroke, not once before the pair. A same-origin string can survive a navigation, but any top-level document commit mints a new `loaderId`; both must be unchanged or the fill aborts with `navigated_during_consent`, having typed nothing.

The final re-assertion is *inside* `typeIntoField` (`src/inject.ts`), as the last thing before the insert (`resolve → focus → verify → guard → insert`), because a commit landing in the guard→`resolveObjectId` sub-window would otherwise leave a valid objectId on the *new* document (the selector stamp is deterministic and pre-placeable by an attacker page). If `submit: true` is requested, the guard runs again before the click, too.

Both facts are also required to be *knowable*: an empty `loaderId` fails closed as `tab_unavailable`, never as "unchanged". The live origin must be the same in the page's address and in the browser's own record of the document (`securityOrigin`); a page the browser has given no origin of its own, such as a sandboxed one, matches nothing (`origin_mismatch`).

**A form inside a frame gets the same check, plus the frame's own.** Some sites keep the name and password boxes in an `<iframe>` of their own origin. When the top document has no matching box, the fill looks in frames (`scanFrames`, `src/frames.ts`), under these rules:

- **The browser says what a frame's origin is**, never the page, the frame's `src` or `location.origin` (a sandboxed frame still shows the real site there). The frame and **every** frame above it must have exactly the origin the tab matched, at an http(s) address of that origin.
- **Refused:** a frame of any other origin (subdomain, port and scheme count), a frame with a `sandbox` attribute or an opaque origin, `about:blank`, `srcdoc`, `data:` and `blob:` documents, a document its parent wrote, and anything nested under one of those. (One written by another frame of the same origin can carry that origin's address and then counts as a page of it.) (A frame sandboxed only by its own response header, with `allow-same-origin`, keeps its real origin and is not told apart.) The result then carries `refusedFrames` (`other_origin`, `sandboxed`, `no_own_address`) and a `hint`. Two frames that both match give `ambiguous_frame`; more than 40 give `too_many_frames`.
- **Before every keystroke** the tab's guard runs, then the frame's: same frame, same origin, same `loaderId`, all the way up. The insert then checks origin, visibility and focus again and types in one step, tied to that one element.
- **A fill that stops part way says how far it got:** `reason` (`frame_changed`, `focus_lost`, ...) and `typed`, the names of the fields already typed. When the page went away around the insert itself, `mayHaveTyped` names the field that may be out: look before you retry. Never a value.

### 4. An opt-in per-use native Allow/Deny dialog

**Off by default: fills are auto-approved.** The origin binding (§1, §2, §5) and the per-keystroke guard (§3) still run on every fill; only the human prompt is skipped. Set `APINJ_CONFIRM=1` (also `true`/`yes`/`on`) in the server's env to turn the dialog back on, for both logins and named secrets (`dialogRequired`, `src/consent.ts`).

With it on, each fill raises a real macOS dialog (`buildDialogScript` / `confirmInjection`, `src/consent.ts`) showing the **bound host and the username**, never the password. It defaults to **Deny**, and anything other than an explicit Allow (including the timeout and any osascript failure) means nothing is typed. The caller-supplied domain is unauthenticated text, so it is rendered only as trailing context and only when it is domain-shaped and under 64 chars (`safeRequestedDomain`); otherwise the dialog shows the vault-derived origin alone, so a caller can't pad the prompt or talk you into clicking Allow.

#### The dialog and MCP gateway timeouts

A gateway or proxy in front of the server (ToolHive, an MCP router) usually cancels a backend tool call after about 30 seconds. Three things keep the dialog inside that limit (issue #1):

- **The dialog gives up after 25 seconds by default**, below the common 30 s limit, and an unanswered prompt returns `{filled: false, reason: "consent_timeout"}` instead of a transport error. Set `APINJ_CONSENT_TIMEOUT_S` (a whole number, 1 to 600) to change it; keep it a few seconds under your client's or gateway's tool-call timeout (`consentTimeoutS`, `src/consent.ts`).
- **The dialog never blocks the server.** `osascript` runs as an async child (`osascriptRunner`, `src/consent.ts`), so `tools/list`, health checks and other calls are answered while the prompt is up.
- **A late Allow is dropped.** Each `tools/call` carries its MCP abort signal (`src/request.ts`), which the SDK fires on `notifications/cancelled` or when the transport closes. On abort the dialog process is killed, and the gate checks the signal after consent and again before every keystroke, so an Allow that arrives after the caller has gone types nothing (`request_cancelled`). A gateway that drops a call without sending a cancel is covered by the timeout above: the dialog gives up before the caller does.

`fill_sms_code`, `fill_email_code` and the passkey tools wait for something after consent. That wait shares one budget with the dialog (the larger of `timeoutMs` and the consent timeout, counted from the start of the call), so a slow Allow followed by a full wait cannot outlive the gateway either. The `save_credential` dialog keeps its own 120 s limit, because a human has to find and paste a password; behind a 30 s gateway, answer it promptly or raise the gateway's timeout for that call.

### 5. Keychain credentials fail closed with no stored origin

A credential with no bound origin cannot be gated, so it is not injectable: `no_origin_binding`, refused before the connection and before any prompt (`gated`, `src/tools.ts`). There is deliberately **no** fallback to the caller's domain — that would mean comparing the tab against a value the caller chose, i.e. no binding at all, and `login({domain: "evil.com", name: "mybank"})` on `evil.com` would pass. Helium, Vivaldi and Arc logins carry their real origin already; Keychain entries carry whatever you stored in `-j` (see below).

### 6. No reveal path, and no enumeration oracle

`list_credentials` is metadata-only — origin, username, backend, `has_totp`. It never calls `getSecret()`, and the Keychain backend reads the password **lazily**: lookup reads attributes only (never `security -g`, which decrypts the item and prints the password on stderr), and `-w` (the secret) runs inside `getSecret()`, i.e. only on a path that already passed the origin gate *and* the dialog (`keychainLookup`, `src/vault/keychain.ts`).

Because `list_credentials` has no dialog and no origin gate (correctly — it returns no secrets), it is the cheapest sweep surface in the server, so lookups are refused for any key that would match everything: a bare TLD (`com`) or a public suffix (`co.uk`) is rejected by `isValidDomain` at the entry point (`src/tools.ts`) *and* independently by `isRegistrableDomain`/`hostMatches` in the vault (`src/vault/chromium.ts`), which matches on label boundaries so `evilmybank.com` never satisfies `mybank.com`. Neither check is allowed to be the only one.

### 7. Faults never masquerade as misses

A locked Keychain, a denied ACL, or an unreadable Helium, Vivaldi or Arc `Login Data` is a **vault error**, not `not_found` — reporting the latter reads as "you have no such credential" and sends you (or a retrying agent) hunting for an entry that was never the problem. `isItemNotFound` (`src/vault/keychain.ts`) treats only `errSecItemNotFound` as a miss; `classifyCopyError` (`src/vault/chromium.ts`) distinguishes ENOENT from denial; and a browser-store fault does not hide a credential in a later store but *is* re-thrown if every backend misses (`resolveCredentialWith`, `src/vault/index.ts`).

### 8. It refuses to guess which field to type into

Field choice is a pure, unit-tested function over what the page reports, not a `querySelector` gamble:

- **Honest visibility.** `offsetParent` is not a visibility test — it is truthy for an `opacity: 0`, `0×0`, or clipped input. A hidden decoy password box earlier in DOM order is a credential-capture primitive for anyone with script on the matched origin, so visibility means a non-zero rendered box, not `display:none`/`visibility:hidden`, and non-transparent (`VISIBLE_FN`, `src/inject.ts`).
- **Ambiguity refuses.** Two visible password inputs → `ambiguous_password_field`, not a coin flip reported as `filled: true` (`chooseFields`, `src/inject.ts`). An unlabelled username box is accepted only when it is the sole candidate (`chooseUsernameField`, `src/tools.ts`).
- **The value can only go into the box that was checked.** Focus is verified in its own round-trip, and again in the same step that types; that step runs on the box itself, not on whatever holds focus. Failure throws `focus_lost` and nothing is typed (`FOCUS_CHECK`, `CHECKED_INSERT`, `src/inject.ts`). A target that is not a text box is refused as `not_a_text_field`. The focus check is boolean-only and never reads `value`, so it is not a reveal path.
- **A background tab is brought to the front once, then given back** (issue #26). The insert lands in a background tab too (measured in headless Helium). If a browser or page still drops it, the field stays empty and the fill reports `input_dropped`. When that happens and the tab reads hidden, the fill activates its own tab, re-runs the origin and `loaderId` guard, retries once, and in a `finally` activates the tab that was in front before (the first focused visible tab, else the first visible one). It fronts only when it can name that tab, waits at most 3 s for its tab to turn visible, and never loops. A fill that landed this way returns `fronted: true` (`frontTab`, `src/front.ts`; `gatedOnOrigin`, `src/gated.ts`).
- **OTP fields are matched conservatively.** A bare "code" is deliberately *not* matched: "Zip code" and "Promo code" routinely precede the real OTP box, and typing a live one-time code into one is a disclosure (`OTP_RE`, `src/tools.ts`). Probe stamps are unique per call, so a stale attribute from a previous probe cannot make a later selector resolve to the wrong element.
- **Shadow roots are pierced, but nothing is installed on the page.** A field inside an open shadow root (`<atlas-input>`, Angular Material, Salesforce LWC) is invisible to `document.querySelector`, which finds only the host — so focus lands on the host and the keystroke goes elsewhere. `PIERCE_FN` (`src/inject.ts`) walks open shadow roots breadth-first as an **inline expression**, never a cached `window.__pierce` global: a page that pre-defines such a global would choose the target of every later injection. The focus check walks `shadowRoot.activeElement` down to the same element before comparing, so piercing and focus-verification are not mutually exclusive.
- **Login fields inside open shadow roots are found too, light DOM first.** `login` and `fill_credential` look for the password box in the light DOM exactly as before; only when there is no visible one does detection walk open shadow roots, in composed-tree order so the username box before the password is still the one chosen. A page that worked before keeps the same candidates and the same `ambiguous_password_field` refusals. With `submit:true` the Sign in button is found across shadow boundaries (the light-DOM form, the box's own component roots, or a sign-in-labelled button), and the typed field is blurred before the click, as a human's click does, so components that commit their value on `change` see it. Closed shadow roots stay unreachable.

### 9. Named secrets are a narrower capability, not a selector API

`fill_secret` reaches fields the credential tools deliberately will not — an SSN box, a freeze PIN, a segmented date of birth. The obvious way to build it is to accept a CSS selector, which is what a single-purpose script does safely *because a human typed the selector*. This server assumes the caller may be steered by page content, so handing it selector control would give back exactly the power the ambiguity refusal in §8 exists to withhold: name a visible attacker-controlled `input`, and the SSN renders on screen.

So the reach is granted **per entry, at storage time, by a human**, in the Keychain comment attribute (`parseComment`, `src/vault/keychain.ts`):

- `sel=allow` — this entry permits a caller-supplied `selector`. **Default deny.**
- `kind=text` — this secret may land in a non-password input. **Default deny**, which is the protection `chooseFields` gets for free by keying on `type === "password"`.

Everything else is unchanged: the origin binding is mandatory and fails closed, one consent dialog per injection (naming the *entry* as well as the bound origin, because "type ssn-full into forms.example.com" is a different question from "log in to forms.example.com"), and the `loaderId` guard re-asserted immediately before the keystroke. Resolution is **Keychain-only** — routing through the credential chain would let a Helium, Vivaldi or Arc row whose username matched the name substitute a saved login, from a backend that carries no flags.

Without `sel=allow`, auto-detection is one candidate or refuse (`chooseSecretField`, `src/tools.ts`). There is no naming heuristic and no focus tiebreak, unlike the OTP path: an SSN announces nothing about itself, does not expire in thirty seconds, and page script can focus whatever it likes. Adding an input creates ambiguity, and ambiguity refuses — so script on the matched origin can *deny* a fill but cannot redirect one.

Formats (`dashed`, `last4`, `first3`, `mid2`) are shaped inside the server so the caller never handles the value, and each **asserts exactly nine digits and refuses rather than sending** (`shape`, `src/secret.ts`) — without that, `last4` on a four-digit stored value returns the whole value. Nothing is read back: the return stays `{filled, reason?}`, with no length and no mask. The reference implementation's masking was wrong twice in one day for the same reason — secrecy is a property of the **format**, not the length, and a naive `len >= 8` test printed the last two digits of an 11-character dashed SSN.

### 10. Agent passkeys stay inside the server, and your own passkeys are never touched

`passkey_register` and `passkey_login` run a WebAuthn ceremony through the CDP `WebAuthn` domain with a **virtual authenticator attached to that one tab** (`withAuthenticator`, `src/passkeys.ts`). It is added, used and removed inside a single CDP connection, so the browser's real authenticators and the passkeys you created yourself are never offered, read or changed. Registration reads the new credential back with `WebAuthn.getCredentials` and stores the private key, credential id, rpId, user handle and sign count in the Keychain as `apinj-passkey:<name>`, bound to the origin, written over `security -i` stdin (`passkeyStore`, `src/vault/passkey.ts`). Sign-in passes the same origin gate and consent as the password tools, and only then decrypts the record (`getRecord` is lazy) and calls `WebAuthn.addCredential`. The rpId must be the origin's host or a parent of it (`rpIdFits`). Neither tool returns the key, the credential id or the user handle: register returns `{saved, name, origin, rpId}` and sign-in returns `{used, reason?}`.

`passkey_decline` is the one passkey tool with **no origin gate and no consent dialog**, because it touches no secret: it reads no vault entry, types nothing, and its authenticator holds no credential, so the only thing it can make a page do is fail a passkey request. What it can do on any visible tab is one user-gesture click on `selector` (or a reload), then clicks on links whose whole text is one of a fixed list of fallback labels (`DECLINE_OTHER_WAY_LINKS`, `DECLINE_PASSWORD_LINKS`), at most four. A host that gives a model only this server and wants every click behind a dialog should leave `passkey_decline` out of its allowlist. The password that follows still goes through `fill_credential`, with its own origin gate and dialog: a login saved for the start host (say `login.live.com`) does not fill a password box the fallback shows on another site's host (`login.microsoft.com`); that host needs its own entry, since sibling hosts only cover the same registrable domain.

### 11. One-time codes from Messages and Gmail are read, typed and dropped

`fill_sms_code` and `fill_email_code` wait (at most 25 s) for the newest code that arrived after `since`, then type it into the one-time-code field. They use the same gate as `fill_totp`: the tab must match a **saved credential's** origin for `domain`, then consent, then a guard before the keystroke (`fillCode`, `src/tools.ts`). Messages are read only after consent. Messages comes from `~/Library/Messages/chat.db`, opened read-only (`messagesSource`, `src/codes/messages.ts`); email comes from Gmail's read-only API using one OAuth token file per mailbox, named by `APINJ_GMAIL_TOKEN_FILE` (`gmailSource`, `src/codes/gmail.ts`). The return is `{filled, reason?, detail?}` only: never the code, the message text or the sender. A number is only taken when a code keyword is near it, and a WebOTP line (`@host #code`) naming another host is skipped (`extractCode`, `src/codes/extract.ts`).


### 12. A second browser is a name, never a URL

With `CDP_ENDPOINTS` set, a `tabId` of `endpoint:<name>/<targetId>` reaches another browser's DevTools port. The model only picks a **name**; every URL comes from the server's environment, so a tool call cannot aim the server at a browser the operator did not configure (`resolveTabRef`, `src/endpoints.ts`). A bare id is looked up on the default browser only, never searched for elsewhere. An endpoint marked `?mode=read` is refused by every tool that takes a `tabId` (`endpoint_read_only`), and that refusal, like `unknown_endpoint`, happens **before** the vault is read or a dialog shown (`tabRefReason`). Past that point nothing changes: the origin gate, consent, loaderId guard and visibility checks run against the chosen browser exactly as they do against the default one.

### 13. A browser password manager is not offered what the injector typed

A password manager extension watches password boxes and, when the page moves on, offers to **save** what was typed. For an injected fill that is a native window over the human's screen, and on a sign-up or set-password form with no username box Apple's iCloud Passwords extension even asks the human to type a user name. So around every keystroke (`typeIntoField`, `src/inject.ts`) the injector finds that extension's isolated world on the tab and turns its own "offer to save" flag off, the same flag it sets for a page the human marked "never save", and records what it tracked as already known (`src/saveOffer.ts`). Nothing is read back but a status word; the page's world is untouched and its events still fire. Covered today: Apple's iCloud Passwords extension for Chromium (`pejdijmoenmkgeppbflobdenhhabjlaj`). A browser without it, or a future version that renames its variables, gets the fill exactly as before. The browser's own built-in save prompt is not involved: the injector does not fill through it. `APINJ_ALLOW_SAVE_OFFERS=1` turns this off.

Two smaller pieces ride along. Before focus, a username, password or secret box is marked `autocomplete="off"`, a hint to other password managers that this box is not one to remember. A box the page already marked `off`, `new-password` or `one-time-code` is left alone, and code fields are never touched. It is never set to `new-password`, because a focused `new-password` box can open the browser's own "suggest a strong password" bubble. And every fill writes one local log row, so a later save prompt (or any surprise after a fill) can be matched to the fill before it:

- **Where:** `~/Library/Logs/agentic-password-injector/fills.jsonl` on macOS, `${XDG_STATE_HOME:-~/.local/state}/agentic-password-injector/fills.jsonl` elsewhere, or `APINJ_FILL_LOG=<path>` (`off` turns it off). Directory 0700, file 0600, JSON lines, append only.
- **A row:** `at` (ISO time), `host` (the page host), `kind` (`username`, `password`, `new-password` when the page marked the box so, `code` or `secret`), `landed`, `autocomplete` `{before, after}` (the standard words only; any other text is logged as `other`), `saveOffersQuieted` (extension worlds quieted), `client` `{name, version}` from the MCP `initialize`, `session` (`CLAUDE_CODE_SESSION_ID`) and `lane` (`FLEET_NAME`) when the server's environment has them, `pid` and `ppid`. Never a value, selector or URL path. A fill that typed nothing (the guard refused) writes no row.

---

## Non-goals and honest limitations

- **Not a password manager.** It reads existing vaults and can add a Keychain login, a TOTP seed or an agent passkey. No edit, generate, or delete.
- **It does not make banking hands-free.** Every fill is gated behind a human clicking Allow, per use. This makes agent-assisted login *possible with you approving each step*, not autonomous. If that's what you wanted, this is the wrong tool.
- **SMS and email codes are bound to the site, not to the message.** `fill_sms_code` checks the tab against your saved credential, but it cannot prove the code was meant for that site: a code from another service that arrives during the wait is typed in. Pass `since` right before you click "Send code" to keep the window short. There is **under one second of slack** before `since`, because a mailbox may keep only a whole-second time, and it can be the time the sender wrote the message: a code written at 15.6 s for a click at 15.136 s is stamped 15.000, even when it lands at 16.3 s. So a message stamped exactly on the start of `since`'s own second still counts; any other stamp before `since` does not. Such a code could also be an earlier request's, so the tool first watches up to 4 s for a newer one (less when the call's time runs out first, for example after a slow Allow), and does not type one this server process has already typed, or is typing in another call at that moment (it may have emptied the box by then, so do not run two code fills on one tab at once). What is left: an earlier code that this process never typed, stamped at the start of the new click's own second, is typed if no code with a later stamp comes in that wait. A page that takes the code and empties its box at once looks like one where nothing went in, so that code is not remembered as typed. Two codes on one stamp in two mailboxes cannot be put in order: once either is typed, the other may be refused, and a new code fixes that. An earlier code that is stamped after the new click is not told apart either, as before. Authenticator-app TOTP needs the seed in the Keychain: `save_totp` stores it while you enrol, or store it by hand.
- **`fill_sms_code` needs Full Disk Access** for the app running the server (System Settings > Privacy & Security > Full Disk Access, enable your terminal or the Claude app). Without it the tool returns `messages_access_denied` with a fixed `hint` (set `APINJ_FDA_HINT` to name your own launcher or grant script); it never asks for sudo. macOS charges the access to the process that launched the server (for a launchd job, the job's program), so under launchd prefer a small dedicated launcher binary as the job's program and grant only that, rather than a shared `node`/`bun`/`uv`. At startup the server logs `messages db: readable|denied|error` to stderr, so a grant can be checked in its own log (`APINJ_MESSAGES_PROBE=0` turns that off).
- **`fill_email_code` is Gmail only for now** and needs `APINJ_GMAIL_TOKEN_FILE` pointing at an `authorized_user` OAuth token file with the `gmail.readonly` scope (the shape Google's workspace MCP servers write). To watch several inboxes, join their token files with the path delimiter (`:` on macOS and Linux), e.g. `APINJ_GMAIL_TOKEN_FILE=~/tokens/work.json:~/tokens/personal.json`: every inbox is read and merged newest first, and an inbox whose token fails is skipped while the others still answer. Tokens are refreshed in memory only, one per file. Without any usable file the tool returns `email_source_unavailable`. The source is pluggable (`CodeSource`, `src/codes/types.ts`).
- **Passkey ceremonies need a visible tab.** Chromium refuses WebAuthn in a tab that is not visible (a background tab, a minimised window) with "page does not have focus", so the tools return `tab_not_visible` instead of trying. Agent passkeys are separate credentials the agent owns; they are not your synced passkeys and they do not sync anywhere.
- **macOS first; Linux and WSL 2 store their own entries.** On macOS the vault backends shell out to `security`. Elsewhere logins, named secrets, TOTP seeds, sibling hosts and passkeys live in an encrypted file store keyed by a passphrase you set (or libsecret, when an unlocked Secret Service is already running), managed with `apinj-secret-store`: see [docs/linux-secret-store.md](docs/linux-secret-store.md). The browser stores (under `~/Library`), the consent dialog (`osascript`), `save_credential`'s password dialog and `fill_sms_code` stay macOS only.
- **Chromium-family browser with a CDP debug port required.** Helium, Vivaldi, Arc, Chrome, Edge, Brave. No Firefox, no Safari.
- **Helium, Vivaldi and Arc are the only browser *vault* backends.** By default the store of the browser `CDP_BROWSER_APP` names (`Vivaldi`, `Helium` or `Arc`; the same variable cdp-toolkit reads) is read first, then the rest of Helium, Vivaldi, then the Keychain; with `CDP_BROWSER_APP` unset or naming another browser it is Helium then Vivaldi (`defaultStoreOrder`, `src/vault/index.ts`, issue #25). Arc is otherwise opt-in (set `APINJ_BROWSER_STORES=helium,vivaldi,arc`, a comma list from `helium,vivaldi,arc`, to add Arc, reorder, or drop stores; it always wins over `CDP_BROWSER_APP`, and an unknown name is an error, `parseStoreOrder`, `src/vault/index.ts`). Bitwarden is the opt-in fourth store (`bitwarden`, see [Bitwarden (opt-in)](#bitwarden-opt-in)). Chrome's own store is not read yet (the backend interface is pluggable; a `1password-op` backend doesn't exist either).
- **Bun-only.** `bun:sqlite`, `bun:test`, and direct `.ts` imports have no node equivalent, so there is no node engine range that would be true. Not zero-dependency either: it depends on `@modelcontextprotocol/sdk`.
- **The origin gate is the security boundary, and it is only as good as the stored origin.** A credential bound to a page that itself has an XSS is still injectable into that page.

---

## The eleven tools

| Tool | Arguments | Returns |
| --- | --- | --- |
| `list_credentials` | `domain` (required), `name?` | `{ credentials: [{ origin, username, backend, has_totp, sibling_hosts? }], reason? }` |
| `fill_credential` | `tabId`, `domain`, `field: "username" \| "password"` (required), `name?`, `events?` | `{ filled, siblingHost?, reason?, hint?, inFrame?, typed?, refusedFrames? }` |
| `login` | `tabId`, `domain` (required), `name?`, `submit?: boolean`, `events?` | `{ filled, submitted, submitVia?, passwordRemasked?, passwordVisible?, siblingHost?, reason?, hint?, inFrame?, typed?, refusedFrames? }` |
| `fill_totp` | `tabId`, `domain` (required), `name?`, `selector?` | `{ filled, mappedOrigin?, siblingHost?, reason?, inFrame?, typed?, refusedFrames? }` |
| `fill_secret` | `tabId`, `name` (required), `selector?`, `format?`, `events?` | `{ filled, reason?, inFrame?, typed?, refusedFrames? }` |
| `save_credential` | `name`, `origin`, `username` (required), `replace?` | `{ saved, name, origin, username, backend }` or `{ saved: false, reason }` |
| `save_totp` | `tabId`, `name`, `origin` (required), `account?`, `selector?`, `confirm?` | `{ saved, name, origin, account, verified, confirmTyped?, confirmReason? }` or `{ saved: false, reason }` |
| `passkey_register` | `tabId`, `name`, `origin` (required), `selector?`, `timeoutMs?`, `replace?`, `rpId?` | `{ saved, name, origin, rpId }` or `{ saved: false, reason, rpId? }` |
| `passkey_login` | `tabId`, `name` (required), `selector?`, `reload?`, `startOrigin?`, `timeoutMs?` | `{ used, reason? }` |
| `passkey_decline` | `tabId` (required), `selector?`, `reload?`, `toPassword?`, `timeoutMs?` | `{ ok, passwordShown, passkeyRequest, clicked, reason? }` |
| `fill_sms_code` | `tabId`, `domain` (required), `name?`, `selector?`, `since?`, `timeoutMs?`, `events?` | `{ filled, siblingHost?, reason?, inFrame?, typed?, refusedFrames? }` |
| `fill_email_code` | `tabId`, `domain` (required), `name?`, `selector?`, `since?`, `timeoutMs?`, `events?` | `{ filled, siblingHost?, reason?, inFrame?, typed?, refusedFrames? }` |

- `tabId` is a **CDP target id**, always explicit, never "the active tab". A bare id is a tab in the `CDP_BASE` browser. `endpoint:<name>/<targetId>` (cdp-toolkit's selector form) is a tab in a browser named in `CDP_ENDPOINTS`; see [Several browsers](#several-browsers-named-endpoints).
- `domain` is the domain of the *saved credential* (`github.com`), and must be a registrable domain.
- `name` selects a specific credential when several share a domain: a Helium, Vivaldi or Arc row whose username is `name`, or the Keychain entry stored under `apinj:<name>`. A supplied `name` that matches nothing is a miss, never a substitution — returning a different account would show the wrong username in the dialog.
- `login` is one origin check and **one** dialog for username + password (+ optional submit). `fill_credential` exists for identifier-first flows (Google, Microsoft) where the password field isn't on the page yet.
- **A sign-in form in a frame.** `fill_credential`, `login`, `fill_totp`, `fill_secret` and the code tools look in the top document first, then in frames of the page's own origin ([rules](#3-the-origin-is-re-asserted-immediately-before-every-keystroke-the-toctou-close)). A fill in a frame returns `inFrame: true`. In frames only a box that says what it is counts (type, `autocomplete`, name or label), never a lone unlabelled one, and when the top document has two or more boxes that cannot be told apart the call refuses instead of looking further. A box in the top document always wins: on a page with an email box of its own (a newsletter sign-up) next to the framed form, use `login`, which goes by the password box, not `fill_credential {field:"username"}`. The confirm box of `save_totp` and the passkey tools do not look in frames.
- `fill_totp` reads the seed, computes the code, types it, and drops both. Neither is ever returned. The tab must match the credential's origin, or a **mapped** origin stored on the `apinj-totp:<name>` entry: the origin the seed was enrolled on, plus any `fill=` origins you add by hand. That is for enrolment confirm boxes on another origin than the login. A mapped fill names the mapped origin in the consent dialog, logs one stderr line (entry, mapped origin, credential origin; never the seed or the code) and returns `mappedOrigin`. The mapping is never a call argument. With a `name`, a seed saved as `apinj-totp:<site>-<name>` (`github-alice`) is found too when `apinj-totp:<name>` is missing, only if its account is `<name>`. With no `name`, when `apinj-totp:<domain>` is missing, the seed of the login the domain resolved to is used: `apinj-totp:<username>` or `<site>-<username>`, only if its account is that username and its stored origin is on the credential's site. See `docs/keychain-setup.md`.
- `save_totp` stores an authenticator seed while you enrol, without the seed passing through the model: it reads the key from the element at `selector` inside the server (an `otpauth://` link, an element or input holding only the key, or a QR image via the browser's `BarcodeDetector`), or the page's one `otpauth://` link. There is no seed argument. The tab must be on `origin`. It refuses an existing seed, writes `apinj-totp:<name>` over `security -i` stdin with `origin` as the enrolment origin, reads it back and computes one code to prove it works; with `confirm: true` it types that first code into the one-time-code field on the same tab. It returns metadata only: never the seed, a mask of it, or a code.
- `fill_secret` types a **named non-credential secret** — an SSN, a freeze PIN, a date of birth, an account number. It takes no `domain`: the Keychain entry `apinj:<name>` *is* the lookup key, and its stored origin is the binding. See [named secrets](#9-named-secrets-are-a-narrower-capability-not-a-selector-api) below and `docs/keychain-setup.md`.
- `save_credential` adds a Keychain login without the model ever seeing the password. The caller names the entry, the site and the username; a native macOS dialog with a **hidden** answer field asks the human to type or paste the password, and the value goes straight from that dialog to `security -i` over stdin (never argv, never a return value). The dialog **always** appears, whatever `APINJ_CONFIRM` says, because only a human can supply the secret. The entry is `apinj:<name>` bound to the normalised origin, so `login({ domain, name })` finds it afterwards. See `docs/keychain-setup.md`.
- `passkey_register` arms a virtual authenticator on the tab, clicks `selector` (the site's "Create a passkey" button) as a user gesture, waits up to `timeoutMs` (default 20 s, max 25 s) for the site to create the credential, then saves it as `apinj-passkey:<name>` bound to `origin`. Without `selector`, the agent clicks the button itself while the call waits. `passkey_login` does the same for sign-in with the saved credential and writes back the new sign count. The tab must be visible.
- **Hand-offs to another origin.** Some sites start the ceremony on one origin and run it on another (an account page that sends you to the identity provider's host). `passkey_register` with `rpId` saves a credential for exactly that rpId even when it does not fit `origin`, and binds the entry to the origin the ceremony actually ran on in that tab (else `https://<rpId>`); the consent dialog names both hosts ("Create an agent passkey for login.example.com, starting on account.example.com"). Without `rpId`, a credential for an rpId that does not fit `origin` is refused at once as `rp_id_mismatch` (with the `rpId` it saw) instead of a timeout. `passkey_login` with `startOrigin` passes the origin gate on that start origin, then clicks `selector` (required) to hand off; the stored entry's rpId is still enforced by the browser. `reload: true` (instead of `selector`) reloads the tab to re-run a ceremony the page already started on load.
- **`passkey_decline` gets past a passkey-first sign-in page** (a page that asks for a passkey straight away, with no password box and no "other ways" link until that request fails). It attaches an **empty** virtual authenticator to the tab, so the page's `navigator.credentials.get()` fails at once with `NotAllowedError` instead of opening the OS passkey sheet, then clicks `selector` (the Next button that leads to that page) or reloads the tab (`reload: true`, when the page is already showing), waits for the request to be refused, and walks the page's own fallback links ("Other ways to sign in", then "Use your password", from a fixed list) until a password box shows. `toPassword: false` stops at the first fallback link. It reads no vault entry and shows no dialog: nothing is filled, and the next step is `fill_credential {field:"password"}` with its own gate and consent. The authenticator and its page probe are removed before it returns. `passkeyRequest` is `none`, `pending`, `rejected` or `resolved` (the page's only state it reports). A typical identifier-first sign-in: `fill_credential {field:"username"}`, then `passkey_decline {selector: "<Next button>"}`, then `fill_credential {field:"password"}`.
- `fill_sms_code` / `fill_email_code` take `domain` and `name?` like `fill_totp`: the saved credential is the origin binding. A site that signs in with a code only (no password) gets a **code-only entry**, written by a person with `apinj-code-only set <name> <origin> <username>`, never by a tool call: origin + username, no password. The code tools fill on it, `fill_credential {field:"username"}` types its username, and `login`, `fill_credential {field:"password"}` and `fill_secret` refuse it with `no_password` before connecting or prompting. `list_credentials` marks it `code_only: true`. See [Code-only sign-ins](docs/keychain-setup.md#code-only-sign-ins-emailed-or-texted-codes). `since` is when the code was requested, in ms since epoch (default 60 s before the call, never more than 10 minutes back). The field is picked after the code arrives, the same way as `fill_totp`, or by `selector`.
- **`login` with `submit: true` clicks the form's sign-in button, then watches the page.**
  - **Which button.** A show/hide-password toggle is never picked, whatever its `type` (its name, `aria-controls`, `aria-pressed`, class, or a nameless button in the password box's own wrapper give it away). Neither is a button that says it does something else (`Forgot password`, `Cancel`, `Sign in with <provider>`). If no button is clearly the sign-in button, nothing is clicked: `submitted: false, reason: "no_submit_button"`.
  - **What `submitted: true` means.** The page moved on: another URL, or the password box is gone, hidden or empty (a single-page app signs in without a navigation). It does not mean the password was right.
  - **When it did not move on.** `submit_no_effect`: the button was clicked, the page sent nothing and did not change. `submit_unconfirmed`: a sign-in may already have gone out (a rejected password, a slow answer, a captcha). Look at the page before trying again, because a repeat can lock the account. `hint` says the same.
  - **Second steps.** Some pages ignore a scripted click. If nothing happened after `APINJ_SUBMIT_FALLBACK_MS` (default 3000, max 15000), it re-runs the navigation guard and sends one **trusted** mouse click (CDP `Input.dispatchMouseEvent`) at the button's centre, only when the browser's own hit test (not the page's) finds the button there and no other document is drawn on it, with focus emulation on so a background tab receives it. If that does nothing either, it calls `form.requestSubmit(button)` once, after the guard again; a plain GET that no page handler took over is cancelled, because it would put the password in the URL. `submitVia` says which step ran last: `click`, `trustedClick` or `requestSubmit`.
  - **It never submits twice.** The tab's requests are watched from before the click (method and type only, never a body). Once anything that could be the sign-in has gone out, or the button went busy, no further step runs. A page that posts analytics by `fetch` on the click therefore gets no second step and answers `submit_unconfirmed`. Beacons are ignored.
  - **The password is not left readable.** If the box is `type=text` afterwards it is set back to `type=password` and the result says `passwordRemasked: true`. `passwordVisible: true` means the page would not let it stay masked: do not snapshot that page.
  - **Timing.** `APINJ_SUBMIT_FALLBACK_MS=0` turns the second steps off; the page is still watched, for the default wait. The worst case is four waits, so keep the value at or under a quarter of your gateway's tool timeout.
- **A sign-in page that draws nothing in a hidden tab.** Some identity-provider login pages render their form only while the tab is visible, so in a background tab the page stays blank. When `login` or `fill_credential` find no field and the tab is hidden, they turn on focus emulation for that page only (`Emulation.setFocusEmulationEnabled`, up to 1.5 s; no tab or window is raised), detect again once the page has drawn new form controls, and turn it off. The page's own header, search box or footer around the empty form does not stop this (it used to, from 0.14.4: issue #19). The form stays drawn and the fill goes ahead. If it still finds nothing, the `no_password_field` / `no_username_field` result carries a `hint` with the cause and the fix: show the tab (`select_page {focus:true}` in cdp-toolkit) and retry.
- **Which box is the username.** A `text`, `email` or `tel` box whose `autocomplete` token is `username`, `email` or `tel`, or whose name, id, placeholder or label (`<label for>`, a wrapping `<label>`, `aria-label`, `aria-labelledby`) says user, email, phone, mobile, login or account: so `email-or-phonenumber`, a box labelled only "Email or phone number" and a `type=tel` phone box all count. A site search, promo-code, postal-code or captcha box is never picked, not even as the only box on the page; with none of the above, a single remaining box is used and two or more give `no_username_field`.
- `events` fires a synthetic `keydown`/`keypress`/`keyup`/`change` burst after the insert. The insert fires `beforeinput` and a native `input` but **no keyboard events**, so a validator wired to `keyup` shows "criteria not met" against a value that is actually correct. Opt-in, because synthesising key events makes the page believe a human typed.

Common `reason` codes: `origin_mismatch`, `user_denied`, `consent_timeout` (the dialog gave up), `request_cancelled` (the caller cancelled or disconnected before the keystroke), `navigated_during_consent`, `no_origin_binding`, `no_password` (a code-only entry on a password path), `not_found`, `vault_locked`, `vault_error` (also when the saved entry went to another site or user during the fill; nothing was typed), `focus_lost`, `not_a_text_field` (the selector names something that takes no text), `input_dropped` (the keystrokes landed nothing even after the tab was brought to the front once), `frame_changed` (the frame went away, was replaced or is no longer allowed), `ambiguous_frame`, `too_many_frames`, `ambiguous_password_field`, `no_password_field`, `no_username_field`, `no_otp_field`, `no_submit_button`, `submit_no_effect`, `submit_unconfirmed`, `no_totp`, `bad_domain`, `tab_unavailable`, `unknown_endpoint`, `endpoint_read_only`, `endpoint_config_error`.

`fill_secret` adds: `name_required`, `bad_name`, `bad_format`, `format_mismatch`, `selector_not_allowed`, `kind_not_allowed`, `field_not_visible`, `no_secret_field`, `ambiguous_secret_field`.

`passkey_register` / `passkey_login` add: `invalid_name`, `invalid_origin`, `bad_name`, `name_required`, `exists`, `tab_not_visible`, `no_trigger`, `timeout` (a credential for a foreign rpId is never saved or used), `invalid_rp_id`, `rp_id_mismatch` (register), `invalid_start_origin`, `start_origin_needs_selector`, `selector_or_reload` (login); `passkey_login` can return `{ used: true, reason: "sign_count_not_saved" }` when sign-in worked but the new count could not be written back.

`passkey_decline` adds: `selector_or_reload`, `tab_not_visible`, `no_trigger`, `no_passkey_request` (the page never asked for a passkey), `passkey_still_pending` (the request never settled), `passkey_used` (the page got a credential: not declined), `no_password_after_fallback`, `timeout`.

`fill_sms_code` / `fill_email_code` add: `no_code` (no code in time; `detail` says which step came up empty: `no_message`, no message since `since` in a mailbox that could be read, or `no_code_in_messages`, messages arrived but none held a code for this site, or `message_just_before_since`, something came, but in the 10 s or so before `since`, or its code was already typed. That message may be unrelated; ask for a new code rather than lowering `since`, which could type an earlier request's code. If that check takes over 2 s the answer is `no_message`), `messages_access_denied`, `email_source_unavailable`, `email_source_error`, `source_error`.

`save_totp` returns: `invalid_name`, `invalid_origin`, `invalid_account`, `exists` (delete the old seed by hand; there is no replace), `origin_mismatch`, `user_denied`, `no_seed_field`, `no_seed` (point `selector` at the element holding only the key), `seed_unsupported` (an `otpauth://` URI with SHA-256/512, 8 digits or a non-30 s period), `qr_unsupported`, `verify_failed`, `vault_locked`, `vault_error`, `tab_unavailable`. A `confirm` that could not type reports `confirmTyped: false` with `confirmReason` (`no_otp_field`, `navigated_during_consent`, `confirm_failed`); the seed is saved either way.

`save_credential` returns: `invalid_name`, `invalid_origin`, `invalid_username` (refused before any dialog), `exists` (pass `replace: true` to overwrite), `user_cancelled` (Cancel, timeout, or an empty answer), `password_unsupported`, `vault_locked`, `vault_error`.

---

## Quickstart

**1. Install** ([Bun](https://bun.sh) required):

```sh
git clone https://github.com/sblattj/agentic-password-injector.git
cd agentic-password-injector
bun install
bun run build     # one file, dist/mcp.js
bun test          # over 900 tests
```

**2. Start a Chromium-family browser with a debug port:**

```sh
# Chrome
"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" --remote-debugging-port=9222
# Helium
"/Applications/Helium.app/Contents/MacOS/Helium" --remote-debugging-port=9222
# Vivaldi
"/Applications/Vivaldi.app/Contents/MacOS/Vivaldi" --remote-debugging-port=9222
# Arc
"/Applications/Arc.app/Contents/MacOS/Arc" --remote-debugging-port=9222
```

The default is `http://127.0.0.1:9222`. A browser on a different port is pointed at with the `CDP_BASE` env var (e.g. `CDP_BASE=http://127.0.0.1:9223`); `CDP_TIMEOUT_MS` (default 15000) bounds each CDP command.

#### Several browsers (named endpoints)

To fill into more than one browser, name the others in `CDP_ENDPOINTS`, the same variable and syntax [cdp-toolkit](https://github.com/sblattj/cdp-toolkit) uses, so one value can drive both:

```sh
CDP_ENDPOINTS="helium=http://127.0.0.1:9555,teams=http://127.0.0.1:9333?mode=read"
```

- Entries are comma-separated `name=url`. Names are letters, digits and `_`. URLs are `http://` or `https://`.
- `CDP_BASE` (or `http://127.0.0.1:9222`) is the endpoint named `default`; a bare `tabId` always means it.
- Address a tab in another browser as `endpoint:helium/<targetId>`, the id cdp-toolkit's `list_pages` shows for `endpoint:helium/`.
- `?mode=read` marks a browser this server must never type into: every fill there returns `endpoint_read_only`. `?mode=write` (or no mode) is writable.
- An unknown name returns `unknown_endpoint`; a malformed value returns `endpoint_config_error` for every call until it is fixed.
- cdp-toolkit's `CDP_ENDPOINTS_FILE` is not read here; use the env string.

**3. Register the MCP server.** Point it at the built file. It holds the server and its dependencies in one file, so an idle server takes about 28% less memory than one started from `src/mcp.ts` (20.7 MB against 28.7 MB, Bun 1.4.3 on macOS). `src/mcp.ts` still works the same. After each `git pull`, run `bun install && bun run build` again, or the old build keeps running.

With Claude Code:

```sh
claude mcp add agentic-password-injector -- \
  "$HOME/.bun/bin/bun" "$PWD/dist/mcp.js"
```

Or, for a stdio-MCP inventory in TOML form:

```toml
[servers."agentic-password-injector"]
command = "~/.bun/bin/bun"
args = ["/path/to/agentic-password-injector/dist/mcp.js"]

[servers."agentic-password-injector".env]
CDP_BASE = "http://127.0.0.1:9222"
# APINJ_CONFIRM = "1"   # opt in to an Allow/Deny dialog per fill (default: auto-approve)
# APINJ_CONSENT_TIMEOUT_S = "25"   # dialog gives up after this many seconds; keep it under the gateway timeout
# APINJ_ALLOW_SAVE_OFFERS = "1"   # let a password manager extension offer to save injected fills (default: quieted)
# APINJ_FILL_LOG = "off"   # per-fill log rows (no values); default ~/Library/Logs/agentic-password-injector/fills.jsonl
```

No secrets belong in that file — the server reads them from the vault at use time.

The first fill will make macOS prompt for Keychain access (for the `Helium Storage Key`, `Vivaldi Safe Storage` or `Arc Safe Storage` key; note Helium's service is not named "Safe Storage") and may need Full Disk Access for the browser store; grant it to the process running Bun.

---

## Importing credentials

**Helium, Vivaldi and Arc — nothing to do.** Their saved logins are read directly (the `CDP_BROWSER_APP` browser first, else Helium then Vivaldi; Arc only when `APINJ_BROWSER_STORES` lists it or `CDP_BROWSER_APP=Arc`) and already carry their real origin.

**macOS Keychain — one command per credential.** The origin goes in the generic-password *comment* attribute (`-j`), and is **mandatory**: without it the credential is refused with `no_origin_binding`.

```sh
security add-generic-password \
  -s 'apinj:mybank' \
  -a 'alice@example.com' \
  -j 'https://auth.mybank.com' \
  -w
```

`-s` is always `apinj:<name>`, and `<name>` is what you pass as the tool's `name`. Use the origin of the page that *shows the login form*, often a dedicated host like `https://auth.mybank.com`, not the main site. `-w` comes last with no value, so `security` prompts for the password: a value on the command line is readable by any local user through `ps` and lands in your shell history.

A TOTP seed is a separate entry under `apinj-totp:<name>`. While enrolling, `save_totp` stores it straight from the page. By hand, keep it off the command line: read it with a hidden prompt and feed it to `security -i` on stdin (`read` and `printf` are shell builtins, so no process ever has the seed as an argument):

```sh
read -rs 'SEED?TOTP seed: '; echo          # zsh; in bash: read -rsp 'TOTP seed: ' SEED; echo
printf 'add-generic-password -s "apinj-totp:mybank" -a "alice@example.com" -j "https://account.mybank.com" -w "%s"\n' "$SEED" | security -i
unset SEED
```

Full details, verification commands, and how to fix an entry that's missing its origin: [`docs/keychain-setup.md`](docs/keychain-setup.md).

### Bitwarden (opt-in)

Off by default. Nothing Bitwarden-related runs (no process, no port, no Keychain read) unless `APINJ_BROWSER_STORES` lists `bitwarden`. The Keychain stays the default, and Helium/Vivaldi (the `CDP_BROWSER_APP` browser first) stay the default browser stores.

It reads logins through the official `bw` CLI's local REST server, `bw serve`, which the injector starts itself on `127.0.0.1` and a free port. Meant for a **separate agent account** (for example an organization collection the agent can view), not your own vault.

**One-time setup, once per Mac** (a human, or whoever signs in for you; `bw serve` has no login route):

```sh
brew install bitwarden-cli
export BITWARDENCLI_APPDATA_DIR="$HOME/.local/share/apinj-bitwarden"   # the agent's own bw profile
bw login                       # interactive: email, master password, any two-step code
bw lock
# security prompts for the master password because of the trailing -w
security add-generic-password -s 'apinj-bw:bitwarden-agent' -a '<agent account email>' -w
```

Then in the server's env:

```toml
APINJ_BROWSER_STORES = "bitwarden,helium,vivaldi"     # bitwarden first; any order
APINJ_BW_APPDATA_DIR = "/Users/you/.local/share/apinj-bitwarden"   # required, absolute
# APINJ_BW_PASSWORD_ENTRY = "bitwarden-agent"   # Keychain entry apinj-bw:<this> holding the master password
# APINJ_BW_SYNC_SECONDS = "300"                 # re-sync with the server at most this often
# APINJ_BW_BIN = "/opt/homebrew/bin/bw"         # default: bw on PATH (not installed = a miss)
```

`APINJ_BW_APPDATA_DIR` is required so the injector never uses bw's default profile, which would be your own Bitwarden if you use the CLI.

The master password goes under `apinj-bw:`, not `apinj:`, and with no `-j` origin. The fill tools only read `apinj:<name>`, so no `login`, `fill_credential` or `fill_secret` call can type the master password into a page (the Bitwarden web vault included). Never store it as an `apinj:` login.

**How it behaves, and why** (`src/vault/bitwarden.ts`):

- **Locked except for one call at a time.** While unlocked, `bw serve` answers any local process with no token, and it never locks on its own. So every vault call is one `unlock -> call -> lock` cycle, serialized, with the lock in a `finally`. The lookup is one cycle; the password read, after the origin gate and consent, is another. During the consent wait and between fills the vault is locked. If a lock fails, the server is killed: a restarted `bw serve` is locked.
- **Secrets dropped at parse time.** `bw serve` has no metadata-only list: every item comes back with its password and TOTP seed. The list is fetched with `?url=https://<domain>`, secret-bearing keys (password, totp, notes, custom fields, password history, passkeys, cipher keys) are dropped inside `JSON.parse`, and only id, name, username, URIs and a has-TOTP boolean are kept.
- **The injector decides the match.** Each URI is checked with the same label-boundary host match as the browser stores, and the matched URI's origin is the binding. `name` selects by username. Two logins left with no `name` is `vault_error`, never a silent first pick.
- **The password is read by item id, after the gate,** and only if the item still carries the bound origin and the username the consent step showed. A bare-host URI (`example.com`) counts as `https://`, as in Bitwarden.
- **TOTP is computed locally** from the seed (bare base32 of at least 80 bits, or `otpauth://totp` with SHA-1, 6 digits, 30 s; any other parameter or a shorter key is `bad_totp_seed`, and nothing is typed). Bitwarden's own code route needs Premium. A Bitwarden item with a seed uses it, on its bound origin only (Keychain `fill=` mappings do not apply); a Bitwarden login with no seed falls back to the Keychain `apinj-totp:` seed as usual.
- **The master password** is read from the Keychain entry at unlock time and sent only in the POST body to `127.0.0.1`, and only after checking, before every unlock, that the port is owned by the `bw serve` process the injector started. Never argv, env or a log. The session key in the reply is never read. An unlock that gets no answer kills the server rather than trusting a later lock, and the server is killed when the injector exits or gets SIGTERM, SIGINT or SIGHUP.
- **Faults are not misses.** `bw` not installed is a miss; a failed unlock or a locked list is `vault_locked`; anything else is `vault_error`.
- Known limits: Bitwarden's per-URI match type (Never, Exact, Regex) is not honored beyond what `?url=` filters out. Passkeys, named secrets, `save_credential` and `save_totp` stay in the Keychain. `bw serve` runs on node; check the bw release you install.

---

## How it compares

|  | agentic-password-injector | 1Password Secure Agentic Autofill | Infisical Agent Vault |
| --- | --- | --- | --- |
| Model never sees the secret | ✅ | ✅ | ✅ |
| Self-hosted / local-only | ✅ entirely on your machine | ❌ hosted service | ✅ self-hostable |
| Subscription | none | paid plan | open-core |
| Credential migration | none — reads Helium, Vivaldi, Arc + Keychain in place | import into 1Password | store secrets in the vault |
| Per-use human approval | opt-in (`APINJ_CONFIRM=1`): native dialog, defaults to Deny | ✅ | policy-based |
| Origin binding enforced from the vault | ✅ + re-asserted per keystroke | ✅ | n/a (not browser-autofill shaped) |
| Platforms | macOS only | macOS, Windows, Linux | cross-platform |
| Browsers | Chromium-family over CDP | first-party extension + browser support | n/a |
| Polish, support, audits | one-person project, no audit | commercial, audited | commercial, audited |
| Scope | browser login autofill | browser login autofill | app/service secrets broadly |

Be clear-eyed about it: the commercial products are more polished, cross-platform, supported, and independently audited. This one's advantages are that it's yours, it's free, it reads the vaults you already have, and you can read all of it in an afternoon.

---

## HARD RULES for the calling agent

> **1. Never take a DOM snapshot, accessibility snapshot, screenshot, or `innerText` dump of a page you just filled, between the fill and the submit.**

The whole design keeps the secret out of your context — and then a single `take_snapshot` of the page you just filled can put it right back in, because a password input's value (or a site's "show password" state) can surface in a snapshot or a screenshot. Fill, submit, *then* look. If you need to verify, verify the post-submit page. After `submitted: false` the password is still in the form: look with a screenshot, not a DOM or accessibility snapshot, and not at all if the result says `passwordVisible`.

This is not hypothetical, and it is worse for `fill_secret` than for a password: on 2026-08-25 an accessibility snapshot of a filled identity form printed **every input value, SSN included**, into an agent transcript. The secret was protected on the way in and leaked on the way out. A `type="text"` SSN box — which is exactly what `kind=text` exists to allow — has none of the masking a password input gets.

The same goes for `fill_sms_code` and `fill_email_code`: a one-time code sits in a plain text input, so a snapshot after the fill prints it.

Related: `login({submit: true})` exists precisely so the fill-and-submit sequence needs no intermediate look.

> **2. A red validation indicator is not evidence the value is wrong.**

A page can validate cosmetically and submit correctly, or the reverse. Before acting on what the form *looks* like, establish which: if the field has no framework state attached (`__reactFiber` and friends), the DOM value is what posts and the indicator is decoration. If a validator is keyed to `keyup`, the insert never fires one: pass `events: true` rather than concluding the fill failed and typing it again.

> **3. A refusal is the tool working.**

`ambiguous_secret_field`, `kind_not_allowed`, `selector_not_allowed` and `focus_lost` all mean *nothing was typed*. So do `no_code`, `messages_access_denied`, `email_source_unavailable` and `tab_not_visible`: never route around them by reading the text message or the email yourself with another tool (a mail or Messages MCP, a screenshot of the inbox). That puts the code straight into your context, which is the one thing these tools exist to prevent. None of them is fixed by retrying with different arguments — `selector_not_allowed` and `kind_not_allowed` are fixed only by the human changing the stored entry, and `ambiguous_secret_field` means the page has more than one candidate field and the server will not guess between them. Report the refusal; do not work around it.

## Coordinating with cdp-toolkit

This works well alongside a general browser-driving MCP such as [cdp-toolkit](https://github.com/sblattj/cdp-toolkit) — the agent navigates and clicks with that, and calls this only for the password box. Two things to know:

- **Both drive the same browser, over separate CDP connections.** This server does not share the other's socket or reuse its target resolution; point both at the same `CDP_BASE` (and the same `CDP_ENDPOINTS`, if you use more than one browser).
- **This server always takes an explicit `tabId` and never acts on "the active tab."** That's deliberate: with two MCPs steering one browser, "active" is a race, and a race that picks the wrong tab is a password in the wrong page. Get the target id from your browser MCP's page listing and pass it in.

---

## Several CLI logins side by side: `apinj-accounts`

Some CLIs keep exactly one login per HOME (the Kiro CLI keeps its token in
`~/Library/Application Support/kiro-cli/data.sqlite3`). `apinj-accounts` gives
each account its own HOME, so two logins live side by side, and logs an
account in by approving the CLI's device code in that account's own browser
profile, with the injector typing the credentials. It follows the shape of
[macsub](https://github.com/sblattj/multi-auto-claude-sub).

```sh
alias apinj-accounts='bun /path/to/agentic-password-injector/src/accounts/cli.ts'

apinj-accounts add me --home ~ --pinned \
  --start-url https://<your-idc>.awsapps.com/start --region <idc-region> \
  --signin-origin https://login.<your-idp>.com     # the login you already use; never touched
apinj-accounts add svc --from me                   # a second account, own HOME under ~/.local/share/apinj-accounts
# save each account's IdP password once: a native dialog, straight into the Keychain
#   (save_credential, name kiro-<account>, origin = the --signin-origin)
apinj-accounts login svc                           # device flow, approved in svc's own browser
apinj-accounts ls                                  # login state and identity per account
apinj-accounts usage                               # credits used / left per account, and the best pick
apinj-accounts swap svc                            # active account for `run`, `home` and the shim
apinj-accounts run svc -- kiro-cli chat            # one command under svc's HOME
apinj-accounts shim ~/.local/bin/apinj            # a kiro-cli wrapper that resolves the account at exec time
APINJ_ACCOUNT=svc ~/.local/bin/apinj/kiro-cli whoami   # pick the account per process
```

The per-account browser is `APINJ_ACCOUNTS_BROWSER` (a binary path) when set, else the app `CDP_BROWSER_APP` names when `/Applications/<App>.app/Contents/MacOS/<App>` exists, else Vivaldi (`browserBinary`, `src/accounts/browser.ts`, issue #25). It always runs on the account's own profile, never your everyday one.

How it stays safe:

- **The login keychain stays reachable.** macOS finds the login keychain
  through HOME, so a bare account HOME makes any keychain call (the CLI's or a
  tool it starts) pop "Keychain Not Found ... Reset To Defaults". `add`, `home`,
  `run` and `login` link `<account HOME>/Library/Keychains` to the real one.
  Never click Reset To Defaults: it replaces your login keychain.
- **No secret in the registry.** `~/.config/apinj-accounts/accounts.json`
  (0600) holds names, HOME paths, the IdP settings and the *name* of each
  Keychain entry. The manager reads only the entry's attributes (the username,
  to check the identity after login).
- **MFA: the push first, the code as the fallback.** A push (or number-match)
  page already reached the phone when it loaded, so `login` waits on it for the
  person to approve, logging a stable `number to match: NN` line. With a TOTP
  seed stored as `apinj-totp:<entry>`, only after `APINJ_PUSH_WAIT_S` seconds
  (default 90; 0 restores code-at-once) does it pick "use a verification code"
  and type the code through the injector's gated fill. Without a seed it waits
  the whole timeout. `APINJ_ON_NUMBER` names a command (split on spaces, no
  shell) that runs with the number appended the moment it shows, so a sign-in
  helper can display it big. A passkey page is
  left by its other ways to sign in, to a code or the password. So that it
  shows them, its passkey request is refused, as if you pressed Cancel: from
  before the user name is sent until just before a password or code is typed, or
  until the run ends, and only on the sign-in's own origins. Autofill requests go
  through, and the tool never uses or creates a passkey. Only a passkey page that
  was open before the run began, or could not be covered in time, is loaded again
  for this, at most twice per run
  (`passkey_reload_error_page` when that ends on an error page). A page with no
  way out ends the run (`passkey_page_no_way_out`, `passkey_page_loop`). For this, the
  passkey page's host must be the sign-in origin or listed as an extra one.
  Extra IdP origins (`login.signinAltOrigins`, for
  example the IdP's passkey host) only get allowlisted link clicks and that
  refusal, never typing.
- **The code goes only where the page asks for it.** Once the code was chosen, a
  method list that does not move gets the same choice again, 4 clicks in all
  (`code_choice_no_effect`), never a push or a passkey instead; a push page that
  comes after it ends the run (`push_after_code_choice`). A code page can share
  the push page's heading, so the words it shows decide. A code box without a
  known name is used only when it is the only visible, usable text, phone or
  number box there; otherwise nothing is typed (`code_box_missing`,
  `code_box_ambiguous`). One code per page.
- **Every keystroke goes through the gate.** `login` calls the same
  `fillCredential` / `fillTotp` the MCP tools use (`makeFillers`,
  `src/accounts/login.ts`): origin bound by the Keychain entry, `loaderId`
  guard before each keystroke, plaintext zeroed in a `finally`.
  `test/accounts-leak.test.ts` drives the whole login with a sentinel password
  and seed and asserts they reach the page and nothing else.
- **A separate browser profile per account.** Your daily browser is likely
  signed in to the same IdP as someone else; approving a device code there
  would log the new HOME in as that identity. The account browser starts
  headless with its own `--user-data-dir` and `--remote-debugging-port=0`, so
  it never lands on a port another app owns. After login, `whoami` must match
  the Keychain entry's username, or the HOME is logged back out.
- **No lockouts, no wandering.** The password is typed at most once per run;
  the driver clicks only allowlisted buttons (`next`, `sign in`, `yes`,
  `confirm and continue`, `allow access`, ...) and only on the IdP origin and
  the device-approval origin (`drive`, `src/accounts/drive.ts`).
- **Pinned means untouched.** A pinned account is never logged in or out by
  this tool, and no other account may use its HOME or your real HOME.
- **One login, counted once.** A tool that swaps logins inside one HOME (for
  example `macsub kiro swap` on your real HOME) can leave the pinned `me`
  holding the same login as `svc`. `ls`, `usage` and `best` ask `whoami` in
  every HOME, mark a HOME whose email matches another account's as `same login
  as svc` (the account with its own HOME keeps the name), read its credits only
  once, and never pick it as best.

## Development

```sh
bun test              # unit + leak tests, no browser needed
bun run typecheck     # tsc --noEmit
bun run smoke         # entrypoint starts; pass TOML=<servers.toml> to also check registration
bun run mcp           # run the server on stdio

# Drives the real serialized page-world expressions against a REAL browser:
# piercing two shadow roots deep, the deep focus check, field clearing, and the
# composed-event burst. No secret involved; it opens its own tab and closes it.
CDP_BASE=http://127.0.0.1:9333 bun run verify:live   # a throwaway test browser; no default, 9222 is refused

# The real login {submit:true} path against a shadow-root password box (issue #13).
# Launches its own headless browser on its own port and profile (a Playwright
# headless shell, or APINJ_LIVE_BROWSER) and never touches 9222.
bun run verify:live-shadow-login

# login {submit:true} against show-password toggles, single-page sign-ins and pages
# that stay put (issue #16): the toggle is never clicked, never two sign-ins.
# Same kind of throwaway browser.
bun run verify:live-submit-toggle

# login and fill_credential in BACKGROUND tabs on a page that draws its form only
# while visible: fills after a brief focus emulation; a page that never draws gets
# the hint. Needs a headless Chromium that keeps background tabs hidden (a
# Playwright headless shell reports them visible): set APINJ_LIVE_BROWSER to one,
# e.g. a Helium binary (measured there). Same throwaway port and profile, never 9222.
APINJ_LIVE_BROWSER=<chromium binary> bun run verify:live-hidden-tab-login

# Sign-in forms inside frames: same-origin ones are filled; other-origin, sandboxed,
# about:blank, srcdoc, data: and nested-under-foreign ones are not; a frame that
# changes or is not in focus mid-fill gets nothing more. Runs twice, once with a process per site.
# Same kind of throwaway browser.
bun run verify:live-frame-login

# The accounts sign-in on made-up pages whose passkey page waits for a security window
# that never opens. Starts its own headless test browser with a temp profile.
bun run verify:live-accounts-passkey-page

# The Bitwarden backend (issue #22) end to end: a real bw serve, the real unlock,
# list, login, a refused wrong origin and fill_totp, with the vault checked locked
# after each. ONLY against an agent account holding dummy logins for example.com
# and a TOTP one for example.net. Prints booleans and dummy usernames, never a secret.
APINJ_BW_APPDATA_DIR=<agent bw profile> bun run verify:live-bitwarden
```

`test/live-check.ts` earns its place: the unit suites drive those expressions against a shim,
and a shim cannot model shadow-DOM event retargeting. The post-insert burst shipped once with
`bubbles:true` alone — which reaches no listener outside the shadow root, i.e. it did nothing on
exactly the pages piercing exists for — with every unit test green. Only the live check caught it.

## License

MIT © 2026 Stephen Blatt
