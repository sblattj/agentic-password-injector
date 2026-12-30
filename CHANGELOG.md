# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.22.3] - 2026-12-29

### Fixed

- **The passkey page of a Microsoft sign-in is declined without loading it
  again; a page that only accepts POST failed before.** Its passkey request is
  now refused on its first load. The refusal is in place on the sign-in's own
  origins before the user name is sent, and is ended, and confirmed ended,
  before a password or code is typed and whenever the run ends. When that
  cannot be confirmed, the run ends as `passkey_decline_not_undone`, as before.
- Autofill passkey requests (`mediation: "conditional"`) are no longer refused.
- A passkey page that was already open before the run began, or that could not be
  covered in time, is still loaded again, at most twice per run. When that ends
  on an error page, the reason is now `passkey_reload_error_page`.
- **A method list that stays after "Use a verification code" was clicked no
  longer ends the sign-in at once.** Seen once: the click had no effect and the
  run ended as `stuck_on_passkey`. Why it had none is not proven; it came in the
  same second the page was first read. The same choice is now made again after 4
  seconds, 4 times in all, then the run ends as `code_choice_no_effect`. A push
  or a passkey is never chosen instead.
- **A code page with the heading "Approve sign in request" is no longer read as
  a push page.** Seen once: it asked for the code shown in the authenticator app,
  but was waited on as a push until the time ran out. The words the page shows
  now decide, and hidden text does not count. When the code box has no name known
  here, the code is typed only if the page has exactly one visible, usable text,
  phone or number box, checked again right before typing. With no such box, or
  several, or one that keeps changing, nothing is typed and the run ends after
  30 seconds as `code_box_missing`, `code_box_ambiguous` or `code_box_changed`.
- `apinj-accounts login` types a code only on the sign-in's own origin, checked
  right before typing, also when the entry is stored for more places.
- With a stored code, "Next" and the like are not pressed on a method list that
  offers a code: the code is chosen instead. That button could send a push. A
  page with only such a button is looked at twice before it is pressed, for 5
  seconds under the heading "Verify your identity".
- A code box or user name box that nobody can see no longer hides what a code page
  is, and is not typed into while a known code box is in sight.
- A push page that comes after the code was chosen ends the run after about 5
  seconds as `push_after_code_choice`; it was waited on until the time ran out. A
  push page before any choice is waited on as before.
- A code is typed once per page. A page that still asks for it 8 seconds later
  ends the run as `mfa_code_refused`; it was given a second code before.

### Changed

- The passkey bridge page gets 5 seconds to go on by itself before Back is
  pressed. When Back led to the user name and then to the bridge page again, its
  other way to sign in is taken instead of a second Back.
- While passkey requests are refused, the dialogs of a page are answered at
  once: a notice is accepted, a question is declined.
- The log describes each kind of sign-in page once per origin, and the page a run
  stopped on, also when a code was refused or the time ran out. It lists the
  page's inputs (type, name, id, autocomplete, visible, enabled), never what is
  in them; the account and long numbers are taken out. Before the code is chosen again, and before each new stop, it says
  whether that choice was visible, enabled and on top.
- A page with only the heading "Approve sign in request" is reported as a push
  after 5 seconds instead of at once.
- `DriverDeps` has a new optional `refuse`. A caller without it gets the
  reload, as in 0.22.2.
- `DriverDeps` also has new optional `totpInto` and `choice`. A caller without
  `totpInto` ends as `code_box_unnamed` on a code page whose box has no known name.

## [0.22.2] - 2026-12-29

### Fixed

- **`apinj-accounts login` gets past a passkey page that waits for a security
  window.** In a fresh browser profile, Microsoft can answer the user name with
  a passkey page that shows no other way to sign in until its request ends. The
  sign-in stopped there (`passkey_bridge_no_back`, `stuck_on_passkey`, or
  `passkey_required` without a stored code). It now loads that page again with
  its passkey request refused, waits up to 20 seconds for the page's other ways
  to sign in, which can come late, and goes on to the password. This never uses
  or creates a passkey, happens only on the sign-in's own origins and only
  before a password or code was typed, and is undone before one is typed.
  When that cannot be confirmed, nothing is typed and the browser is closed
  (`passkey_decline_not_undone`).
- A passkey page with no way out ends as `passkey_page_no_way_out`, one that
  keeps coming back as `passkey_page_loop` (`passkey_bridge_loop` when Back leads
  to it again). The page is described in the log.
- The passkey bridge page is also left by another way to sign in when Back is
  missing or does not leave it.

### Changed

- Without a stored code, a passkey page before the password no longer ends the
  run at once: the password is tried first.

### Added

- `bun run verify:live-accounts-passkey-page`: the sign-in on made-up pages in
  a throwaway headless browser.

## [0.22.1] - 2026-12-28

Updating is advised for everyone.

### Security

- **A saved entry that changes while it is being filled in is no longer typed.**
  When an entry came to belong to another site or user during a fill, its new
  secret could be typed on the page the old one was approved for. The entry is
  now checked again when its secret is read. If its site, user or flags are not
  the ones the fill started with, nothing is typed, the user name included, and
  the answer is `vault_error`. This covers `login`, `fill_credential`,
  `fill_secret`, `fill_totp` and `passkey_login`, with the macOS Keychain and
  with the Linux stores. A new password for the same site and user is still
  filled in. Passwords read from a browser's store or from Bitwarden were not
  affected; a code entry in the Keychain that is used with a browser login was.
- With libsecret, an entry that has no account is not read while another
  account's entry has the same name (`vault_locked`): the other one's secret
  could come back.

### Changed

- A fill reads the entry's attributes once more than before, `fill_totp` those
  of the login too. These extra `security` calls read no secret.
- With two code entries under one alias, `fill_totp` uses the one saved for the
  account it looked for, not the one that is found first.

## [0.22.0] - 2026-12-28

### Added

- **The server also comes as one built file, `dist/mcp.js`.** An idle server
  started from it takes about 28% less memory (20.7 MB against 28.7 MB, median
  of 5 starts, Bun 1.4.3 on macOS). It is in the npm package; in a clone,
  `bun run build` makes it. Registrations that point at `src/mcp.ts` keep
  working and need no change.

### Fixed

- **One slow Keychain call no longer holds up every other request.** The macOS
  `security` runs and the copy of a browser's login store are awaited now.
  Before, a locked keychain or an open access prompt froze the whole server
  until it ended, `tools/list` included. The page is still checked right before
  each value is typed, and a fill still makes the same `security` calls. Calls
  for the same entry still run one after the other, so a replace is never seen
  halfway through and a retry does not open a second access prompt while the
  first is still open.

### Changed

- When a browser's encryption key cannot be read, `security`'s own error line
  is no longer copied to the server's stderr. The answer is still
  `vault_locked`.

## [0.21.2] - 2026-12-28

### Fixed

- **A code stamped before `since` is checked again right before it goes in.**
  It is refused if another call in this server process typed it, or began to,
  in the meantime. Before, a call still looking for the code box, or still
  preparing it, could type that code a second time.

## [0.21.1] - 2026-12-28

### Fixed

- **`fill_email_code` finds a code sent right after the request.** Some
  mailboxes keep only a whole-second time for a message, so a code written half
  a second after `since` could look up to 999 ms older than the request and was
  skipped as `no_message` on every try. A message stamped exactly on the start
  of `since`'s own second now counts. Any other stamp before `since` is still
  refused. `fill_sms_code` had the same trap for Messages rows that hold whole
  seconds and follows the same rule.
- **That slack does not bring back a used code.** A code stamped before `since`
  waits up to 4 s for a newer one, and one this server process has already
  typed, in this message or another copy of it, is not typed on that slack.
- Two text messages with the same time: the one stored last now counts as the
  newest.

### Added

- `no_code` has a third `detail`, `message_just_before_since`: some message
  came, but in the 10 s or so before the request, or its code was already
  typed. It is one fixed word and says nothing about the message.

## [0.21.0] - 2026-12-28

### Added

- **A sign-in form inside a frame of the page's own origin is filled.** Some
  sites keep the name and password boxes in an `<iframe>` of their own origin;
  `fill_credential` and `login` answered `no_password_field` there. They,
  `fill_totp`, `fill_secret` and the code tools now look in such frames when
  the top document has no matching box, and return `inFrame: true`. The
  browser's own record of the frame decides, never the page: the frame and
  every frame above it must have exactly the origin the tab matched. The
  tab's and the frame's origin and `loaderId` are read again right before
  every insert, and the insert checks focus and types in one step.
- **Frames that are never filled**: another origin, sandboxed or opaque,
  `about:blank`, `srcdoc`, `data:` and `blob:`, and anything nested under one.
  When no box is found the result names them (`refusedFrames`, with a `hint`).
  Two frames that both match are `ambiguous_frame`.
- **A fill in a frame that stops part way says how far it got**: `typed` lists
  the fields already typed (names only), with `frame_changed` when the frame
  went away or was replaced.
- `bun run verify:live-frame-login`: a headless test browser (own temp profile
  and port) against local fixture pages, with and without a process per site.
- **A result can say a field may be out**: `mayHaveTyped` names it when the page
  went away around the insert itself. Look at the page before a retry.

### Changed

- **Typing is tied to the box.** The value is typed by a step that runs on the
  checked box itself and checks it once more, in the top document as well as in
  frames. Pages get the same `input` events and a cancelable `beforeinput`; a
  page that listens only for the old `textInput` event no longer sees one. A
  page that cancels `beforeinput` without putting the text in itself, or that
  replaces the browser's insert function, now gives `input_dropped`. The text
  also lands in a background tab, so the bring-to-front retry is rarely needed.
- `bun run verify:live` needs `CDP_BASE` set to a throwaway test browser: it has
  no default any more, and refuses port 9222.

### Security

Update to this version. More is refused than before, in the top document too:

- Text is never typed anywhere but the box that was checked; if focus is not on
  it the result is `focus_lost`.
- A selector that names something other than a text box is refused
  (`not_a_text_field`).
- The real mouse click of `login {submit: true}` is sent only when the browser's
  own check finds the button at that point, and not when another document (an
  `<iframe>`, `<object>` or `<embed>`) is drawn there. The check runs right
  before the click; a page that rearranges itself in between is not ruled out.
- A tab whose address and own origin, as the browser records it, are not the
  same is refused by every tool (`origin_mismatch`).
- The local fill log keeps only the standard `autocomplete` words; any other
  text in that attribute is logged as `other`.

## [0.20.0] - 2026-12-18

### Added

- **`passkey_decline`: get past a passkey-first sign-in page without a prompt.**
  It arms an empty CDP virtual authenticator on the tab, so the page's
  WebAuthn `get()` fails at once with `NotAllowedError` instead of opening
  the OS passkey sheet, then clicks the Next button (`selector`) or reloads
  the tab (`reload`), and walks the page's own fallback links ("Other ways to
  sign in", "Use your password") until the password box shows. It reads no
  vault entry, shows no dialog and fills nothing; the authenticator and its
  page probe are removed before it returns. It is the first tool with no
  origin gate: it can click `selector` and the fixed fallback labels on any
  visible tab (see README section 10); leave it out of an allowlist that
  wants every click behind a dialog.
- **`passkey_register` `rpId`: register through a hand-off to another
  origin.** A credential for exactly that rpId is saved even when it does not
  fit `origin`, bound to the origin the ceremony ran on in that tab (else
  `https://<rpId>`); the consent dialog names both hosts.
- **`passkey_login` `startOrigin` and `reload`.** `startOrigin` passes the
  gate on the start origin, then `selector` hands off; `reload` re-runs a
  ceremony the page started on load. The consent dialog names both hosts.
- `npm run verify:live-passkey-first`: a headless test browser (own temp
  profile and port) against local fixture pages on three `*.localhost`
  origins: username, passkey-first page, other ways, password; and register
  plus sign-in through a hand-off.

### Changed

- **`passkey_register` without `rpId` names a credential for an rpId that
  does not fit `origin` at once** (`rp_id_mismatch` with that `rpId`)
  instead of waiting out the timeout. It was never saved, and still is not.
- **`http://*.localhost` origins are accepted wherever an `http://localhost`
  origin was** (`save_credential`, `save_totp`, passkey tools). `*.localhost`
  is loopback by RFC 6761 and Chromium resolves it so; it is the only way to
  give a local test page a real rpId on a second origin. `localhost.example.com`,
  `a..localhost` and other plain http hosts are still refused.

## [0.19.0] - 2026-12-18

### Added

- **Fixes #29: Linux and WSL 2: a secret store that works without the macOS Keychain.**
  Off macOS every Keychain read and write (logins, named secrets, TOTP seeds,
  sibling hosts, code-only entries, Bitwarden master passwords, agent
  passkeys) goes to a `SecretStore` instead (`src/vault/store.ts`): an
  encrypted file store (AES-256-GCM per secret, scrypt key from a passphrase
  you set, attributes as authenticated data, file 0600) by default, or
  libsecret when an unlocked Secret Service is already running. A wrong
  passphrase or damaged entry is `vault_locked`, never a miss. New
  `apinj-secret-store` CLI (`backend`, `init`, `add` with the secret on stdin,
  `list`, `delete`). `APINJ_SECRET_STORE` forces a backend. On macOS nothing
  changes: `security` is spawned exactly as before. See
  `docs/linux-secret-store.md`.

## [0.18.3] - 2026-12-16

### Fixed

- **Fixes #28: `fill_totp` and `list_credentials` with no `name` find the seed of
  the login the domain resolved to.** When `apinj-totp:<domain>` is missing,
  `apinj-totp:<username>` and the `<site>-<username>` aliases are tried, and one
  counts only when its stored account is that username and its stored origin is
  on the same registrable domain as the credential. A same-named seed for another
  account or another site is skipped. The entry and its fill mapping are now read
  after the credential resolves, still before any connection or dialog; a vault
  fault there still ends the fill with its reason. New `keychainTotpNameForLogin`.

## [0.18.2] - 2026-12-16

### Fixed

- The #27 fix ships to npm. v0.18.1 never published: its new keychain tests
  needed macOS `security`, and the publish job runs on Linux. They now run on
  macOS only, and the name lookup is also tested with a stubbed `security` on
  every platform.

## [0.18.1] - 2026-12-16 (not published to npm; use 0.18.2)

### Fixed

- **Fixes #27: `fill_totp` finds a seed saved as `apinj-totp:<site>-<username>`.**
  With a `name`, when `apinj-totp:<name>` is missing, the lookup tries
  `<site>-<name>`, `<registrable domain>-<name>` and `<domain>-<name>`
  (`github-alice` for `github.com`) and takes one only when its stored account is
  `<name>`. `list_credentials` reports `has_totp` from the same lookup. Attributes
  only; the seed is still read only inside the gate. With no `name`, nothing
  changes. New `keychainTotpName`.

## [0.18.0] - 2026-12-16

### Added

- **Fixes #25: the default browser store order follows `CDP_BROWSER_APP`.**
  With `APINJ_BROWSER_STORES` unset, the store of the browser `CDP_BROWSER_APP`
  names (`Vivaldi`, `Helium` or `Arc`; case, spaces and `.app` tolerated) is read
  first, then the rest of Helium, Vivaldi (`Vivaldi` gives vivaldi, helium;
  `Arc` gives arc, helium, vivaldi). Unset or another browser keeps helium,
  vivaldi, with no error. `APINJ_BROWSER_STORES` still wins and still fails loud
  on an unknown name. New `cdpBrowserStore` and `defaultStoreOrder`;
  `parseStoreOrder` takes the app as an optional second argument.
- The `apinj-accounts` browser follows `CDP_BROWSER_APP` too:
  `APINJ_ACCOUNTS_BROWSER`, else `/Applications/<App>.app/Contents/MacOS/<App>`
  when it exists, else Vivaldi as before.

### Fixed

- **Fixes #26: a fill into a background tab no longer ends at `input_dropped`.**
  When the keystrokes land nothing and the tab reads hidden, the fill brings its
  own tab to the front, re-runs the origin and `loaderId` guard, retries once,
  and always activates the tab that was in front before (`frontTab`,
  `src/front.ts`, wired into `gatedOnOrigin` as `GateDeps.front`). It fronts
  only when it can name a visible tab to give the front back to, waits at most
  3 s, and never loops; a fill that landed this way returns `fronted: true`.

## [0.17.1] - 2026-12-14

### Fixed

- **Fixes #24: the page driver no longer stops on the IdP's passkey bridge
  page** (`/bridge/fido`,
  "Face, fingerprint, PIN or security key"), whose only way out is Back. It
  presses Back (up to 4 times per visit, since the first press can land before
  the page listens), answers the account picker with the same account again,
  takes "Sign in another way" on `/fido/get`, then only "Use my password" on
  "Choose a way to sign in". Bounded: at most 2 bridge visits and 6 picker
  answers per run, then it stops with `passkey_bridge_loop`,
  `passkey_bridge_no_back` or `account_picker_loop`. `clickExpr` also reaches
  `input[type=button]` controls.
- The passkey bridge page's Back is an icon button with no text (only an
  `aria-label` and the id `idBtn_Back`), which the text-matching click could not
  reach. A new `backExpr`/`clickBack` (`DriverDeps.back`) presses it on the
  `/bridge/fido` path only and refuses everywhere else, so the Back on
  `/fido/get` is never pressed. Callers that build their own `DriverDeps` should
  wire `back`; without it the driver falls back to `click("back")`. Tests walk
  the whole detour over a fake DOM built from the real pages' markup.

## [0.17.0] - 2026-12-13

### Fixed

- **Fixes #23: a fill no longer makes Apple's iCloud Passwords extension offer
  to save the password.** Its content script tracked every injected keystroke
  and, when the page navigated after submit, asked its macOS helper to raise
  "Save Password?"; on a sign-up or new-password form with no username box the
  dialog also asked the human for a user name. Around every keystroke
  (`typeIntoField`) the injector now turns that extension's own save flag off
  in its isolated world on the tab and records the tracked pair as already
  known (`src/saveOffer.ts`). Nothing is read back, the page's world is not
  touched, and any failure leaves the fill as before. Opt out with
  `APINJ_ALLOW_SAVE_OFFERS=1`. Proven on a local page in Helium with the
  extension on: before the fix, submit raised the dialog in the helper's log;
  with it, both a password-only sign-up form and a username + password form
  stay quiet.

### Added

- **The field is marked `autocomplete="off"` before a fill** (username,
  password and secret boxes; never a code box, never over the page's own
  `off`, `new-password` or `one-time-code`), as a hint to other password
  managers. Never `new-password`, which can open the browser's own "suggest a
  strong password" bubble.
- **A per-fill log** at `~/Library/Logs/agentic-password-injector/fills.jsonl`
  (macOS; XDG state dir elsewhere; `APINJ_FILL_LOG=<path>|off`): one JSON row
  per fill with the time, page host, field kind, whether it landed, the
  autocomplete before and after, the MCP client name and version, and the
  session and lane names when the environment has them. Never a value. So a
  later save prompt can be matched to the fill that came before it.

## [0.16.0] - 2026-12-13

### Added

- **Fixes #22: an opt-in Bitwarden backend over the official `bw serve`.**
  List `bitwarden` in `APINJ_BROWSER_STORES` and set `APINJ_BW_APPDATA_DIR`
  to an agent account's bw profile; it is off by default and the Keychain
  stays the default. The injector starts `bw serve` on `127.0.0.1` itself and
  keeps the vault locked except during one serialized `unlock -> call -> lock`
  cycle per lookup or secret read (`bw serve` never locks on its own and
  answers any local process while unlocked). List results drop every
  secret-bearing key inside `JSON.parse`; the password is read by item id only
  after the origin gate; TOTP codes are computed locally from the seed; the
  master password comes from its own Keychain namespace,
  `apinj-bw:bitwarden-agent`, which no fill tool reads, and goes only into the
  unlock body, after checking (before every unlock) that the port belongs to
  the injector's own `bw serve`, which is killed on exit and on
  SIGTERM/SIGINT/SIGHUP. `Cred.getSecret` may now return a promise, and a
  credential can carry its own `hasTotp` and TOTP seed reader. The one-time
  `bw login` per Mac is documented in the README. New `verify:live-bitwarden`
  check for dummy-only accounts.

### Changed

- A secret read that fails with `vault_error` (for example a Keychain entry
  deleted between lookup and fill) is now reported as `vault_error` instead of
  `decrypt_failed`.

## [0.15.1] - 2026-12-13

### Fixed

- **Fixes #21: a Keychain lookup no longer decrypts the password before the
  origin gate.** `keychainLookup` and `keychainSecret` passed `-g` to
  `security find-generic-password`, which decrypts the item and prints the
  password on stderr, so every lookup (`list_credentials`, and every
  `origin_mismatch` or denied fill included) read the plaintext into the server
  process before the origin gate and the consent dialog ran. It never reached a
  tool result, a log or the model. Both lookups now read attributes only, like
  `keychainExisting` and `passkeyLookup`; the password is read with `-w` inside
  `getSecret()`, after the gate. A new test runs a stub `security` binary and
  checks that no lookup, and no fill on a denied origin, asks for the password.

## [0.15.0] - 2026-12-11

### Fixed

- **Fixes #19: `fill_credential field:"username"` finds an email-or-phone box,
  and never types the username into a site search box.** A `text`, `email` or
  `tel` box now counts as the username box when its name, id, placeholder,
  label (`<label for>`, a wrapping `<label>`, `aria-labelledby`, `aria-label`)
  or `autocomplete` token says email, phone, mobile, email-or-phone, user or
  account. Search, promo-code, postal-code and captcha boxes are never chosen,
  not even as the only box on the page. Before, a hidden tab whose page had a
  header search box but had not drawn its sign-in form yet skipped focus
  emulation (the page "had controls") and typed the username into the search
  box; the hidden-tab draw now runs whenever the tab is hidden, and counts the
  form as drawn once new controls appear. New live check:
  `bun run verify:live-email-or-phone-username`.

### Added

- **Fixes #20: an `origin_mismatch` on a host of the same site says how to list
  it.** When the tab is on the same registrable domain as the saved login but not
  on its sibling-host list, the result carries a `hint` with the exact
  `apinj-sibling-hosts set <saved origin> <hosts>` command (and the
  `bun <checkout>/src/sibling-hosts-cli.ts` form). Matching is unchanged: the
  host still refuses until a person lists it, and a tab on any other site gets
  no hint.

## [0.14.4] - 2026-12-10

### Fixed

- **`login` and `fill_credential` work on a sign-in page that draws nothing in a
  hidden tab.** Some identity-provider login pages render their form only while
  the tab is visible, so in a background tab the page stayed blank and the tools
  refused with `no_password_field` / `no_username_field`, with nothing saying why.
  Now, when no field is found and the tab is hidden with no form controls and next
  to no text, focus emulation is turned on for that page only
  (`Emulation.setFocusEmulationEnabled`, up to 1.5 s; no tab or window is raised),
  detection runs again, and the emulation is turned off. The form stays drawn and
  the fill goes ahead. A page that still shows nothing gets the same reason plus a
  `hint`: show the tab (`select_page {focus:true}`) and retry. Visible pages and
  hidden pages that already have fields are untouched. New live check:
  `bun run verify:live-hidden-tab-login`.

## [0.14.3] - 2026-12-10

Fixes #18: apinj-accounts usage counts one login twice when two HOMEs hold it.

### Fixed

- **`apinj-accounts usage` counts one login once when two HOMEs hold it.**
  After another tool swaps a login inside one HOME (`macsub kiro swap` on the
  real HOME), the pinned `me` can hold the same login as `svc`. `usage` listed
  both with the same credits and `best` could pick either. Now `ls`, `usage`
  and `best` group HOMEs by the email `whoami` reports: the account with its
  own HOME keeps the name, the other is shown as `same login as svc` (its
  email in `--json` as `email` and `sameAs`), its credits are not read again,
  and `best` never picks it.

## [0.14.2] - 2026-12-06

Fixes #17: fill_email_code returns no_code while the emailed code is already in
the mailbox.

### Fixed

- **A code far below its keyword is found when only blank space is between
  them.** A code needs a word like "code" within 40 characters, and blank,
  indented lines in an email's plain-text part counted toward that. They no
  longer count for a number alone on its line with the keyword before it. Order
  lines, addresses, phone numbers and codes bound to another site are still
  refused. Texted codes follow the same rule.
- **An email whose plain-text part is blank is read from its HTML part.**

### Added

- **`no_code` says which step came up empty.** `detail` is `no_message` (nothing
  arrived since `since`) or `no_code_in_messages` (messages arrived, none held a
  code for this site). It never carries message text.

## [0.14.1] - 2026-12-06

Fixes #16: login submit: clicks a show-password toggle, reports submitted:true,
leaves the password readable; can submit up to 3 times.

### Fixed

- **`login` with `submit: true` never clicks a show/hide-password toggle.** It
  clicked the first button in the form, which on many pages is the toggle. The
  sign-in button is now chosen by what each button is; when none is clearly it,
  nothing is clicked and the result is `submitted: false` with
  `no_submit_button`.
- **`submitted: true` means the page moved on.** A toggle that made the box
  `type=text` read as "the password box is gone". The box is now followed by
  the mark it was filled through. A page that stays put answers
  `submitted: false` with `submit_no_effect` (nothing was sent) or
  `submit_unconfirmed` (a sign-in may have gone out; look before retrying).
- **It never submits twice.** A rejected or slow sign-in looked like an ignored
  click, so the trusted click and `requestSubmit` sent it again, up to three
  times. Those steps now run only when the step before sent no request and left
  the button idle.
- **The password is not left readable.** A box that is `type=text` after the
  submit is set back (`passwordRemasked: true`), or reported when the page will
  not keep it masked (`passwordVisible: true`).

- **`requestSubmit` never puts the password in the URL.** On a form that signs in
  from its button's click and has no submit handler, the last step let the
  browser send a plain GET. That GET is now cancelled.

### Changed

- `APINJ_SUBMIT_FALLBACK_MS=0` still turns the second steps off, but the page is
  now watched for the default wait instead of reporting `submitted: true`
  unseen. The worst case is four waits (was two).

### Added

- `bun run verify:live-submit-toggle`: drives the real `login {submit:true}` path
  against toggle, single-page and stays-put fixtures in a throwaway headless
  browser.

## [0.14.0] - 2026-12-04

Fixes #15: fill_email_code/fill_sms_code: support a code-only saved entry for
passwordless sign-in.

### Added

- **Code-only entries for sites that sign in with an emailed or texted code.**
  `apinj-code-only set <name> <origin> <username>` stores `apinj:<name>` with
  the origin, the username and no password (comment flag `code=only`, a `-`
  placeholder that is never read). `fill_email_code` and `fill_sms_code` fill on
  it, with the same opt-in sibling-host rules as 0.13.0, and
  `fill_credential {field:"username"}` types its username. `list_credentials`
  marks it `code_only: true`. It is a command, not an MCP tool: a binding the
  model could create would let it route your codes to an origin it chose.

### Changed

- **`login`, `fill_credential {field:"password"}` and `fill_secret` refuse a
  code-only entry with `no_password`**, beside the origin-binding check: no
  connection, no prompt, no keychain read. `apinj-code-only` never replaces or
  removes an entry that holds a real login (`has_password`).

## [0.13.2] - 2026-12-04

Fixes #14: fill_credential(username): username box inside an open shadow root
is not detected (no_username_field).

### Fixed

- **Username boxes inside open shadow roots are found on username-first
  pages.** `fill_credential {field:"username"}` probed light-DOM inputs only,
  so a first sign-in step whose lone box is a custom element (its `<input>` in
  an open shadow root) failed with `no_username_field`. The light DOM is still
  probed first and wins; only when it gives no answer does the probe cross open
  shadow roots, with the same chooser, so two unlabelled candidates still
  refuse rather than guess.

## [0.13.1] - 2026-12-04

Fixes #13: login/fill_credential: password input inside an open shadow root is
not detected (no_password_field).

### Fixed

- **Password boxes inside open shadow roots are found.** `login` and
  `fill_credential` looked only at light-DOM inputs, so a sign-in page that
  renders its fields in custom elements (each `<input>` in its own open shadow
  root) failed with `no_password_field`. Detection still checks the light DOM
  first, unchanged; only when it holds no visible password box does it walk open
  shadow roots, in composed-tree order, so the username box before the password
  is still the one chosen. Closed shadow roots stay unreachable. The value goes
  in as real `Input.insertText` keystrokes on the inner input, as before.
- **`submit:true` works on those pages.** The form or Sign in button is found
  across shadow boundaries (the light-DOM form, a submit button inside the
  form's components, or a sign-in-labelled button), and a sign-in-labelled
  submit is preferred, so a show-password toggle that is itself a submit button
  is never clicked. The typed field is blurred before the click, as a human's
  click does, so components that commit their value on `change` see it instead
  of submitting empty. The trusted-click hit test descends through open shadow
  roots.

### Added

- `bun run verify:live-shadow-login`: drives the real `login {submit:true}`
  path against a local fixture page with shadow-root fields, in its own headless
  browser on its own port and profile. It never touches a running browser.

## [0.13.0] - 2026-12-04

Fixes #12: a saved login can't fill when the site moves sign-in to a sibling
host (origin_mismatch).

### Added

- **Sibling hosts.** A saved credential (any backend: Helium, Vivaldi, Arc or
  Keychain) may carry a stored, opt-in list of other hosts on the **same
  registrable domain** where it may also fill. The list is written by a person
  with the new `apinj-sibling-hosts set <saved-origin> <host>...` CLI and stored
  as an attributes-only Keychain entry `apinj-hosts:<saved host>`; no tool call
  can set it. Exact https hosts only, no wildcard, port or path. Registrable
  domain comes from the Public Suffix List (`tldts`, private suffixes included),
  so `co.uk` or `github.io` neighbours never count. A bad entry is refused at
  save time and dropped again at fill time. With no list, behaviour is
  unchanged.
- `login`, `fill_credential`, `fill_totp`, `fill_sms_code` and
  `fill_email_code` fill on a listed sibling host. The consent dialog names
  it, one stderr line records it, and the result carries `siblingHost`. The
  navigation guard and per-keystroke re-check bind to that exact host.
- `list_credentials` reports `sibling_hosts` when a credential has valid ones.

### Changed

- New runtime dependency: `tldts` (Public Suffix List).

## [0.12.0] - 2026-12-03

Fixes #10: TOTP seeds: keep them off argv, add save_totp, allow a stored
fill-origin mapping for fill_totp.

Fixes #11: login submit: pages that ignore untrusted clicks stay on the form;
add a trusted-click fallback.

### Added

- `save_totp` stores an authenticator seed as `apinj-totp:<name>` while you
  enrol, without the seed passing through the model. The server reads it from
  the page (an `otpauth://` link, the "enter this key" text or input, or a QR
  image via the browser's `BarcodeDetector`); there is no seed argument. It is
  written over `security -i` stdin, read back, and used once to compute a code;
  `confirm: true` types that first code into the confirm box. Returns metadata
  only, never the seed, a mask of it, or a code. An existing seed is refused
  (`exists`).
- `fill_totp` may type on a **mapped** origin: the origin the seed was enrolled
  on (set by `save_totp`) or a `fill=` origin added to the entry's comment by
  hand. The consent dialog names the mapped origin, one stderr line records it,
  and the result carries `mappedOrigin`. The mapping is read from the stored
  entry only, never from a call argument.

- `login` with `submit: true`: when the scripted click visibly did nothing,
  a trusted mouse click (CDP `Input.dispatchMouseEvent`, with focus emulation
  so a background tab receives it) at the button's centre comes before the
  `requestSubmit` fallback, for pages that only act on `event.isTrusted`. It is
  sent only when the element at that point is the button, after the
  navigation guard. `submitVia` can now be `trustedClick`.

### Changed

- Docs no longer put a secret on the `security` command line: credential
  examples end in a bare `-w` (security prompts), and the TOTP seed example
  reads it with a hidden prompt and feeds `security -i` on stdin. A test fails
  on any `-w` literal in the docs.

## [0.11.0] - 2026-11-30

### Changed

- Arc is no longer read by default: unset `APINJ_BROWSER_STORES` now means Helium,
  then Vivaldi, then the Keychain. Arc is still a known store name, so
  `APINJ_BROWSER_STORES=helium,vivaldi,arc` keeps the old order.

## [0.10.0] - 2026-11-30

### Added

- Helium (`net.imput.helium`) is a browser password store, tried FIRST. Its
  Keychain service is `Helium Storage Key`; logins are read from
  `~/Library/Application Support/net.imput.helium/Default/Login Data`. The
  resolved backend is reported as `helium`.
- `APINJ_BROWSER_STORES`: a comma list from `helium,vivaldi,arc` sets the store
  order (stores left out are not read). Unset keeps the default order, Helium,
  Vivaldi, Arc, then the Keychain. An unknown or repeated name is an
  `invalid_config` error, never a silent drop.

### Changed

- `src/vault/arc.ts` is now `src/vault/chromium.ts` (it already held the generic
  Chromium reader). Default store order changes from Vivaldi, Arc to Helium,
  Vivaldi, Arc.

## [0.9.0] - 2026-11-29

### Added

- `login` with `submit: true` falls back to `form.requestSubmit(button)` when
  the page ignores the scripted click: same URL, password field still filled
  after `APINJ_SUBMIT_FALLBACK_MS` (default 3000 ms, `0` disables). It re-runs
  the navigation guard first, fires at most once, and the result says which
  ran (`submitVia: "click" | "requestSubmit"`). Seen on an Okta sign-in page.
- `messages_access_denied` carries a fixed `hint` naming the fix; a host sets
  `APINJ_FDA_HINT` to name its own launcher and grant script.
- The server logs `messages db: readable|denied|error` at startup (darwin), so
  a Full Disk Access grant can be checked from the server's own process.
- `DriverDeps.describe` (optional): the driver logs what each IdP page kind
  offered (title, headings, button and link captions, never an input value),
  once per kind, so a run shows whether "sign in another way" was there
  before the password or a push.
- With a stored seed, the driver asks for "sign in another way" once on the
  password page, where the IdP offers it, and picks the verification code
  before a default push can fire (#5).
- `describePage` lists visible link captions too, so an unknown page logs its
  real link labels (#5).

### Fixed

- The device-code driver skips Microsoft's passkey registration nudge
  (`mysignins.microsoft.com/register`, "Sign in faster with your face,
  fingerprint, or PIN") instead of stopping `stuck_on_button`: exact skip
  labels first, then "Other options" once, then the device page once. It
  never presses "Next" there, so it never registers a passkey. With no way
  out it stops with its own reason, `passkey_nudge_no_skip` (#5).
- Every push page is reported through `onPush`, also when a stored TOTP seed
  walks away from it at once, so callers log a sent push truthfully (#5).

## [0.8.0] - 2026-11-28

### Added

- `fill_email_code` reads several Gmail inboxes: `APINJ_GMAIL_TOKEN_FILE` takes
  one token file or several joined by the path delimiter (`:` on macOS and
  Linux). Every inbox is read and merged newest first, each with its own
  in-memory access token, and an inbox whose token is revoked or missing is
  skipped instead of failing the call. A single path works as before.

### Changed

- `apinj-accounts login` waits on an authenticator push or number-match page
  for the person to approve it, instead of clicking away to "use a
  verification code" at once (the push had already reached the phone). A
  stored TOTP seed is the fallback after `APINJ_PUSH_WAIT_S` seconds (default
  90; `0` keeps the old code-at-once behaviour). The number to match is logged
  as `number to match: NN`, and `APINJ_ON_NUMBER` runs a command with it
  appended (no shell) so a sign-in helper can show it the moment it appears.

### Fixed

- A fill into a background tab (`document.visibilityState` hidden) no longer
  reports `filled: true`: the browser drops `Input.insertText` there, so every
  fill now checks the field is non-empty afterwards (a boolean, never the value)
  and fails with `input_dropped`.
- `apinj-accounts login` answers an IdP account picker ("Pick an account") with
  the tile for the credential's own username, or "use another account", never
  another remembered account; a page that is signing in a different identity
  stops the run with `wrong_account_selected` before anything is typed.
- `apinj-accounts` links each account HOME's `Library/Keychains` to the real
  one, so a keychain call under that HOME no longer pops macOS's "Keychain Not
  Found ... Reset To Defaults" dialog. A pinned account needs no saved
  credential (`add --pinned` no longer defaults one).
- `apinj-accounts login` waits for the tab's first load before reading it (an
  early CDP attach wedged headless pages), reports unreadable pages instead of
  spinning, logs a value-free description of a page it stops on, waits out an
  authenticator-app push (logging the number to match), and with a stored TOTP
  seed falls back to "use a verification code" (after the push wait, above).
- `apinj-accounts login` walks a passkey ("face, fingerprint, PIN or security
  key") page to a verification code through "sign in another way" when a TOTP
  seed is stored (it stops as `passkey_required` without one), and only clicks
  allowlisted links on `login.signinAltOrigins`, never types there. When the
  IdP redirect lands on the access portal home, it reopens the device approval
  page.

### Added

- `apinj-accounts`, an account manager for CLI tools that have one login per
  HOME (Kiro CLI first), modeled on macsub's verbs: `add`, `ls`, `usage`,
  `swap` / `best`, `home`, `data-dir`, `run`, `whoami`, `login`, `shim`, `rm`.
  - Each account runs under its own HOME, so a second login works without
    logging the first one out. A `--pinned` account (the login you already use)
    is never logged in, logged out or written to, and no other account may
    share its HOME.
  - `login` runs the device-code flow and approves it in the account's own
    headless browser profile (its own cookies, a DevTools port the browser
    picks), typing the username, password and optional TOTP through the
    injector's gated fills. The password is typed at most once per run, it only
    clicks allowlisted buttons on the two expected origins, and a login that
    lands as the wrong identity is logged back out.
  - `usage` reads credits used and left per account from `/usage`; `best`
    picks the account with the most left.
  - `APINJ_ACCOUNT=<name>` selects the account per process, so a harness can
    pick one per run (`home`, `data-dir`, `run`, and the `shim` wrapper).
  - The registry (`~/.config/apinj-accounts/accounts.json`, 0600) holds no
    secrets; passwords stay in the Keychain as `apinj:<entry>`.

## [0.7.0] - 2026-11-20

### Fixed

- The consent dialog no longer outlives MCP gateway timeouts, and no longer
  blocks the server while it is open. Fixes #1.
  - Allow/Deny dialogs give up after 25 s by default (was 60 s), below the
    ~30 s many gateways allow a tool call. `APINJ_CONSENT_TIMEOUT_S` (1 to 600)
    changes it. An unanswered dialog now returns `consent_timeout` instead of
    `user_denied`.
  - `osascript` runs async, so `tools/list` and health checks are answered
    while a dialog is up. Before, `execFileSync` froze the event loop and a
    gateway could mark the backend unhealthy.
  - A cancelled or disconnected call kills its dialog, and an Allow that
    arrives after the caller has gone types nothing (`request_cancelled`).
    Before, a late Allow still typed into the page with nobody listening for
    the result; the new end-to-end test reproduced that silent fill.
  - The post-consent wait in `fill_sms_code`, `fill_email_code` and the
    passkey tools shares one time budget with the dialog, so a slow Allow plus
    a full wait cannot outlive the gateway either.

## [0.6.0] - 2026-11-20

### Added

- Named CDP endpoints: fill into more than one browser. `CDP_ENDPOINTS`
  (`name=url,...`, cdp-toolkit's syntax) names extra DevTools ports, and a
  `tabId` of `endpoint:<name>/<targetId>` targets a tab there. A bare id still
  means the `CDP_BASE` browser and is never searched for elsewhere. An endpoint
  marked `?mode=read` refuses every fill with `endpoint_read_only`; an unknown
  name is `unknown_endpoint`; a malformed value is `endpoint_config_error`. All
  three are decided before the vault is read. The origin gate, consent,
  loaderId guard and visibility checks run unchanged on every endpoint.
  Fixes #4.

## [0.5.0] - 2026-11-20

### Added

- `passkey_register` and `passkey_login`: agent passkeys through the CDP
  `WebAuthn` domain. A virtual authenticator (CTAP2, internal, resident key,
  user verification) is attached to that one tab for the ceremony and removed
  afterwards, so your own passkeys are never touched. The private key, credential
  id, rpId, user handle and sign count are stored in the Keychain as
  `apinj-passkey:<name>`, bound to the origin, written over `security -i` stdin.
  Sign-in uses the same origin gate and consent as the password tools, reads the
  key only after both pass, and saves the new sign count. Results never carry the
  key. The tab must be visible (`tab_not_visible` otherwise). Fixes #2.
- `fill_sms_code` and `fill_email_code`: wait (default 20 s, max 25 s) for the
  newest one-time code that arrived after `since`, from Messages (`chat.db`,
  read-only, including `attributedBody`-only rows) or Gmail (read-only API,
  token file from `APINJ_GMAIL_TOKEN_FILE`), and type it into the one-time-code
  field after the same origin gate and consent as `fill_totp`. Returns only
  `{filled, reason?}`, never the code, message or sender. Missing Full Disk
  Access is `messages_access_denied`; no Gmail token is
  `email_source_unavailable`. A bare number with no code keyword nearby is
  never taken, and a WebOTP line (`@host #code`) for another host is skipped.
  Fixes #3.

## [0.4.0] - 2026-11-09

### Added

- `save_credential {name, origin, username, replace?}` stores a new login in
  the macOS Keychain as `apinj:<name>`, bound to the normalised origin. The
  human types or pastes the password into a native hidden-answer dialog that
  always appears (`APINJ_CONFIRM` does not apply); the value is written via
  `security -i` on stdin, never argv, and never appears in a return value or
  error. `login({domain, name})` finds the entry afterwards. Replacing an entry
  with a different username leaves one item, not two. Passwords the Keychain
  read path would mangle (non-printable or non-ASCII, leading or trailing
  space, over 1024 chars) are refused with `password_unsupported`.

## [0.3.0] - 2026-10-29

### Added

- Saved logins are now read from Vivaldi first (`Vivaldi Safe Storage`), then
  Arc, then the macOS Keychain. The resolved backend is reported as `vivaldi`,
  `arc` or `keychain`.

### Changed

- **Fills are auto-approved by default.** The per-use Allow/Deny dialog no
  longer appears unless you set `APINJ_CONFIRM=1` (or `true`/`yes`/`on`) in the
  server's env; that one switch covers both `login`/`fill_credential` and
  `fill_secret`. Origin binding and the per-keystroke `loaderId` guard still run
  on every fill. `user_denied` is now only returned with the dialog on.
- The Arc reader is now a general Chromium-store reader (`chromiumLookup`) that
  takes a browser name, a `Login Data` path and a Keychain service. A missing
  browser profile is a miss; a denied read is a fault that does not block later
  stores.

## [0.2.2] - 2026-10-14

First release published from CI. 0.2.0 was published by hand and 0.2.1 never
reached npm; this version carries everything in 0.2.1 plus the docs change below.

### Changed

- Releases publish to npm from GitHub Actions over npm trusted publishing
  (OIDC), with a provenance attestation.
- Docs and code comments use neutral examples instead of named sites.

## [0.2.1] - 2026-08-26

Packaging and release-plumbing only. No functional change to the server: 0.2.1
and 0.2.0 behave identically.

### Fixed

- **The published tarball shipped the whole repo.** With no `files` field and no
  `.npmignore`, npm fell back to `.gitignore` and included the entire test suite
  (46 kB of `tools.test.ts` alone), `bun.lock`, the design handoff, and
  `.github/workflows/publish.yml`. A `files` allowlist cuts the tarball from 39
  files / 341 kB unpacked to 19 / 130 kB, keeping all of `src/`, the Keychain
  setup guide the README links to, and the changelog.
- **A failed `npm publish` also swallowed the GitHub Release.** The release step
  was gated behind the publish step succeeding, so when v0.2.0 died with
  `ENEEDAUTH` — the package did not exist on npm yet, so no trusted publisher
  could be registered against it — the release had to be created by hand. The
  two are independent artifacts and now fail independently (`!cancelled()`).

### Note

0.2.0 on npm carries **no provenance attestation**: it was published manually to
bootstrap the package page, and provenance requires the CI OIDC environment. Once
a trusted publisher is registered for this repo + `publish.yml`, later tags
publish from CI with provenance.

## [0.2.0] - 2026-08-26

Adds `fill_secret`: typing a **named, non-credential secret** — an SSN, a
freeze PIN, a date of birth, an account number — into a field, behind the
same origin binding, consent dialog and pre-keystroke `loaderId` guard that a
credential fill gets.

The design problem was not "add a selector argument". A single-purpose script can
take an arbitrary CSS selector safely *because a human typed it*; this server
assumes the caller may be steered by page content, so selector control is denied
by default and granted per entry, at storage time, by the human who stores it.

### Added

- **`fill_secret`** — types a NAMED, non-credential secret (SSN, freeze PIN,
  date of birth, account number) into a field, behind the same origin binding,
  consent dialog and pre-keystroke `loaderId` guard as a credential fill. It
  takes no `domain`: the Keychain entry `apinj:<name>` is the lookup key and its
  stored origin is the binding, and it resolves Keychain-only so an Arc row
  cannot substitute a saved login for the named secret. Returns
  `{ filled, reason? }` — never the value, its length, or a mask of it.
- **Per-entry capability flags** in the Keychain comment attribute, set by a
  human at storage time and defaulting to deny: `sel=allow` permits a
  caller-supplied CSS selector, `kind=text` permits a non-password target field.
  Without them, `fill_secret` must auto-detect (one candidate or refuse) and may
  only type into a `type="password"` input. The bare-origin comment form is
  unchanged. Unknown flags parse and are ignored.
- **Format shaping** (`src/secret.ts`): `raw`, `dashed`, `last4`, `first3`,
  `mid2`, so the same nine digits reach five differently-shaped fields without
  the value passing through the caller. Every format but `raw` asserts exactly
  nine digits and refuses rather than sending.
- **Shadow-DOM piercing** (`PIERCE_FN`, `src/inject.ts`): selectors now resolve
  inputs inside open shadow roots (`<atlas-input>`, Angular Material, Salesforce
  LWC), which a plain `document.querySelector` sees only the host of. It is an
  inline expression rather than a `window.__pierce` global, so a page cannot
  redefine the resolver and choose the target of a later injection.
- **`events` option** on `fill_credential`, `login` and `fill_secret`: an opt-in
  `keydown`/`keypress`/`keyup`/`change` burst after the insert.
  `Input.insertText` fires native `beforeinput`/`input` but no keyboard events,
  so a validator wired to `keyup` reports "criteria not met" against a perfectly
  good value.

### Changed

- The focus verification now walks `shadowRoot.activeElement` before comparing
  identity. `document.activeElement` reports the shadow HOST, so the flat check
  was false for every field piercing reached — piercing and focus-verification
  would otherwise have been mutually exclusive.
- `typeIntoField` now empties the target field (through the native `value`
  setter, plus an `input` event so React observes it) in the same round-trip as
  the focus call. `Input.insertText` inserts at the caret rather than replacing,
  so a pre-filled box previously had the secret concatenated onto its contents
  while the tool reported `filled: true`.
- `parseComment` returns `{ origin, flags }` instead of a bare origin string.
- Synthetic events now set `composed` to match the UA (key events and `input`
  yes, `change` no). `bubbles: true` alone does not cross a shadow boundary, so
  the burst reached no document-level listener on the very pages the piercing
  work exists for.

### Testing

- `test/live-check.ts` (`bun run verify:live`): 26 assertions driving the real
  serialized page-world expressions against a real browser over CDP — two nested
  open shadow roots, a closed one, a pre-filled field, a disabled target. Not
  part of `bun test`, which needs no browser. It is what caught the `composed`
  bug that every shim-based test missed.

## [0.1.0] - 2026-08-07

Initial release.

`agentic-password-injector` is a self-hosted MCP server that logs an agent
into a website by injecting a credential straight into the page's DOM over
CDP, so the model never sees the secret.

### Added

- Four MCP tools: `list_credentials`, `fill_credential`, `login`, and
  `fill_totp`.
- Two vault backends: Arc's own credential store and the macOS Keychain
  (`security` CLI).
- Security model: the secret never crosses the tool boundary (every return
  type is `{ filled, submitted?, reason? }`, no reveal path exists); the
  credential's origin is matched against the tab's live origin *before* the
  consent dialog is even raised; that origin (plus the frame's `loaderId`) is
  re-asserted immediately before every keystroke to close the TOCTOU window a
  60-second consent prompt leaves open; and each fill is gated behind a
  per-use native macOS Allow/Deny dialog showing the bound host and username,
  defaulting to Deny.
