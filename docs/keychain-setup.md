# Keychain credential setup

Credentials can come from these backends, tried in this order: **Helium**'s
saved-login database, then **Vivaldi**'s (read automatically, no setup; the browser
`CDP_BROWSER_APP` names is read first; **Arc** only when listed or named there;
set `APINJ_BROWSER_STORES` to reorder or drop them), and the **macOS Keychain** (set up by hand, below).

## The origin is required

A Keychain credential must record the origin it belongs to. The injector's
security gate compares the tab's **live** origin against the credential's
**stored** origin, and refuses to type anything if they differ.

A credential with no stored origin is **not injectable** — every tool refuses it
with `no_origin_binding`, without prompting. This is deliberate. The alternative,
falling back to the domain the caller asked for, would mean the gate compared the
tab against a value the caller itself chose, so
`login({ domain: "evil.com", name: "mybank" })` on `evil.com` would pass. The
origin has to come from the vault, not from the request.

## Adding a credential the easy way

Ask the agent to call `save_credential`:

```json
{ "name": "example", "origin": "https://login.example.com", "username": "alice@example.com" }
```

A macOS dialog appears: *Save a login for login.example.com as
alice@example.com (entry 'example')? Paste the password:*. Type or paste the
password into the hidden field and click **Save**. The password goes from the
dialog straight to the Keychain; the agent only ever sees
`{ saved: true, name, origin, username, backend: "keychain" }`.

This is also the way to copy a password that lives somewhere the injector
cannot read, such as Passwords.app (iCloud Keychain): open the entry there,
copy the password, and paste it into the dialog.

- `origin` must be `https://` (plain `http://` only for `localhost` and
  `127.0.0.1`), and is stored as scheme + host (+ port), with any path dropped.
- `name` is `[a-z0-9][a-z0-9._-]`, up to 64 characters.
- `username` is 1 to 128 printable ASCII characters, with no `"` or `\`.
- The password must be printable ASCII, at most 1024 characters, with no
  leading or trailing space. Anything else is refused with
  `password_unsupported` instead of being saved in a form `login` would type
  wrongly (the Keychain prints tabs and non-ASCII passwords back as hex). For
  such a password, use the manual command below.
- An existing `apinj:<name>` is refused with `exists` unless you pass
  `"replace": true`. Replacing with a different username leaves exactly one
  entry, the new one.
- Cancel, an empty answer, or 120 seconds without an answer saves nothing
  (`user_cancelled`).

## Adding a credential by hand

Store the origin in the generic-password **comment** attribute with `-j`:

```sh
security add-generic-password \
  -s 'apinj:mybank' \
  -a 'alice@example.com' \
  -j 'https://auth.mybank.com' \
  -w
```

- `-s` — service name, always `apinj:<name>`. `<name>` is what you pass as the
  tool's `name` argument.
- `-a` — the username to be typed into the login form.
- `-w`: the password. Give it **no value, and last**: `security` then prompts
  for it, so it never appears in `ps` output or your shell history. A value
  after `-w` is visible to every local user while the command runs.
- `-j` — **the bound origin.** Scheme + host (+ port only if non-default). Use the
  origin of the page that shows the login form, which is not always the origin of
  the main site: many providers log you in on a dedicated host such as
  `https://auth.mybank.com` or `https://login.example.com`.

Check what you stored:

```sh
security find-generic-password -s 'apinj:mybank'   # attributes only, no secret
```

The origin appears as `"icmt"<blob>="https://auth.mybank.com"`. If it shows
`<NULL>`, the entry has no binding and will be refused.

`list_credentials` reports the stored origin (empty when unset), so it is the
quickest way to see which entries still need one.

## Fixing an existing entry

`add-generic-password` will not overwrite. Either update the comment in place:

```sh
security add-generic-password -U -s 'apinj:mybank' -a 'alice@example.com' \
  -j 'https://auth.mybank.com' -w
```

...or delete and re-add:

```sh
security delete-generic-password -s 'apinj:mybank'
```

## TOTP seeds

A time-based one-time-code seed is a separate entry under the `apinj-totp:`
prefix, keyed by the same `<name>`. With a `name`, `fill_totp` also finds a
seed saved as `apinj-totp:<site>-<name>` (`github-alice` for `github.com`; also
`<registrable domain>-<name>` and `<domain>-<name>`) when the exact
`apinj-totp:<name>` is missing, but only if that entry's account (`-a`) is
`<name>`, so a seed saved for another account is never used. With no `name`,
when `apinj-totp:<domain>` is missing, it uses the seed of the login the domain
resolved to (`apinj-totp:<username>` or `<site>-<username>`), only if the
entry's account is that username AND its stored origin (`-j`) is on the
credential's site. While enrolling, let the agent store it
with `save_totp` (below): it reads the key straight from the page, so it never
passes through the model. To store one by hand, keep the seed off every command
line: any local user can read another process's arguments with `ps`, and a
typed `-w 'SEED'` also lands in your shell history. Read it with a hidden
prompt and feed it to `security -i` on stdin (`read` and `printf` are shell
builtins, so the seed is never an argument of any process):

```sh
read -rs 'SEED?TOTP seed: '; echo          # zsh; in bash: read -rsp 'TOTP seed: ' SEED; echo
printf 'add-generic-password -s "apinj-totp:mybank" -a "alice@example.com" -j "https://account.mybank.com" -w "%s"\n' "$SEED" | security -i
unset SEED
```

The seed is base32, as printed next to the enrolment QR code (spaces and
lower case are fine for `save_totp`; strip them for the command above). It is
read only inside `fill_totp` and `save_totp`, used to compute the current code,
and neither the seed nor any generated code is ever returned to the caller.

### Where the code may be typed

`fill_totp` types into the tab only when its origin matches one of:

1. the origin of the credential (`apinj:<name>` or the browser login), as for
   every other tool;
2. the bare origin in the `apinj-totp:<name>` entry's comment (`-j`): where
   the seed was enrolled. `save_totp` writes the enrolment page's origin
   there, and that page already showed the seed;
3. any origin in a `fill=` flag on the same comment, comma-separated, which you
   add by hand:

```sh
-j 'https://account.mybank.com fill=https://verify.mybank.com,https://id.mybank.com'
```

To map an entry that already exists (for example one stored by hand before
`save_totp` existed), rewrite its comment with `-U` and **no** `-w`: the stored
seed is kept and only the comment changes, so the seed never leaves the
Keychain:

```sh
security add-generic-password -U -s 'apinj-totp:mybank' -a 'alice@example.com' \
  -j 'https://account.mybank.com fill=https://preferences.mybank.com' </dev/null
```

Cases 2 and 3 are a **mapped** fill. They exist for enrolment confirm boxes
that sit on a different origin than the login. A mapped fill shows the mapped
origin in the consent dialog, writes one line to the server's stderr naming the
entry, the mapped origin and the credential's origin (never the seed or the
code), and returns `{filled: true, mappedOrigin}`. The mapping is read from the
stored entry only; `fill_totp` takes no origin argument, so a caller cannot
point a live code at a page of its choosing. An entry with no comment keeps the
old behaviour: the credential's origin only.

### `save_totp`

```text
save_totp({ tabId, name, origin, account?, selector?, confirm? })
```

- The tab must be on `origin` (the enrolment page), behind the same origin gate,
  consent (`APINJ_CONFIRM`) and per-keystroke guard as the fill tools.
- The seed is read from the element at `selector`, inside the server: an
  `otpauth://` link, an input or element holding only the key, or a QR image
  (decoded by the browser's `BarcodeDetector`; when that is missing or hangs
  the result is `qr_unsupported`, so point at the "can't scan? enter this key"
  text instead). With no selector, the page's single `otpauth://` link is used.
  There is no seed argument: a value in a tool argument is already in the
  transcript.
- An `otpauth://` URI asking for SHA-256/512, 8 digits or a period other than
  30 s is refused as `seed_unsupported`; `fill_totp` could not make its codes.
- An existing `apinj-totp:<name>` is refused (`exists`). There is no replace:
  overwriting a working seed locks you out. Delete it by hand first.
- The seed is written over `security -i` on stdin, read back, and used once to
  compute a code. With `confirm: true` that first code is typed into the
  one-time-code field on the same tab; when the confirm box is on another
  origin, call `fill_totp` there (a mapped fill, see above).
- Returns only `{saved, name, origin, account, verified, confirmTyped?,
  confirmReason?}` or `{saved: false, reason}`. Never the seed, its length, a
  mask of it, or a code. Reasons: `invalid_name`, `invalid_origin`,
  `invalid_account`, `exists`, `origin_mismatch`, `user_denied`,
  `no_seed_field`, `no_seed`, `seed_unsupported`, `qr_unsupported`,
  `verify_failed`, `vault_locked`, `vault_error`, `tab_unavailable`.

## Helium, Vivaldi and Arc credentials

Helium, Vivaldi and Arc logins already carry their real origin, so they need no setup and are
unaffected by the rule above.

## Sibling hosts (same-site sign-in pages)

Sites move their sign-in page between hosts of the same site: a login saved for
`https://online.example.com` while the page is now on `https://www.example.com`,
or one saved for `https://members.example.org` while sign-in moved to an identity
provider at `https://identity.example.org`. The fill is refused with
`origin_mismatch`, which is correct until you say otherwise. When the tab is on
the same registrable domain as the saved login, that result carries a `hint`
naming the command below with the saved origin and the hosts filled in (any hosts
already listed are kept, since `set` replaces the list). The tool never runs it;
a person does, if the host is a real sign-in host for that login. A tab on another
site, an `http:` tab or one with a port gets no hint.

To say otherwise, store an explicit list of sibling hosts for that credential's
**saved origin** (the `origin` `list_credentials` reports). It works for every
backend (Helium, Vivaldi, Arc and Keychain), because the list is its own Keychain
entry and holds no secret:

```sh
# from a checkout:   bun run sibling-hosts set ...      (inside the checkout)
#                    bun <checkout>/src/sibling-hosts-cli.ts set ...   (from anywhere)
# from the package:  apinj-sibling-hosts set ...
apinj-sibling-hosts set https://online.example.com www.example.com
apinj-sibling-hosts show https://online.example.com
apinj-sibling-hosts clear https://online.example.com
```

`set` replaces any earlier list for that origin. It refuses the whole list if any
entry:

- is on another registrable domain (`www.example.com.evil.test`, a homoglyph, or a
  neighbour under a public suffix: `other.co.uk` for `bank.co.uk`, `b.github.io`
  for `a.github.io`). "Registrable domain" comes from the Public Suffix List,
  private suffixes included.
- is not a bare hostname: no `https://`, no `:port`, no `/path`, no `*`.

The saved origin itself must be https with no port. The fill path checks every
entry again and drops one that fails (for instance, a hand edit with `security`).

The entry is `apinj-hosts:<saved host>`, account `<saved host>`, with the comment
`https://<saved host> hosts=<host>,<host>`. The password field holds a placeholder
`-` that is never read. Its comment origin must equal the credential's saved
origin, so a copy under another service name binds nothing.

A sibling fill names the sibling host in the consent dialog, writes one stderr
line (`sibling host www.example.com matched the stored list for
https://online.example.com`) and returns `siblingHost: "www.example.com"`.
`list_credentials` shows the valid entries as `sibling_hosts`. The same list
covers `login`, `fill_credential`, `fill_totp`, `fill_sms_code` and
`fill_email_code`.

## Code-only sign-ins (emailed or texted codes)

Some sites have no password: you type your email, the site sends a code, you
type the code. `fill_email_code` / `fill_sms_code` can read that code, but they
type it only on the bound origin of a **saved entry** for the domain, and there
is no password to save. A code-only entry is that binding and nothing more:

```sh
# from a checkout:   bun run code-only set ...
# from the package:  apinj-code-only set ...
apinj-code-only set example.com https://www.example.com you@example.com
apinj-code-only show example.com
apinj-code-only clear example.com
```

- **Name it after the domain the caller will pass.** With no `name`, the tools
  look the Keychain up under `apinj:<domain>`, so an entry named `example.com`
  is found by `fill_email_code({tabId, domain: "example.com"})`. Any other name
  needs `name` on every call.
- **Origin** is the https page the code is typed on. Other hosts of the same
  site use the sibling-host list above, keyed by this origin
  (`apinj-sibling-hosts set https://www.example.com login.example.com`).
- **Username** is the account the site sends the code to.
  `fill_credential {field: "username"}` types it on the identifier step.

The entry is `apinj:<name>`, account `<username>`, comment
`<origin> code=only`, and a placeholder `-` password that is never read:
`login`, `fill_credential {field: "password"}` and `fill_secret` refuse it with
`no_password` before they connect to the tab or raise a prompt.
`list_credentials` reports `code_only: true`.

`set` refuses (`has_password`) when `apinj:<name>` already holds a real login,
even with `--replace`, and `clear` will not remove one: that password would
need a human to type it again. Replacing a code-only entry needs `--replace`.
To turn a code-only entry into a real login later, use `save_credential` with
`replace: true`; the human types the password and the `code=only` flag goes.

Why a command and not a tool: the binding decides where your emailed and
texted codes may be typed. A tool would let a prompt-injected model bind a
code-only entry to its own origin and then collect your other sites' codes.
So, like `sel=allow`, `fill=` and the sibling-host list, it is set by a person
at storage time.

## Named secrets (non-credential values)

An SSN, a freeze PIN, a date of birth, an account number: a value that is
not a login and has no username. It lives in the **same** `apinj:<name>`
namespace as a credential and is read by `fill_secret`.

```sh
security add-generic-password \
  -s 'apinj:ssn-full' \
  -a "$USER" \
  -j 'https://forms.example.com sel=allow kind=text' \
  -w
```

- `-w` with **no value must come LAST** — it then prompts for the secret instead
  of putting it in your shell history. `-w` followed by another flag swallows
  that flag as the password. Prompt for anything that matters.
- `-a` is required by `security` itself, but the injector ignores it for a
  secret: there is no username to type and none is ever shown. `"$USER"` is a
  fine placeholder.
- `-j` is the bound origin **plus optional flags**, space-separated in any order.

### The two flags

Both default to **deny**. They are the only things that widen what
`fill_secret` may do with a value, and they are set by *you*, with `security`, at
storage time — never by the calling model at call time. That is the whole
difference between this and a script that takes a CSS selector on the command
line: the script trusts the operator, this server assumes the caller may have
been steered by something it read on a page.

| Flag | Without it | With it |
| --- | --- | --- |
| `sel=allow` | a caller-supplied `selector` is refused (`selector_not_allowed`); the field must be auto-detected | the caller may name the field, including inside open shadow roots |
| `kind=text` | the secret may only land in a `type="password"` input (`kind_not_allowed` otherwise) | it may land in an ordinary text box, which is where an SSN actually lives |

Grants are exact strings: `sel=ALLOW` and `kind=TEXT` are **not** grants.
Unknown flags parse and are ignored, so a typo does not brick the entry — but it
does not grant anything either. A comment with flags and no origin has no
binding at all and is refused with `no_origin_binding`.

Without `sel=allow`, auto-detection is deliberately strict: **one candidate field
or refuse.** There is no naming heuristic and no focus tiebreak, unlike the OTP
path — an SSN announces nothing about itself, does not expire in thirty seconds,
and page script can focus whatever it likes. A real identity form has a dozen
text boxes and will therefore refuse with `ambiguous_secret_field`. That is what
`sel=allow` is for.

### Formats

Real forms want the same nine digits five different ways. Shaping happens inside
the server, after the vault read, so the caller never handles the value:

| `format` | Sends | Field shape |
| --- | --- | --- |
| `raw` (default) | the stored value verbatim | generated passwords |
| `dashed` | `123-45-6789` | a single box that wants the dashes typed |
| `last4` | `6789` | a "last four digits" confirmation box |
| `first3` | `123` | a segmented input split across three boxes |
| `mid2` | `45` | a segmented input split across three boxes |

Every format except `raw` **asserts exactly nine digits and refuses rather than
sending** (`format_mismatch`). Without that assertion, `last4` on a four-digit
stored value returns the whole value.

### Checking what you stored

```sh
security find-generic-password -s 'apinj:ssn-full'   # attributes only, no secret
```

The comment appears as
`"icmt"<blob>="https://forms.example.com sel=allow kind=text"`. If it shows
`<NULL>`, the entry has no binding and will be refused.

### One secret, several sites

The origin binding is per entry, so a value needed on several different sites
needs one entry per bound origin, each holding the same secret:

```sh
for host in forms.example.com records.example.net verify.example.org; do
  security add-generic-password -s "apinj:ssn-${host%%.*}" -a "$USER" \
    -j "https://$host sel=allow kind=text" -w
done
```

That is deliberate. A single entry bound to nothing, or bound to a wildcard,
would mean the gate compares the tab against a value that matches everything —
which is no binding at all.

## Agent passkeys (`apinj-passkey:<name>`)

`passkey_register` writes these for you; you never create them by hand. Each is
one generic-password item: service `apinj-passkey:<name>`, account = the
WebAuthn rpId, comment = the bound origin, password = a JSON record holding the
PKCS#8 private key, credential id, user handle and sign count. To see which
exist without decrypting anything:

```sh
security dump-keychain | grep '"apinj-passkey:'
```

To remove one (the site keeps its public key; delete the passkey there too):

```sh
security delete-generic-password -s 'apinj-passkey:<name>'
```
