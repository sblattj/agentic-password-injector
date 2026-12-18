# Linux secret store (WSL 2, headless Linux)

On macOS the injector keeps logins, named secrets, TOTP seeds, sibling hosts,
code-only entries, Bitwarden master passwords and agent passkeys in the
Keychain, through `security`. Nothing about that changes.

Everywhere else there is no `security`, so the same entries live in a
**secret store** (`src/vault/store.ts`). Every tool reads and writes it in the
same shapes the Keychain uses (service `apinj:<name>`, account, comment with
the bound origin and flags), so `login`, `fill_credential`, `fill_secret`,
`fill_totp`, `list_credentials` and the passkey tools work the same way.

## Which store answers

| Condition | Store |
|---|---|
| `APINJ_SECRET_STORE=keychain\|file\|libsecret` | that one, on any platform (any other value is an error) |
| macOS | Keychain (`security`), as always |
| the store file exists | encrypted file |
| an **unlocked** Secret Service default collection is already running | libsecret |
| otherwise | encrypted file |

The choice is sticky: once a store file exists it keeps winning, so a keyring
that starts later does not hide your entries. `apinj-secret-store backend`
prints the store in use and the reason.

### Why the encrypted file is the WSL default

WSL 2 Ubuntu runs with no desktop session, and the Secret Service does not
work there out of the box:

- `gnome-keyring` is D-Bus activated on first use, but headless it has no
  default collection (`Object does not exist at path
  /org/freedesktop/secrets/collection/login`), and unlocking it needs a
  prompt that has no display to open on.
- `secret-tool` cannot tell "no such entry" from "no keyring": `search`
  exits 0 with no output and `lookup` exits 1 in both cases. A locked or
  missing keyring would read as "you have no such credential", which this
  project never allows (faults never masquerade as misses).
- `secret-tool search` prints the secret, so it cannot be used for an
  attribute-only lookup.

So libsecret is used only when it is already up and unlocked. The check is
read-only over `busctl --user`: `NameHasOwner org.freedesktop.secrets`
(which never starts a daemon), then the `Locked` property of
`/org/freedesktop/secrets/aliases/default`. Attribute reads go through
`busctl` (`SearchItems`, then the item's `Attributes` and `Label`), so no
secret crosses for a lookup. The secret is read with `secret-tool lookup`
only inside `getSecret()`, after the origin gate. Writes use
`secret-tool store` with the secret on stdin, never argv.

## Setting up the encrypted file store

1. Pick a passphrase and give it to the server one of two ways:
   - `APINJ_STORE_PASSPHRASE` in the server's environment, or
   - a file at `~/.config/agentic-password-injector/passphrase` (or
     `APINJ_STORE_PASSPHRASE_FILE`). The file must be private: the server
     refuses it when group or other can read it.

   ```sh
   mkdir -p ~/.config/agentic-password-injector
   (umask 077; read -rs P && printf '%s\n' "$P" > ~/.config/agentic-password-injector/passphrase)
   ```

2. Create the store:

   ```sh
   bunx apinj-secret-store init        # or: bun run secret-store init
   ```

3. Add entries. The secret is read from stdin (hidden on a terminal), never
   from argv. The service, account and comment are the ones
   [docs/keychain-setup.md](keychain-setup.md) gives for `security`:

   ```sh
   bunx apinj-secret-store add -s apinj:example -a alice@example.com -j https://login.example.com
   bunx apinj-secret-store add -s apinj-totp:example -a alice@example.com -j https://login.example.com
   bunx apinj-secret-store list
   ```

   `-U` replaces an entry with the same service and account; without it a
   duplicate is refused. `delete -s SERVICE [-a ACCOUNT]` removes one.

`save_credential` asks for the password in a macOS dialog, so off macOS add
logins and named secrets with `apinj-secret-store add` instead. `save_totp`
(it reads the seed from the enrolment page) and `passkey_register` write to
the store with no dialog and work as on macOS.

## The file format

`~/.local/share/agentic-password-injector/secrets.json` (or
`APINJ_SECRET_STORE_FILE`), mode 0600 in a 0700 directory, written by
temp-file-and-rename under a lock file.

- Service, account and comment are stored in plaintext, as Keychain
  attributes are. A lookup or `list_credentials` reads them without the
  passphrase.
- Each secret is sealed on its own with AES-256-GCM under a key scrypt
  derives from the passphrase (N=2^15, r=8, p=1, random salt per store). The
  service, account and comment are the authenticated data, so a ciphertext
  moved to another entry, or an entry whose origin was edited, fails its
  integrity check instead of decrypting.
- A check value catches a wrong passphrase: that is a `vault_locked` fault,
  never a miss, and nothing is written.

## Using libsecret instead

If a Secret Service is already unlocked in your session (a desktop login, or
your own `gnome-keyring-daemon --unlock` in a `dbus-run-session`), and no
store file exists, it is picked automatically. It needs `busctl` (systemd)
and `secret-tool` (`libsecret-tools`). Items carry the attributes
`apinj_service` and `apinj_account`, labelled `apinj <comment>`. Delete
removes every item that matches the service (and account, when given).

## Environment variables

| Variable | Meaning |
|---|---|
| `APINJ_SECRET_STORE` | `keychain`, `file` or `libsecret`: force a backend |
| `APINJ_SECRET_STORE_FILE` | path of the encrypted file store |
| `APINJ_STORE_PASSPHRASE` | the file store passphrase |
| `APINJ_STORE_PASSPHRASE_FILE` | a private file holding it (default `~/.config/agentic-password-injector/passphrase`) |

## Other things that stay macOS only

- Browser saved-password stores (Helium, Vivaldi, Arc) are read from
  `~/Library` with a Keychain key; off macOS they are simply misses.
- The consent dialog (`APINJ_CONFIRM=1`) is `osascript`; off macOS it cannot
  appear, so every fill is denied with it on. Leave it off there.
- `fill_sms_code` reads the macOS Messages database.
- `list_credentials` still labels these entries `backend: "keychain"`: the
  label names the entry kind, not the store behind it.
