---
name: bitwarden-vault
description: Read, inject, store and update credentials in the user's Bitwarden vault through the local bw-touch Touch ID bridge on macOS. Use whenever a task needs or produces an API key, token, password, username, secure note, card or identity detail, custom field, or TOTP secret or code — retrieving one, passing one to a program, answering a one-time-code prompt (SSH, VPN, CLI logins), saving a new credential, moving an authenticator account into Bitwarden, or when the user asks to search, read or edit the vault. Use it before asking the user to paste or type any credential.
---

# Bitwarden Vault

Use `scripts/bw_vault.py` from this skill directory. It is built so that secret values reach exactly one destination — a child process, the user on explicit request, or the vault — and never command-line arguments, the transcript, or files.

The helper needs [`bw-touch`](https://github.com/metrovoc/bw-touch) on `PATH` or in `~/.local/bin`, set up with `bw-touch setup <email>`. If it is missing or reports no stored credential, point the user to the repository's install steps; setup asks for the master password in their own terminal, so do not run it for them.

## Find an item

1. Search narrowly with a user-supplied name, service, account, or URL:

   ```bash
   python3 scripts/bw_vault.py search "OpenAI"
   python3 scripts/bw_vault.py search --url "https://api.openai.com"
   ```

   Search syncs first and prints only IDs and distinguishing metadata. Pass URLs without credentials, query strings, or fragments. Never list the whole vault or print raw `bw list items` output.

2. Pick an exact item ID: an exact name plus matching username or URI host. If several candidates remain and the user's intent does not settle it, show their metadata and ask; never guess a credential.

3. List the item's fields without values when the selector is unclear:

   ```bash
   python3 scripts/bw_vault.py inspect ITEM_ID
   ```

   Common selectors: `notes`, `login.username`, `login.password`, `login.uris[0].uri`, `login.totp` (the stored secret), `totp` (the current code, computed locally so it works without Bitwarden Premium), and `field:Exact name`. Any selector `inspect` lists with `set: true` works.

`inspect`, `read` and `run` sync before reading (Bitwarden syncs while locked, so this needs no Touch ID), which picks up a change the user just made in another Bitwarden client. That sync trusts the Mac's clock to tell whether anything changed; if the user says they changed something that still reads the old way, rerun with `--fresh`, which downloads the whole vault. If the sync fails for a network or server reason they fall back to the local copy and say so on stderr, and any other failure, such as a declined Touch ID prompt, ends the command; do not tell the user a value is missing or empty until a sync has succeeded, because a stale "missing" sends them to redo work they already did.

## Use a value

- If the user explicitly asked to see or copy a value, reveal only that field:

  ```bash
  python3 scripts/bw_vault.py read --reveal ITEM_ID SELECTOR
  ```

- If a program needs it, inject it into only that child process, without revealing it first:

  ```bash
  python3 scripts/bw_vault.py run --env API_TOKEN ITEM_ID SELECTOR -- command arg
  python3 scripts/bw_vault.py run --stdin ITEM_ID SELECTOR -- command arg
  ```

  `run` executes the command directly, without a shell. Use an environment variable the program natively reads, or its password-from-stdin mode.

- If a program reads a one-time code from stdin, send it the `totp` selector with `run --stdin`.
- If SSH asks for a one-time code (keyboard-interactive), let `scripts/totp-askpass` answer it. It replies only when the prompt comes from `BW_ASKPASS_HOST` and plainly asks for a one-time code (verification code, one-time password, authenticator code and the like), so a ProxyJump bastion or a password, passphrase, PIN or ambiguous prompt never gets the code. The host check relies on the `(user@host)` prefix that OpenSSH 8.5 and later add to these prompts themselves; the askpass checks that it was started by such an ssh — `/usr/bin/ssh`, or another OpenSSH whose exact path is in `BW_ASKPASS_SSH` — and answers nothing for older OpenSSH or other programs, where the prompt text comes from the server and proves nothing about where the code goes. The prefix names the host but not the port, so do not use it either when a ProxyJump or ProxyCommand hop has the same host name or `HostKeyAlias` as the destination:

  ```bash
  SSH_ASKPASS=/absolute/path/to/this/skill/scripts/totp-askpass SSH_ASKPASS_REQUIRE=force \
    BW_ASKPASS_ITEM=ITEM_ID BW_ASKPASS_HOST=host \
    ssh -M -N -f -o ControlPath='~/.ssh/cm-%C' -o ControlPersist=12h -o ServerAliveInterval=30 \
    -o NumberOfPasswordPrompts=1 -o PasswordAuthentication=no -o StrictHostKeyChecking=yes user@host < /dev/null
  ssh -o ControlPath='~/.ssh/cm-%C' -o BatchMode=yes user@host hostname   # reuses it, no new code
  ```

  `SSH_ASKPASS_REQUIRE=force` sends every ssh prompt to the askpass, which answers only the code prompt, so the host key must already be in `known_hosts` (`StrictHostKeyChecking=yes` makes sure an unverified server never gets the code) and the private key usable without a passphrase prompt (unencrypted or in the agent); otherwise the connection fails before the code is asked for, which is not a rejected code. Run `ssh -O check` with the same `ControlPath` and destination first: if a master is already running, use it and leave it open, because it belongs to other work. Every later command reuses the authenticated connection with the same `ControlPath` and needs no new code; a `Host` block in `~/.ssh/config` with `ControlMaster auto`, `ControlPath` and `ControlPersist` saves repeating the options. Check it with `ssh -O check`, and rerun the first command when it has dropped. When the task that opened it is finished, close a master you started with `ssh -O exit` and the same `ControlPath` and destination, so no authenticated connection outlives the work. Servers usually reject a code already used and limit attempts, and the askpass gives the same code until the period ends, so it answers only the first code prompt of each ssh run (ssh still sends an empty reply to any later prompt, which a strict server may count as a failure); `NumberOfPasswordPrompts=1` and `PasswordAuthentication=no` keep ssh from spending attempts on it. After a rejected code, wait for the next code period (30 seconds unless the item's `otpauth` URI sets another `period`) before running the command again, and stop after two failures to look at the cause.

## Store or update a value

When the user asks to save, move or update a credential, write it with the helper. Its writes sync first, send the item to Bitwarden on standard input, check the saved result, and never overwrite a different existing value unless you pass `--replace`.

```bash
python3 scripts/bw_vault.py create --name "Service (host)" --username alice --uri "https://host.example"
python3 scripts/bw_vault.py create --type note --name "Recovery codes for Service"
python3 scripts/bw_vault.py set ITEM_ID SELECTOR --stdin                  # value piped in
python3 scripts/bw_vault.py set ITEM_ID SELECTOR --clipboard              # value the user copied
python3 scripts/bw_vault.py set ITEM_ID SELECTOR --from SRC_ID:SELECTOR   # copy from another item
python3 scripts/bw_vault.py set ITEM_ID login.username --text alice       # non-secret metadata only
```

`create` takes metadata only and refuses a second active (not archived or deleted) item with the same exact name; set secrets afterwards with `set`. `set` writes `name`, `notes`, `login.username`, `login.password`, `login.totp`, `login.uris[N].uri` (N equal to the current count appends), `field:NAME` (created when absent; add `--hidden` for secrets), and the value fields of card and identity items (`card.number`, `identity.email` and the like). Other parts of an item, such as SSH keys, folders and IDs, are not writable through it. `--text` is limited to name, username and URIs because anything on the command line lands in shell history and process listings. A URI that carries a secret, such as a password before the host or a token in the query, is not metadata: create the item without it and set `login.uris[N].uri` with `--stdin` or `--clipboard`.

Get the value into stdin from where it already is, so it never passes through your messages or a command line:

- The user copied it: `set ITEM_ID SELECTOR --clipboard`. The helper reads the clipboard once, saves exactly that, and clears the clipboard only after a successful save and only if nothing was copied since, so a failed write or a newer copy is not lost (the check runs just before clearing, so it is best effort). The JSON result's `clipboard` field says whether it was cleared; `not cleared` means the value was saved and only the cleanup failed, so do not repeat the write.
- A program prints it: pipe that program's output straight into `set --stdin`.
- Another item holds it: `--from SRC_ID:SELECTOR`.
- It is only on screen (for example a secret a server just displayed in a terminal): first look for a private path, such as rerunning or redirecting the program so its output pipes into `set --stdin`, or copying the selection to the clipboard with a tool that does not show it to you, then `--clipboard`. Ask the user to copy it only when no such path exists. Never retype a secret into a command: the command text is in the transcript and the shell's history.

`set … login.totp` accepts a base32 secret, an `otpauth://totp/…` URI, or a Google Authenticator export link (`otpauth-migration://…`; add `--account NAME` when the export holds several accounts, and `--keep-clipboard` on every import from it but the last, so the last one clears the clipboard) and refuses anything that is not a working TOTP. To export from Google Authenticator: menu → Transfer accounts → Export accounts → select only the accounts to move → a QR code appears. The QR code holds reusable secrets, so read it without saving an image: point another device's camera or QR scanner at it and copy the `otpauth-migration://` link it shows (Apple's Universal Clipboard or a similar handoff brings it to the Mac's clipboard). If an image was saved anyway, delete it after the import, including from Recently Deleted, before a photo service uploads it. The accounts stay in the app if the user keeps them when asked.

A login item holds one TOTP. When one account has two independent one-time codes — say a web portal and SSH logins — keep each in its own item and name them so the difference is plain, e.g. `example.org` and `Example SSH (login.example.org)`.

Bitwarden's CLI drops a login's own "autofill on page load" choice when it saves an edit (CLI 2026.3), so `set` refuses to edit a login that has one, or whose setting it cannot read from the CLI's local cache. Tell the user, and pass `--reset-autofill` only if they accept resetting it to the vault default (they can set it again in their Bitwarden client).

Deleting, moving to folders, sharing with organizations and attachments are not part of the helper. Do them only on an explicit request, with an exact target, through the user's Bitwarden client.

## Freshness and authorization

- Go through `bw-touch` (via the helper), never raw `bw`, a master-password prompt, or `BW_SESSION`. It uses the Bitwarden CLI's default profile, so the helper refuses to run while `BITWARDENCLI_APPDATA_DIR` names another. Touch ID is the authorization boundary; do not ask the user to paste the master password.
- A sandbox may block the GUI authorization agent or Bitwarden's local data lock. Retry the same helper command outside the sandbox before diagnosing `bw-touch` or the vault.
- Stop after a declined, cancelled, or timed-out Touch ID prompt; an unanswered prompt gives up after 60 seconds. Do not loop authorization attempts.
- A Touch ID approval opens the vault for 15 idle minutes. An item read by exact ID in that window (`inspect`, `read`, or `run`) stays readable by that ID for 24 hours without another prompt; searches, writes and other items need an open window.
- For long or unattended work, resolve every item the task needs while the user is present, keep the exact IDs, and later use `read` or `run` by ID instead of searching again; they still sync first, so a rotated password is picked up.
- Use `python3 scripts/bw_vault.py lock` only when the user asks for immediate locking; it also ends every 24-hour lease.

## Secret boundaries

- Scope every search, read and write to the active request. Do not explore unrelated vault entries.
- Treat passwords, API keys, tokens, TOTP secrets and codes, hidden fields, card details, private keys, recovery codes and secure-note contents as secrets. Reveal one only when explicitly requested; otherwise report that it was retrieved, used or stored, by item name and selector, without echoing it.
- Keep secrets out of command text, argv, files, shell history, global environment variables, logs, verbose HTTP traces, and your messages. Do not wrap injected commands in `sh -c`, `env`, `printenv` or tracing. To compare two secrets, compare hashes inside one command.
