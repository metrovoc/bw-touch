"""Tests for skills/bitwarden-vault/scripts/bw_vault.py against a fake bw-touch that keeps a vault in a JSON file."""

import base64
from urllib.parse import unquote
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "skills" / "bitwarden-vault" / "scripts" / "bw_vault.py"
sys.path.insert(0, str(HELPER.parent))
import bw_vault  # noqa: E402

FAKE_BW = textwrap.dedent(
    """\
    #!/usr/bin/env python3
    import base64, json, os, sys, uuid
    path = os.environ["FAKE_VAULT"]
    vault = json.load(open(path))
    args = sys.argv[1:]
    with open(path + ".log", "a") as log:
        log.write(json.dumps(args) + "\\n")
    def save():
        json.dump(vault, open(path, "w"))
    if args in (["sync"], ["sync", "--force"]):
        if os.environ.get("FAKE_SYNC_ERROR"):
            sys.exit(os.environ["FAKE_SYNC_ERROR"])
        print("Syncing complete.")
    elif args[:2] == ["list", "items"]:
        query = args[3].lower() if len(args) > 3 else ""
        print(json.dumps([i for i in vault if query in i["name"].lower()]))
    elif args[:2] == ["get", "item"]:
        match = [i for i in vault if i["id"] == args[2]]
        if not match:
            sys.exit("Not found.")
        print(json.dumps(match[0]))
    elif args[:2] == ["create", "item"] and len(args) == 2:
        item = json.loads(base64.b64decode(sys.stdin.read()))
        item["id"] = str(uuid.uuid4())
        item["revisionDate"] = "2026-01-01T00:00:00.123Z"
        vault.append(item); save(); print(json.dumps(item))
    elif args[:2] == ["edit", "item"] and len(args) == 3:
        item = json.loads(base64.b64decode(sys.stdin.read()))
        vault[:] = [item if i["id"] == args[2] else i for i in vault]; save(); print(json.dumps(item))
    else:
        sys.exit("unexpected arguments: " + " ".join(args))
    """
)

@unittest.skipUnless(sys.platform == "darwin", "needs the macOS pasteboard")
class RealPasteboardTests(unittest.TestCase):
    """Runs the real JXA scripts against a private named pasteboard, never the user's clipboard."""

    def setUp(self):
        self.name = "bw-vault-test-" + os.urandom(4).hex()
        os.environ["BW_VAULT_PASTEBOARD"] = self.name

    def tearDown(self):
        os.environ.pop("BW_VAULT_PASTEBOARD", None)
        bw_vault.osascript('ObjC.import("AppKit"); $.NSPasteboard.pasteboardWithName("%s").releaseGlobally' % self.name)

    def put(self, text):
        bw_vault.osascript(
            'ObjC.import("AppKit"); function run(argv) { const b = $.NSPasteboard.pasteboardWithName(argv[0]);'
            ' b.clearContents; b.setStringForType($(argv[1]), $.NSPasteboardTypeString); return ""; }',
            self.name, text)

    def test_read_then_clear(self):
        self.put("value\n")
        count, text = bw_vault.read_clipboard()
        self.assertEqual(text, "value\n")
        self.assertEqual(bw_vault.clear_clipboard_if(count), "cleared")
        with self.assertRaisesRegex(bw_vault.VaultError, "no text"):
            bw_vault.read_clipboard()

    def test_newer_copy_is_kept(self):
        self.put("old")
        count, _ = bw_vault.read_clipboard()
        self.put("new")
        self.assertTrue(bw_vault.clear_clipboard_if(count).startswith("kept"))
        self.assertEqual(bw_vault.read_clipboard()[1], "new")


# Stands in for the JXA pasteboard scripts: a JSON file holds the text and the pasteboard change count.
FAKE_OSASCRIPT = textwrap.dedent(
    """\
    #!/usr/bin/env python3
    import json, sys
    path = "CLIPBOARD"
    board = json.load(open(path))
    script = sys.argv[4]
    if "stringForType" in script:
        print(json.dumps({"count": board["count"], "text": board["text"]}))
    elif board.get("fail_clear"):
        sys.exit("execution error: pasteboard unavailable")
    elif board["count"] != int(sys.argv[5]):
        print("kept: something was copied after it was read")
    else:
        board.update(text=None, count=board["count"] + 1)
        json.dump(board, open(path, "w"))
        print("cleared")
    """
)

LOGIN_ID = "11111111-1111-1111-1111-111111111111"
NOTE_ID = "22222222-2222-2222-2222-222222222222"
SECRET = base64.b32encode(b"12345678901234567890").decode()


def seed(value):
    """The key bytes a stored TOTP value generates codes from."""
    return bw_vault.totp_parameters(value)[0]


seed_of = seed


def migration_link(accounts):
    """Build a Google Authenticator export link from (secret bytes, name, issuer, algorithm, digits) tuples."""

    def varint(value):
        out = bytearray()
        while True:
            byte = value & 0x7F
            value >>= 7
            out.append(byte | (0x80 if value else 0))
            if not value:
                return bytes(out)

    def field(number, value):
        if isinstance(value, int):
            return varint(number << 3) + varint(value)
        return varint(number << 3 | 2) + varint(len(value)) + value

    payload = b""
    for secret, name, issuer, algorithm, digits in accounts:
        entry = field(1, secret) + field(2, name.encode()) + field(3, issuer.encode())
        entry += field(4, algorithm) + field(5, digits) + field(6, 2)
        payload += field(1, entry)
    return "otpauth-migration://offline?data=" + base64.b64encode(payload).decode()


class TotpTests(unittest.TestCase):
    def test_rfc6238_vectors(self):
        self.assertEqual(bw_vault.totp_code(SECRET, now=59), "287082")
        self.assertEqual(bw_vault.totp_code(SECRET, now=1111111109), "081804")
        uri = f"otpauth://totp/x?secret={SECRET}&digits=8"
        self.assertEqual(bw_vault.totp_code(uri, now=59), "94287082")

    def test_normalize_plain_secret(self):
        spaced = " ".join(SECRET[i : i + 4] for i in range(0, len(SECRET), 4)).lower()
        self.assertEqual(bw_vault.normalize_totp(spaced, None), SECRET.rstrip("="))

    def test_normalize_migration_single_account(self):
        link = migration_link([(b"12345678901234567890", "alice", "Example", 1, 1)])
        value = bw_vault.normalize_totp(link, None)
        self.assertEqual(seed(value), b"12345678901234567890")
        self.assertTrue(value.startswith("otpauth://totp/Example%3Aalice?"))

    def test_normalize_migration_keeps_non_default_parameters(self):
        link = migration_link([(b"12345678901234567890", "alice", "Example", 2, 2)])
        value = bw_vault.normalize_totp(link, None)
        self.assertIn("algorithm=SHA256", value)
        self.assertIn("digits=8", value)
        self.assertTrue(value.startswith("otpauth://totp/Example%3Aalice?"))

    def test_normalize_migration_requires_account_choice(self):
        link = migration_link(
            [(b"12345678901234567890", "alice", "One", 1, 1), (b"abcdefghijabcdefghij", "bob", "Two", 1, 1)]
        )
        with self.assertRaisesRegex(bw_vault.VaultError, '"One:alice", "Two:bob"'):
            bw_vault.normalize_totp(link, None)
        self.assertEqual(seed(bw_vault.normalize_totp(link, "Two")), b"abcdefghijabcdefghij")

    def test_existing_unusual_digit_counts_still_read(self):
        self.assertEqual(len(bw_vault.totp_code("otpauth://totp/x?secret=" + SECRET + "&digits=5", 59)), 5)
        with self.assertRaises(bw_vault.VaultError):
            bw_vault.normalize_totp("otpauth://totp/x?secret=" + SECRET + "&digits=5", None)

    def test_malformed_links_are_not_quoted(self):
        for value in ("otpauth://[secretpart/x", "otpauth-migration://[secretpart?data=x"):
            with self.assertRaises(bw_vault.VaultError) as caught:
                bw_vault.normalize_totp(value, None)
            self.assertNotIn("secretpart", str(caught.exception))

    def test_malformed_export_fields_are_rejected(self):
        # The account's name field (2) arrives as a varint instead of a string.
        inner = b"\x0a\x14" + b"12345678901234567890" + b"\x10\x05"
        bad = b"\x0a" + bytes([len(inner)]) + inner
        bad_link = "otpauth-migration://offline?data=" + base64.b64encode(bad).decode()
        with self.assertRaisesRegex(bw_vault.VaultError, "malformed"):
            bw_vault.normalize_totp(bad_link, None)

    def test_repeated_uri_parameters_are_refused(self):
        with self.assertRaisesRegex(bw_vault.VaultError, "repeats"):
            bw_vault.normalize_totp(f"otpauth://totp/x?secret={SECRET}&secret=JBSWY3DPEHPK3PXP", None)
        with self.assertRaisesRegex(bw_vault.VaultError, "repeats"):
            bw_vault.normalize_totp(f"otpauth://totp/x?secret={SECRET}&period=60&PERIOD=", None)
        self.assertEqual(bw_vault.normalize_totp(f"otpauth://totp/A%3Ab?SECRET={SECRET.lower()}&image=x", None),
                         f"otpauth://totp/A%3Ab?secret={SECRET.rstrip('=')}&algorithm=SHA1&digits=6&period=30")

    def test_multi_part_export_needs_an_account(self):
        link = migration_link([(b"12345678901234567890", "alice", "Example", 1, 1)])
        data = base64.b64decode(unquote(link.split("data=")[1])) + b"\x18\x02"  # batch_size = 2
        part = "otpauth-migration://offline?data=" + base64.b64encode(data).decode()
        with self.assertRaisesRegex(bw_vault.VaultError, "one of 2"):
            bw_vault.normalize_totp(part, None)
        self.assertEqual(seed(bw_vault.normalize_totp(part, "alice")), b"12345678901234567890")

    def test_unknown_parameters_block_imports_not_reads(self):
        with self.assertRaises(bw_vault.VaultError) as caught:
            bw_vault.normalize_totp("otpauth://totp/x?" + SECRET, None)
        self.assertNotIn(SECRET.rstrip("="), str(caught.exception))
        uri = f"otpauth://totp/x?secret={SECRET}&icon=y"
        with self.assertRaises(bw_vault.VaultError):
            bw_vault.normalize_totp(uri, None)
        self.assertEqual(len(bw_vault.totp_code(uri)), 6)
        self.assertEqual(len(bw_vault.totp_code(f"otpauth://totp/x?secret={SECRET}&issuer=a&issuer=b")), 6)

    def test_export_entry_without_type_is_refused(self):
        inner = b"\x0a\x14" + b"12345678901234567890" + b"\x12\x05alice"
        link = "otpauth-migration://offline?data=" + base64.b64encode(b"\x0a" + bytes([len(inner)]) + inner).decode()
        with self.assertRaisesRegex(bw_vault.VaultError, "standard TOTP"):
            bw_vault.normalize_totp(link, None)

    def test_overlong_varint_is_refused(self):
        link = "otpauth-migration://offline?data=" + base64.b64encode(b"\x0a" + b"\xff" * 64).decode()
        with self.assertRaisesRegex(bw_vault.VaultError, "malformed"):
            bw_vault.normalize_totp(link, None)

    def test_export_payload_must_be_single_and_clean(self):
        link = migration_link([(b"12345678901234567890", "alice", "Example", 1, 1)])
        for bad in (link + "&data=AAAA", link + "%21"):
            with self.assertRaises(bw_vault.VaultError):
                bw_vault.normalize_totp(bad, None)

    def test_issuer_qualified_name_is_not_prefixed_twice(self):
        link = migration_link([(b"12345678901234567890", "Example:alice", "Example", 2, 1)])
        self.assertTrue(bw_vault.normalize_totp(link, None).startswith("otpauth://totp/Example%3Aalice?"))

    def test_account_needs_an_export_link(self):
        with self.assertRaisesRegex(bw_vault.VaultError, "export link"):
            bw_vault.normalize_totp("otpauth://totp/Other:bob?secret=" + SECRET, "alice")

    def test_normalize_rejects_invalid(self):
        with self.assertRaises(bw_vault.VaultError):
            bw_vault.normalize_totp("not base32!", None)
        with self.assertRaises(bw_vault.VaultError):
            bw_vault.normalize_totp("otpauth://hotp/x?secret=" + SECRET, None)


class ValidationTests(unittest.TestCase):
    def test_uri_without_secret_is_rejected(self):
        with self.assertRaisesRegex(bw_vault.VaultError, "empty"):
            bw_vault.normalize_totp("otpauth://totp/example", None)

    def test_unsupported_parameters_are_rejected(self):
        for query in ("digits=4", "period=0", "algorithm=MD5", "digits=x"):
            with self.assertRaises(bw_vault.VaultError):
                bw_vault.normalize_totp(f"otpauth://totp/x?secret={SECRET}&{query}", None)

    def test_export_link_keeps_literal_plus(self):
        for seed in (bytes(range(256))[i : i + 20] for i in range(0, 236, 4)):
            link = migration_link([(seed, "alice", "Example", 1, 1)])
            if "+" in link:
                self.assertEqual(seed_of(bw_vault.normalize_totp(link, None)), seed)
                return
        self.fail("no fixture produced a '+' in the payload")

    def test_truncated_export_is_rejected(self):
        link = migration_link([(b"12345678901234567890", "alice", "Example", 1, 1)])
        data = base64.b64decode(link.split("data=")[1])[:-12]
        with self.assertRaisesRegex(bw_vault.VaultError, "truncated"):
            bw_vault.normalize_totp("otpauth-migration://offline?data=" + base64.b64encode(data).decode(), None)


# Stands in for ssh: answers -V like OpenSSH and runs $ASKPASS with the prompt as its child, FAKE_SSH_RUNS times.
FAKE_SSH = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "-V") == 0) { fprintf(stderr, "%s\n", getenv("FAKE_SSH_VERSION")); return 0; }
    int runs = getenv("FAKE_SSH_RUNS") ? atoi(getenv("FAKE_SSH_RUNS")) : 1, status = 0;
    for (int i = 0; i < runs; i++) {
        pid_t child = fork();
        if (child == 0) { execl(getenv("ASKPASS"), "totp-askpass", argv[1], (char *)NULL); _exit(127); }
        waitpid(child, &status, 0);
        printf("status %d\n", WEXITSTATUS(status));
        fflush(stdout);
    }
    return 0;
}
"""


@unittest.skipUnless(shutil.which("cc"), "needs a C compiler for the stand-in ssh")
class AskpassTests(unittest.TestCase):
    ASKPASS = HELPER.parent / "totp-askpass"

    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        source = Path(cls.directory.name) / "ssh.c"
        source.write_text(FAKE_SSH)
        cls.ssh = Path(cls.directory.name) / "ssh"
        subprocess.run(["cc", "-o", str(cls.ssh), str(source)], check=True)
        # Trusted the usual way, through a link such as Homebrew's bin/ssh.
        cls.link = Path(cls.directory.name) / "trusted-ssh"
        cls.link.symlink_to(cls.ssh)

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def run_ssh(self, prompt, host="login.example", item="", version="OpenSSH_10.0p1", runs=1, home=None, ssh=None):
        environment = dict(os.environ, BW_ASKPASS_ITEM=item, BW_ASKPASS_HOST=host, ASKPASS=str(self.ASKPASS),
                           BW_ASKPASS_SSH=str(self.link),
                           FAKE_SSH_VERSION=version, FAKE_SSH_RUNS=str(runs), HOME=home or self.directory.name)
        return subprocess.run([str(ssh or self.ssh), prompt], capture_output=True, text=True, env=environment)

    def answers(self, prompt, host="login.example", **options):
        # An accepted prompt reaches the item check, which fails here because BW_ASKPASS_ITEM is empty.
        return "set BW_ASKPASS_ITEM" in self.run_ssh(prompt, host, **options).stderr

    def test_only_a_current_openssh_parent_gets_a_code(self):
        prompt = "(alice@login.example) Verification code: "
        self.assertTrue(self.answers(prompt))
        self.assertFalse(self.answers(prompt, version="OpenSSH_8.4p1"))
        self.assertTrue(self.answers(prompt, version="OpenSSH_8.5p1"))
        self.assertFalse(self.answers(prompt, version="Dropbear 2022"))
        other = Path(self.directory.name) / "notssh"
        shutil.copy(self.ssh, other)
        self.assertFalse(self.answers(prompt, ssh=other))
        untrusted = Path(self.directory.name) / "elsewhere" / "ssh"
        untrusted.parent.mkdir(exist_ok=True)
        shutil.copy(self.ssh, untrusted)
        self.assertFalse(self.answers(prompt, ssh=untrusted))
        environment = dict(os.environ, BW_ASKPASS_ITEM="", BW_ASKPASS_HOST="login.example")
        direct = subprocess.run([str(self.ASKPASS), prompt], capture_output=True, text=True, env=environment)
        self.assertNotIn("set BW_ASKPASS_ITEM", direct.stderr)

    def test_second_challenge_in_one_ssh_attempt_is_refused(self):
        with tempfile.TemporaryDirectory() as home:
            # A stub bridge lets the helper start, so the first answer gets as far as its item-ID check.
            stub = Path(home) / "bin" / "bw-touch"
            stub.parent.mkdir()
            stub.write_text("#!/bin/sh\nexit 1\n")
            stub.chmod(0o755)
            environment_path = f"{stub.parent}:/usr/bin:/bin:/usr/sbin:/sbin"
            old_path = os.environ["PATH"]
            os.environ["PATH"] = environment_path
            try:
                result = self.run_ssh("(alice@login.example) Verification code: ", item="not-an-id", runs=2, home=home)
            finally:
                os.environ["PATH"] = old_path
            # The first answer reaches the helper (which rejects the fake ID); the second never does.
            self.assertEqual(result.stderr.count("exact item ID"), 1, result.stderr)
            self.assertEqual(result.stdout.count("status 1"), 2)

    def test_code_prompts_are_answered(self):
        for question in ("Verification code: ", "One-time password (OATH) for `alice':",
                         "Enter your authenticator code: "):
            self.assertTrue(self.answers("(alice@login.example) " + question), question)

    def test_other_prompts_are_refused(self):
        for question in ("Password: ", "PASSWORD for token: ", "Enter token pin: ", "Token serial number: ",
                         "Enter your password followed by your one-time code: ", "Enter your postal code: ", "Code (postal): ", "Code: ", "Enter your code: ", "Verification code for alice or password: ",
                         "Select a two-factor authentication method: ", "Passcode or option (1-3): "):
            self.assertFalse(self.answers("(alice@login.example) " + question), question)
        self.assertFalse(self.answers("alice@code.example's password: ", host="code.example"))

    def test_only_the_bound_host_gets_a_code(self):
        self.assertFalse(self.answers("(alice@bastion.example) Verification code: "))
        self.assertFalse(self.answers("(alice@bastion.example) Verification code for x@login.example) : "))
        self.assertTrue(self.answers("(spinoza@login.example) One-time password (OATH) for `spinoza':"))
        self.assertFalse(self.answers("(login.example) Verification code: "))
        self.assertFalse(self.answers("(@login.example) Verification code: "))
        self.assertTrue(self.answers("(alice@example.org@login.example) Verification code: "))
        self.assertFalse(self.answers("(alice@login.example@other.example) Verification code: "))
        self.assertFalse(self.answers("Verification code: "))
        self.assertFalse(self.answers("(alice@login.example) Menu:\n1. Verification code:\n2. Push\nChoice: "))
        environment = dict(os.environ, BW_ASKPASS_ITEM="x")
        environment.pop("BW_ASKPASS_HOST", None)
        result = subprocess.run([str(self.ASKPASS), "(a@h) Verification code: "], capture_output=True, text=True,
                                env=environment)
        self.assertIn("BW_ASKPASS_HOST", result.stderr)


class HelperTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        base = Path(self.directory.name)
        self.vault = base / "vault.json"
        self.vault.write_text(
            json.dumps(
                [
                    {
                        "id": LOGIN_ID,
                        "type": 1,
                        "revisionDate": "2026-01-01T00:00:00.123Z",
                        "name": "Example",
                        "notes": None,
                        "fields": [],
                        "login": {"uris": [{"match": None, "uri": "https://example.com"}], "username": "alice",
                                  "password": "old-password", "totp": None},
                    },
                    {"id": NOTE_ID, "type": 2, "name": "Note", "notes": "text", "fields": [], "secureNote": {"type": 0}},
                ]
            )
        )
        self.fake = base / "bw-touch"
        self.fake.write_text(FAKE_BW)
        self.fake.chmod(0o755)
        self.bin = base / "bin"
        self.bin.mkdir()
        self.cache = base / "Library/Application Support/Bitwarden CLI"
        self.cache.mkdir(parents=True)
        self.cache_choice(None)
        self.clipboard = base / "clipboard.json"
        fake_osascript = self.bin / "osascript"
        fake_osascript.write_text(FAKE_OSASCRIPT.replace("CLIPBOARD", str(self.clipboard)))
        fake_osascript.chmod(0o755)
        # A bw stub keeps the cache lookup away from any portable bw-data folder of a real installation.
        (self.bin / "bw").write_text("#!/bin/sh\nexit 1\n")
        (self.bin / "bw").chmod(0o755)

    def tearDown(self):
        self.directory.cleanup()

    def cache_choice(self, choice, *extra_ids):
        logins = {item_id: {"revisionDate": "2026-01-01T00:00:00.1234567Z", "login": {"autofillOnPageLoad": choice}}
                  for item_id in (LOGIN_ID, *extra_ids)}
        (self.cache / "data.json").write_text(json.dumps(
            {"global_account_activeAccountId": "x", "user_x_ciphers_ciphers": logins,
             "user_y_ciphers_ciphers": {LOGIN_ID: {"revisionDate": "2026-01-01T00:00:00.1234567Z",
                                                   "login": {"autofillOnPageLoad": True}}}}))

    def helper(self, *arguments, stdin="", **extra_environment):
        environment = {key: value for key, value in os.environ.items() if key != "BITWARDENCLI_APPDATA_DIR"}
        environment.update(FAKE_VAULT=str(self.vault), HOME=self.directory.name, **extra_environment)
        environment["PATH"] = f"{self.bin}:{environment['PATH']}"
        return subprocess.run(
            [sys.executable, str(HELPER), "--bw-touch", str(self.fake), *arguments],
            input=stdin, capture_output=True, text=True, env=environment,
        )

    def item(self, item_id):
        return next(i for i in json.loads(self.vault.read_text()) if i["id"] == item_id)

    def calls(self):
        return [json.loads(line) for line in Path(str(self.vault) + ".log").read_text().splitlines()]

    def test_set_from_stdin_never_puts_value_in_argv(self):
        result = self.helper("set", LOGIN_ID, "login.totp", "--stdin", stdin=SECRET + "\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["status"], "set")
        self.assertEqual(self.item(LOGIN_ID)["login"]["totp"], SECRET.rstrip("="))
        self.assertTrue(all(SECRET.rstrip("=") not in " ".join(call) for call in self.calls()))
        self.assertIn(["sync", "--force"], self.calls())

    def test_set_refuses_overwrite_without_replace(self):
        result = self.helper("set", LOGIN_ID, "login.password", "--stdin", stdin="new-password\n")
        self.assertEqual(result.returncode, 1)
        self.assertIn("--replace", result.stderr)
        self.assertEqual(self.item(LOGIN_ID)["login"]["password"], "old-password")
        result = self.helper("set", LOGIN_ID, "login.password", "--stdin", "--replace", stdin="new-password\n")
        self.assertEqual(json.loads(result.stdout)["status"], "replaced")
        self.assertEqual(self.item(LOGIN_ID)["login"]["password"], "new-password")

    def test_set_same_value_is_unchanged(self):
        result = self.helper("set", LOGIN_ID, "login.password", "--stdin", stdin="old-password\n")
        self.assertEqual(json.loads(result.stdout)["status"], "unchanged")
        self.assertFalse(any(call[0] == "edit" for call in self.calls()))

    def test_text_only_for_plain_selectors(self):
        result = self.helper("set", LOGIN_ID, "login.password", "--text", "x")
        self.assertEqual(result.returncode, 1)
        self.assertIn("argv", result.stderr)
        result = self.helper("set", LOGIN_ID, "login.uris[1].uri", "--text", "ssh://host.example")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.item(LOGIN_ID)["login"]["uris"][1]["uri"], "ssh://host.example")

    def test_copy_between_items(self):
        self.helper("set", LOGIN_ID, "login.totp", "--stdin", stdin=SECRET)
        created = json.loads(self.helper("create", "--name", "Copy", "--username", "bob").stdout)
        self.cache_choice(None, created["id"])
        result = self.helper("set", created["id"], "login.totp", "--from", f"{LOGIN_ID}:login.totp")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.item(created["id"])["login"]["totp"], SECRET.rstrip("="))

    def test_custom_field_and_notes(self):
        result = self.helper("set", NOTE_ID, "field:API key", "--stdin", "--hidden", stdin="k-123\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.item(NOTE_ID)["fields"], [{"name": "API key", "value": "k-123", "type": 1, "linkedId": None}])
        result = self.helper("set", NOTE_ID, "notes", "--stdin", "--replace", stdin="line 1\nline 2\n")
        self.assertEqual(self.item(NOTE_ID)["notes"], "line 1\nline 2")

    def test_create_refuses_duplicate_name(self):
        result = self.helper("create", "--name", "Example")
        self.assertEqual(result.returncode, 1)
        self.assertIn(LOGIN_ID, result.stderr)
        result = self.helper("create", "--name", "Example", "--allow-duplicate")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_login_selector_on_note_is_refused(self):
        result = self.helper("set", NOTE_ID, "login.password", "--stdin", stdin="x")
        self.assertEqual(result.returncode, 1)
        self.assertIn("login item", result.stderr)

    def test_id_and_whole_objects_are_not_writable(self):
        for selector in ("id", "login", "type", "revisionDate"):
            result = self.helper("set", LOGIN_ID, selector, "--stdin", "--replace", stdin=NOTE_ID)
            self.assertEqual(result.returncode, 1, selector)
        self.assertEqual(self.item(LOGIN_ID)["name"], "Example")
        # Rejected before any vault call.
        self.assertFalse(Path(str(self.vault) + ".log").exists())

    def test_copy_syncs_before_reading_the_source(self):
        self.helper("set", LOGIN_ID, "login.totp", "--stdin", stdin=SECRET)
        Path(str(self.vault) + ".log").unlink()
        created = json.loads(self.helper("create", "--name", "Copy2").stdout)
        Path(str(self.vault) + ".log").unlink()
        self.helper("set", created["id"], "login.password", "--from", f"{LOGIN_ID}:login.password")
        calls = self.calls()
        self.assertEqual(calls[0], ["sync", "--force"])
        self.assertEqual(calls.count(["sync", "--force"]), 1)

    def test_copying_a_code_into_a_totp_seed_is_refused(self):
        self.helper("set", LOGIN_ID, "login.totp", "--stdin", stdin=SECRET)
        created = json.loads(self.helper("create", "--name", "Copy3").stdout)
        result = self.helper("set", created["id"], "login.totp", "--from", f"{LOGIN_ID}:totp")
        self.assertEqual(result.returncode, 1)
        self.assertIn("login.totp", result.stderr)
        result = self.helper("set", NOTE_ID, "field:Code", "--from", f"{LOGIN_ID}:totp", "--hidden")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(self.item(NOTE_ID)["fields"][0]["value"], r"^\d{6}$")

    def test_rename_from_stdin_does_not_echo_new_name(self):
        result = self.helper("set", LOGIN_ID, "name", "--stdin", "--replace", stdin="secret-name\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("secret-name", result.stdout)
        self.assertEqual(self.item(LOGIN_ID)["name"], "secret-name")
        retry = self.helper("set", LOGIN_ID, "name", "--stdin", "--replace", stdin="secret-name\n")
        self.assertEqual(json.loads(retry.stdout)["status"], "unchanged")
        self.assertNotIn("secret-name", retry.stdout)

    def test_hidden_write_converts_empty_visible_field(self):
        vault = json.loads(self.vault.read_text())
        vault[1]["fields"] = [{"name": "Token", "value": None, "type": 0, "linkedId": None},
                              {"name": "Shown", "value": "x", "type": 0, "linkedId": None}]
        self.vault.write_text(json.dumps(vault))
        result = self.helper("set", NOTE_ID, "field:Token", "--stdin", "--hidden", stdin="t-1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.item(NOTE_ID)["fields"][0]["type"], 1)
        result = self.helper("set", NOTE_ID, "field:Shown", "--stdin", "--hidden", "--replace", stdin="t-2")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.item(NOTE_ID)["fields"][1]["value"], "x")

    def test_sync_failure_falls_back_only_when_not_an_authorization_failure(self):
        for network_error in ("getaddrinfo ENOTFOUND", "Connection timed out", "Syncing failed: Service Unavailable"):
            result = self.helper("read", "--reveal", LOGIN_ID, "login.username", FAKE_SYNC_ERROR=network_error)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("using the local copy", result.stderr)
        Path(str(self.vault) + ".log").unlink()
        result = self.helper("read", "--reveal", LOGIN_ID, "login.username",
                             FAKE_SYNC_ERROR="Touch ID authorization failed: Abgebrochen durch Benutzer.")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.calls(), [["sync"]])

    def test_checkbox_field_accepts_only_true_or_false(self):
        vault = json.loads(self.vault.read_text())
        vault[1]["fields"] = [{"name": "Enabled", "value": "true", "type": 2, "linkedId": None}]
        self.vault.write_text(json.dumps(vault))
        result = self.helper("set", NOTE_ID, "field:Enabled", "--stdin", "--replace", stdin="ture")
        self.assertEqual(result.returncode, 1)
        self.assertIn("checkbox", result.stderr)
        self.assertFalse(any(call[0] == "edit" for call in self.calls()))

    def board(self, text, count=7):
        self.clipboard.write_text(json.dumps({"text": text, "count": count}))

    def test_clipboard_source_saves_and_clears(self):
        self.board(SECRET + "\n")
        result = self.helper("set", LOGIN_ID, "login.totp", "--clipboard")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["clipboard"], "cleared")
        self.assertIsNone(json.loads(self.clipboard.read_text())["text"])
        self.assertEqual(self.item(LOGIN_ID)["login"]["totp"], SECRET.rstrip("="))

    def test_clipboard_cleanup_failure_still_reports_the_write(self):
        self.clipboard.write_text(json.dumps({"text": SECRET, "count": 7, "fail_clear": True}))
        result = self.helper("set", LOGIN_ID, "login.totp", "--clipboard")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(json.loads(result.stdout)["clipboard"].startswith("not cleared"))
        self.assertEqual(self.item(LOGIN_ID)["login"]["totp"], SECRET.rstrip("="))

    def test_multi_account_export_stays_on_the_clipboard(self):
        link = migration_link([(b"12345678901234567890", "alice", "One", 1, 1),
                               (b"abcdefghijabcdefghij", "bob", "Two", 1, 1)])
        self.board(link)
        result = self.helper("set", LOGIN_ID, "login.totp", "--clipboard", "--account", "bob", "--keep-clipboard")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(json.loads(result.stdout)["clipboard"].startswith("kept"))
        self.assertEqual(json.loads(self.clipboard.read_text())["text"], link)
        result = self.helper("set", NOTE_ID, "field:otp", "--clipboard", "--replace")
        self.assertEqual(json.loads(result.stdout)["clipboard"], "cleared")

    def test_single_account_export_is_cleared_even_when_named(self):
        self.board(migration_link([(b"12345678901234567890", "alice", "One", 1, 1)]))
        result = self.helper("set", LOGIN_ID, "login.totp", "--clipboard", "--account", "alice")
        self.assertEqual(json.loads(result.stdout)["clipboard"], "cleared")

    def test_export_saved_as_a_note_is_cleared(self):
        link = migration_link([(b"12345678901234567890", "alice", "One", 1, 1),
                               (b"abcdefghijabcdefghij", "bob", "Two", 1, 1)])
        self.board(link)
        result = self.helper("set", NOTE_ID, "notes", "--clipboard", "--replace")
        self.assertEqual(json.loads(result.stdout)["clipboard"], "cleared")

    def test_malformed_source_selector_is_refused_before_reading(self):
        result = self.helper("set", LOGIN_ID, "notes", "--from", f"{NOTE_ID}:login..password")
        self.assertEqual(result.returncode, 1)
        self.assertFalse(Path(str(self.vault) + ".log").exists())

    def test_other_cli_profiles_are_refused(self):
        result = self.helper("read", "--reveal", LOGIN_ID, "notes", BITWARDENCLI_APPDATA_DIR="/elsewhere")
        self.assertIn("default Bitwarden CLI profile", result.stderr)

    def test_placeholder_is_never_written(self):
        result = self.helper("set", NOTE_ID, "notes", "--stdin", "--replace", stdin="[error: cannot decrypt]")
        self.assertEqual(result.returncode, 1)
        self.assertFalse(Path(str(self.vault) + ".log").exists())

    def test_clipboard_kept_when_save_fails(self):
        self.board("new-password")
        result = self.helper("set", LOGIN_ID, "login.password", "--clipboard")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(self.clipboard.read_text())["text"], "new-password")

    def test_clipboard_kept_when_copied_again(self):
        self.board(SECRET)
        fake_bw = self.fake.read_text().replace(
            'print("Syncing complete.")',
            'b = json.load(open(os.environ["BOARD"])); b["count"] += 1; json.dump(b, open(os.environ["BOARD"], "w"))'
            '; print("Syncing complete.")')
        self.fake.write_text(fake_bw)
        result = self.helper("set", LOGIN_ID, "login.totp", "--clipboard", BOARD=str(self.clipboard))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(json.loads(result.stdout)["clipboard"].startswith("kept"))
        self.assertEqual(json.loads(self.clipboard.read_text())["text"], SECRET)

    def test_malformed_requests_do_not_sync(self):
        for arguments in (("read", LOGIN_ID, "login.username"), ("read", "--reveal", "Example", "notes"),
                          ("inspect", "not-an-id")):
            self.assertEqual(self.helper(*arguments).returncode, 1, arguments)
        self.assertFalse(Path(str(self.vault) + ".log").exists())

    def test_rate_limited_sync_falls_back(self):
        for message in ("Rate limit exceeded. Try again later.", 'Syncing failed: {"statusCode":503}',
                        "Syncing failed: write EPIPE"):
            result = self.helper("read", "--reveal", LOGIN_ID, "login.username", FAKE_SYNC_ERROR=message)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_accented_duplicate_name_is_found(self):
        self.assertEqual(self.helper("create", "--name", "Café").returncode, 0)
        result = self.helper("create", "--name", "Café")
        self.assertEqual(result.returncode, 1)
        self.assertIn("exact name exists", result.stderr)
        self.assertIn(["list", "items", "--search", "Caf"], self.calls())
        self.assertEqual(bw_vault.name_search_term("Cafe\u0301 Login"), "Login")
        self.assertEqual(bw_vault.name_search_term("ＡＢＣ"), "ＡＢＣ")
        term = bw_vault.name_search_term("ΟΣέ")
        self.assertTrue(term and term.lower() in "ΟΣέ".lower())

    def test_invalid_uri_is_refused_before_create(self):
        self.assertEqual(self.helper("create", "--type", "note", "--name", "N", "--username", "a").returncode, 1)
        for bad in ("https://example.com:abc", "https://u:p@example.com", "https://example.com/?token=x"):
            self.assertEqual(self.helper("create", "--name", "New", "--uri", bad).returncode, 1)
        self.assertEqual(self.helper("set", NOTE_ID, "name", "--stdin", "--replace", stdin=" \t").returncode, 1)
        result = self.helper("create", "--name", "New", "--uri", "http://[::1")
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("Traceback", result.stderr)
        self.assertFalse(Path(str(self.vault) + ".log").exists())

    def test_stdin_keeps_a_lone_trailing_carriage_return(self):
        self.assertEqual(self.helper("set", LOGIN_ID, "login.password", "--stdin", "--replace",
                                     stdin="pass\r").returncode, 0)
        self.assertEqual(self.item(LOGIN_ID)["login"]["password"], "pass\r")
        self.assertEqual(self.helper("set", LOGIN_ID, "login.password", "--stdin", "--replace",
                                     stdin="word\r\n").returncode, 0)
        self.assertEqual(self.item(LOGIN_ID)["login"]["password"], "word")

    def test_login_with_own_autofill_choice_needs_consent(self):
        self.cache_choice(False)
        result = self.helper("set", LOGIN_ID, "notes", "--stdin", stdin="hello")
        self.assertEqual(result.returncode, 1)
        self.assertIn("--reset-autofill", result.stderr)
        (self.cache / "data.json").unlink()
        result = self.helper("set", LOGIN_ID, "notes", "--stdin", stdin="hello")
        self.assertIn("may have", result.stderr)
        result = self.helper("set", LOGIN_ID, "notes", "--stdin", "--reset-autofill", stdin="hello")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_oversized_stdin_is_refused(self):
        result = self.helper("set", NOTE_ID, "notes", "--stdin", "--replace", stdin="x" * (4 * 1024 * 1024 + 1))
        self.assertIn("4 MiB", result.stderr)
        self.assertFalse(Path(str(self.vault) + ".log").exists())

    def test_omitted_autofill_property_means_vault_default(self):
        (self.cache / "data.json").write_text(json.dumps(
            {"global_account_activeAccountId": "x", "user_x_ciphers_ciphers": {
                LOGIN_ID: {"revisionDate": "2026-01-01T00:00:00.1234567Z", "login": {}}}}))
        result = self.helper("set", LOGIN_ID, "notes", "--stdin", stdin="hello")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_stale_cache_revision_is_not_trusted(self):
        (self.cache / "data.json").write_text(json.dumps(
            {"global_account_activeAccountId": "x", "user_x_ciphers_ciphers": {
                LOGIN_ID: {"revisionDate": "2025-01-01T00:00:00.0000000Z", "login": {"autofillOnPageLoad": None}}}}))
        result = self.helper("set", LOGIN_ID, "notes", "--stdin", stdin="hello")
        self.assertIn("may have", result.stderr)

    def test_trashed_items_are_not_edited(self):
        vault = json.loads(self.vault.read_text())
        vault[1]["deletedDate"] = "2026-02-01T00:00:00.000Z"
        self.vault.write_text(json.dumps(vault))
        result = self.helper("set", NOTE_ID, "notes", "--stdin", stdin="text")
        self.assertIn("trash", result.stderr)

    def test_archived_items_are_not_edited(self):
        vault = json.loads(self.vault.read_text())
        vault[1]["archivedDate"] = "2026-02-01T00:00:00.000Z"
        self.vault.write_text(json.dumps(vault))
        result = self.helper("set", NOTE_ID, "notes", "--stdin", "--replace", stdin="x")
        self.assertIn("archived", result.stderr)
        self.assertFalse(any(call[0] == "edit" for call in self.calls()))

    def test_hidden_only_for_custom_fields(self):
        result = self.helper("set", LOGIN_ID, "login.username", "--stdin", "--hidden", "--replace", stdin="bob")
        self.assertEqual(result.returncode, 1)
        self.assertIn("--hidden", result.stderr)

    def test_unrecognized_sync_failure_stops(self):
        for message in ("Touch ID prompt timed out", "Abgebrochen durch Benutzer."):
            result = self.helper("read", "--reveal", LOGIN_ID, "login.username", FAKE_SYNC_ERROR=message)
            self.assertEqual(result.returncode, 1, message)

    def test_run_child_keeps_its_own_arguments(self):
        result = self.helper("run", "--fresh", "--stdin", LOGIN_ID, "login.username", sys.executable, "-c",
                             "import sys; print(sys.stdin.read().strip())")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "alice")
        self.assertEqual(self.calls()[0], ["sync", "--force"])

    def test_bad_run_requests_do_not_touch_the_vault(self):
        for arguments in (("run", "--stdin", LOGIN_ID, "login.username", "--fresh", "--", "cat"),
                          ("run", "--stdin", LOGIN_ID, "login.username", "--"),
                          ("run", "--env", "1BAD", LOGIN_ID, "login.username", "--", "cat")):
            self.assertEqual(self.helper(*arguments).returncode, 1, arguments)
        self.assertFalse(Path(str(self.vault) + ".log").exists())

    def test_search_keeps_its_own_end_of_options(self):
        result = self.helper("search", "--", "-production")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_undecryptable_source_is_not_copied(self):
        vault = json.loads(self.vault.read_text())
        vault[1]["notes"] = "[error: cannot decrypt]"
        self.vault.write_text(json.dumps(vault))
        result = self.helper("set", LOGIN_ID, "login.password", "--replace", "--from", f"{NOTE_ID}:notes")
        self.assertIn("decrypt", result.stderr)
        self.assertEqual(self.item(LOGIN_ID)["login"]["password"], "old-password")

    def test_partly_decrypted_item_is_not_saved(self):
        vault = json.loads(self.vault.read_text())
        vault[1]["fields"] = [{"name": "k", "value": "[error: cannot decrypt]", "type": 1, "linkedId": None}]
        vault[0]["notes"] = "The CLI reported [error: cannot decrypt] yesterday"
        self.vault.write_text(json.dumps(vault))
        result = self.helper("set", NOTE_ID, "notes", "--stdin", "--replace", stdin="x")
        self.assertIn("decrypted", result.stderr)
        self.assertFalse(any(call[0] == "edit" for call in self.calls()))
        # Mentioning the placeholder inside a real value is fine.
        self.assertEqual(self.helper("set", LOGIN_ID, "login.username", "--stdin", "--replace",
                                     stdin="bob").returncode, 0)

    def test_reads_sync_first(self):
        self.helper("read", "--reveal", LOGIN_ID, "login.username")
        self.assertEqual(self.calls()[0], ["sync"])
        self.helper("read", "--fresh", "--reveal", LOGIN_ID, "login.username")
        self.assertEqual(self.calls()[-2], ["sync", "--force"])

    def test_missing_value_mentions_sync(self):
        result = self.helper("read", "--reveal", LOGIN_ID, "login.totp")
        self.assertEqual(result.returncode, 1)
        self.assertIn("if sync failed", result.stderr)

    def test_totp_read_is_computed_locally(self):
        self.helper("set", LOGIN_ID, "login.totp", "--stdin", stdin=SECRET)
        result = self.helper("read", "--reveal", LOGIN_ID, "totp")
        self.assertRegex(result.stdout.strip(), r"^\d{6}$")
        self.assertFalse(any(call[:2] == ["get", "totp"] for call in self.calls()))


if __name__ == "__main__":
    unittest.main()
