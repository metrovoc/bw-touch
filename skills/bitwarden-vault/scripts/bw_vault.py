#!/usr/bin/env python3
"""Low-disclosure access to Bitwarden through bw-touch: values reach a child process, the user on request, or
the vault, never command-line arguments."""

from __future__ import annotations

import argparse
import base64
import fcntl
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import time
import unicodedata
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlsplit


ITEM_TYPES = {
    1: "login",
    2: "secure-note",
    3: "card",
    4: "identity",
    5: "ssh-key",
}
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
SANITIZED_ENV_KEYS = ("BW_SESSION", "BW_NOINTERACTION", "BW_TOUCH_MASTER")
LINKED_SELECTORS = {
    100: "login.username",
    101: "login.password",
    300: "card.cardholderName",
    301: "card.expMonth",
    302: "card.expYear",
    303: "card.code",
    304: "card.brand",
    305: "card.number",
    400: "identity.title",
    401: "identity.middleName",
    402: "identity.address1",
    403: "identity.address2",
    404: "identity.address3",
    405: "identity.city",
    406: "identity.state",
    407: "identity.postalCode",
    408: "identity.country",
    409: "identity.company",
    410: "identity.email",
    411: "identity.phone",
    412: "identity.ssn",
    413: "identity.username",
    414: "identity.passportNumber",
    415: "identity.licenseNumber",
    416: "identity.firstName",
    417: "identity.lastName",
}
FULL_NAME_LINKED_ID = 418
# Reads by exact ID use the local copy, which can predate a change made in another Bitwarden client.
STALE_HINT = " (if sync failed above, the local copy may be stale: retry once it succeeds)"
# Only failures recognizably caused by the network or the server fall back to the local copy. Anything mentioning
# Touch ID (bw-touch marks its failures "Touch ID authorization failed"; older builds said "Touch ID prompt timed out")
# and anything unrecognized, such as a localized cancellation, ends the command so it does not prompt again.
NETWORK_FAILURE = re.compile(
    r"ENOTFOUND|ECONNREFUSED|ECONNRESET|ETIMEDOUT|EAI_AGAIN|ENETUNREACH|socket hang up|fetch failed|network"
    r"|EHOSTUNREACH|EHOSTDOWN|ENETDOWN|EPIPE|ECONNABORTED|ESOCKETTIMEDOUT|rate limit|too many requests|\"statusCode\":\s*(429|5\d\d)\b"
    r"|connection (timed out|refused|reset)|service unavailable|bad gateway|gateway time-?out|internal server error",
    re.I,
)
# What Bitwarden CLI puts in place of a field it could not decrypt.
DECRYPT_FAILURE = "[error: cannot decrypt]"
# Values that may be given on the command line; everything else comes from stdin or another item.
WRITABLE_SELECTORS = re.compile(
    r"^(name|notes|login\.(username|password|totp)|login\.uris\[\d+\]\.uri"
    r"|card\.(cardholderName|brand|number|expMonth|expYear|code)"
    r"|identity\.(title|firstName|middleName|lastName|address[123]|city|state|postalCode|country|company"
    r"|email|phone|ssn|username|passportNumber|licenseNumber))$"
)
PLAIN_SELECTORS = re.compile(r"^(name|login\.username|login\.uris\[\d+\]\.uri)$")


class VaultError(RuntimeError):
    pass


def clean_environment() -> dict[str, str]:
    environment = os.environ.copy()
    for key in SANITIZED_ENV_KEYS:
        environment.pop(key, None)
    return environment


def resolve_bw_touch(override: str | None) -> str:
    candidates: list[str] = []
    if override:
        candidates.append(override)
    else:
        discovered = shutil.which("bw-touch")
        if discovered:
            candidates.append(discovered)
        candidates.append(str(Path.home() / ".local" / "bin" / "bw-touch"))

    for candidate in candidates:
        path = Path(candidate).expanduser()
        if path.is_file() and os.access(path, os.X_OK):
            return str(path.resolve())
    raise VaultError("bw-touch is not installed or executable")


def run_bw(binary: str, arguments: list[str], standard_input: bytes | None = None) -> bytes:
    try:
        result = subprocess.run(
            [binary, *arguments],
            input=standard_input,
            stdin=None if standard_input is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=clean_environment(),
            check=False,
        )
    except OSError as error:
        raise VaultError(f"unable to execute bw-touch: {error}") from error

    if result.returncode != 0:
        diagnostic = result.stderr.decode("utf-8", errors="replace").strip()
        if not diagnostic:
            diagnostic = f"bw-touch exited with status {result.returncode}"
        raise VaultError(diagnostic)
    return result.stdout


def parse_json(payload: bytes, expected: type, operation: str) -> Any:
    try:
        value = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise VaultError(f"Bitwarden returned invalid JSON for {operation}") from error
    if not isinstance(value, expected):
        raise VaultError(f"Bitwarden returned an unexpected result for {operation}")
    return value


def require_item_id(item_id: str) -> str:
    if not UUID_RE.fullmatch(item_id):
        raise VaultError("use an exact item ID returned by search")
    return item_id


def try_sync(binary: str, force: bool = False) -> None:
    """Refresh the local copy. Bitwarden syncs encrypted data even while locked, so this needs no Touch ID.

    A plain sync only checks the server's revision against the Mac's clock and is cheap; a forced one downloads
    the whole vault, for when a change made elsewhere has not shown up (--fresh)."""
    try:
        run_bw(binary, ["sync", "--force"] if force else ["sync"])
    except VaultError as error:
        if "touch id" in str(error).lower() or not NETWORK_FAILURE.search(str(error)):
            raise
        print(f"bw-vault: sync failed, using the local copy: {error}", file=sys.stderr)


def get_item(binary: str, item_id: str) -> dict[str, Any]:
    item_id = require_item_id(item_id)
    item = parse_json(run_bw(binary, ["get", "item", item_id]), dict, "get item")
    returned_id = item.get("id")
    if not isinstance(returned_id, str) or returned_id.casefold() != item_id.casefold():
        raise VaultError("Bitwarden did not return the requested exact item")
    return item


def item_type(item: dict[str, Any]) -> str:
    raw_type = item.get("type")
    return ITEM_TYPES.get(raw_type, f"unknown-{raw_type}")


def uri_origin(raw_uri: Any) -> str | None:
    if not isinstance(raw_uri, str) or not raw_uri:
        return None
    try:
        parts = urlsplit(raw_uri)
    except ValueError:
        return None
    if parts.scheme and parts.hostname:
        host = parts.hostname
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        try:
            port = f":{parts.port}" if parts.port is not None else ""
        except ValueError:
            port = ""
        return f"{parts.scheme}://{host}{port}"
    if parts.scheme:
        return f"{parts.scheme}:"
    return None


def summarize_item(item: dict[str, Any]) -> dict[str, Any]:
    summary: dict[str, Any] = {
        "id": item.get("id"),
        "name": item.get("name"),
        "type": item_type(item),
    }

    login = item.get("login")
    if isinstance(login, dict):
        username = login.get("username")
        if isinstance(username, str) and username:
            summary["username"] = username
        origins: list[str] = []
        for entry in login.get("uris") or []:
            if isinstance(entry, dict):
                origin = uri_origin(entry.get("uri"))
                if origin and origin not in origins:
                    origins.append(origin)
        if origins:
            summary["uri_origins"] = origins

    field_names = [
        field.get("name")
        for field in item.get("fields") or []
        if isinstance(field, dict) and isinstance(field.get("name"), str) and field.get("name")
    ]
    if field_names:
        summary["custom_fields"] = field_names
    if isinstance(item.get("notes"), str) and item["notes"]:
        summary["has_notes"] = True
    return summary


def search_items(binary: str, query: str | None, url: str | None) -> list[dict[str, Any]]:
    arguments = ["list", "items"]
    if query is not None:
        if not query.strip():
            raise VaultError("search query cannot be empty")
        arguments.extend(["--search", query])
    elif url is not None:
        if not url.strip():
            raise VaultError("URL cannot be empty")
        parts = urlsplit(url)
        if parts.username or parts.password or parts.query or parts.fragment:
            raise VaultError("use a URL without credentials, query, or fragment")
        arguments.extend(["--url", url])
    else:
        raise VaultError("provide a search query or --url")

    run_bw(binary, ["sync"])
    items = parse_json(run_bw(binary, arguments), list, "search")
    return [summarize_item(item) for item in items if isinstance(item, dict)]


def is_set(value: Any) -> bool:
    return value is not None and (not isinstance(value, str) or value != "")


def scalar_selectors(value: Any, path: str) -> list[dict[str, Any]]:
    if isinstance(value, dict):
        selectors: list[dict[str, Any]] = []
        for key, child in value.items():
            child_path = f"{path}.{key}" if path else key
            selectors.extend(scalar_selectors(child, child_path))
        return selectors
    if isinstance(value, list):
        selectors = []
        for index, child in enumerate(value):
            selectors.extend(scalar_selectors(child, f"{path}[{index}]"))
        return selectors
    return [{"selector": path, "set": is_set(value)}]


def resolve_linked_value(item: dict[str, Any], linked_id: Any) -> tuple[Any, str]:
    if linked_id == FULL_NAME_LINKED_ID:
        identity = item.get("identity")
        if not isinstance(identity, dict):
            raise VaultError("linked identity value is not present")
        parts = (identity.get("firstName"), identity.get("middleName"), identity.get("lastName"))
        if DECRYPT_FAILURE in parts:
            raise VaultError("Bitwarden could not decrypt part of the identity's name")
        value = " ".join(part for part in parts if isinstance(part, str) and part)
        return value, "identity full name"
    selector = LINKED_SELECTORS.get(linked_id)
    if selector is None:
        raise VaultError(f"unsupported linked field ID: {linked_id}")
    return resolve_path(item, selector), selector


def inspect_item(item: dict[str, Any]) -> dict[str, Any]:
    selectors: list[dict[str, Any]] = []
    for root in ("name", "notes", "login", "secureNote", "card", "identity", "sshKey"):
        if root in item:
            selectors.extend(scalar_selectors(item[root], root))

    fields = item.get("fields") or []
    names: dict[str, int] = {}
    for field in fields:
        if isinstance(field, dict) and isinstance(field.get("name"), str):
            names[field["name"]] = names.get(field["name"], 0) + 1
    for index, field in enumerate(fields):
        if not isinstance(field, dict):
            continue
        name = field.get("name")
        selector = (
            f"field:{name}"
            if isinstance(name, str) and name and names.get(name) == 1
            else f"fields[{index}].value"
        )
        field_value = field.get("value")
        descriptor: dict[str, Any] = {
            "selector": selector,
            "set": is_set(field_value),
            "field_type": field.get("type"),
        }
        if field.get("linkedId") is not None:
            descriptor["linked_id"] = field.get("linkedId")
            try:
                linked_value, linked_selector = resolve_linked_value(item, field.get("linkedId"))
                descriptor["set"] = is_set(linked_value)
                descriptor["linked_selector"] = linked_selector
            except VaultError:
                pass
        selectors.append(descriptor)

    if isinstance(item.get("login"), dict) and is_set(item["login"].get("totp")):
        selectors.append({"selector": "totp", "set": True, "kind": "current-code"})

    unique: list[dict[str, Any]] = []
    seen: set[str] = set()
    for descriptor in selectors:
        selector = descriptor["selector"]
        if selector and selector not in seen:
            seen.add(selector)
            unique.append(descriptor)
    return {
        "id": item.get("id"),
        "name": item.get("name"),
        "type": item_type(item),
        "selectors": unique,
    }


def path_tokens(selector: str) -> list[str | int]:
    if not selector:
        raise VaultError("selector cannot be empty")
    tokens: list[str | int] = []
    position = 0
    expect_component = True
    while position < len(selector):
        character = selector[position]
        if character == ".":
            if expect_component:
                raise VaultError(f"invalid selector: {selector}")
            expect_component = True
            position += 1
            continue
        if character == "[":
            end = selector.find("]", position + 1)
            if end == -1 or not selector[position + 1 : end].isdigit():
                raise VaultError(f"invalid selector: {selector}")
            tokens.append(int(selector[position + 1 : end]))
            position = end + 1
            expect_component = False
            continue
        end = position
        while end < len(selector) and selector[end] not in ".[":
            end += 1
        component = selector[position:end]
        if not component or not expect_component:
            raise VaultError(f"invalid selector: {selector}")
        tokens.append(component)
        position = end
        expect_component = False
    if expect_component:
        raise VaultError(f"invalid selector: {selector}")
    return tokens


def resolve_path(item: dict[str, Any], selector: str) -> Any:
    current: Any = item
    for token in path_tokens(selector):
        if isinstance(token, int):
            if not isinstance(current, list) or token >= len(current):
                raise VaultError(f"selector is not present: {selector}{STALE_HINT}")
            current = current[token]
        else:
            if not isinstance(current, dict) or token not in current:
                raise VaultError(f"selector is not present: {selector}{STALE_HINT}")
            current = current[token]
    return current


def resolve_value_from_item(item: dict[str, Any], selector: str) -> str:
    value = resolve_path(item, selector)
    if not is_set(value):
        raise VaultError(f"selector is empty: {selector}{STALE_HINT}")
    return str(value)


def totp_parameters(value: str, strict: bool = False) -> tuple[bytes, int, int, str]:
    """Parse a base32 secret or an otpauth://totp URI into (key, digits, period, algorithm).

    New values (strict) must use the 6 to 8 digits authenticators agree on; reads accept any count an existing
    item may already use."""
    digits, period, algorithm = 6, 30, "sha1"
    secret = value
    if value.lower().startswith("otpauth://"):
        try:
            parts = urlsplit(value)
        except ValueError as error:
            raise VaultError("the otpauth URI is malformed") from None
        if parts.netloc.lower() != "totp":
            raise VaultError("only otpauth://totp URIs are supported")
        query = otpauth_query(parts.query)
        secret = query.get("secret", [""])[0]
        try:
            digits = int(query.get("digits", [digits])[0])
            period = int(query.get("period", [period])[0])
        except ValueError as error:
            raise VaultError("TOTP digits and period must be integers") from error
        algorithm = query.get("algorithm", [algorithm])[0].lower()
    secret = re.sub(r"[\s=-]", "", secret).upper()
    try:
        key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    except ValueError as error:
        raise VaultError("the TOTP secret is not valid base32") from error
    if not key:
        raise VaultError("the TOTP secret is empty")
    # Bitwarden reads the period as an unsigned 32-bit number and falls back to 30 seconds beyond that.
    if digits not in ((6, 7, 8) if strict else range(1, 11)) or not 0 < period < 2**32 or algorithm not in ("sha1", "sha256", "sha512"):
        raise VaultError("unsupported TOTP digits, period or algorithm")
    return key, digits, period, algorithm


def otpauth_query(raw: str) -> dict[str, list[str]]:
    """Query parameters keyed case-insensitively, blanks kept, the way Bitwarden reads them."""
    query: dict[str, list[str]] = {}
    for name, values in parse_qs(raw, keep_blank_values=True).items():
        query.setdefault(name.lower(), []).extend(values)
    # Clients disagree on which of repeated parameters wins, so a repeat could make them show different codes.
    if any(len(query.get(name, [])) > 1 for name in ("secret", "digits", "period", "algorithm")):
        raise VaultError("the otpauth URI repeats a parameter")
    return query


def canonical_totp(value: str) -> str:
    """The stored form: a bare secret, or an otpauth URI rebuilt from the validated values and its label."""
    key, digits, period, algorithm = totp_parameters(value, strict=True)
    secret = base64.b32encode(key).decode().rstrip("=")
    if not value.lower().startswith("otpauth://"):
        return secret
    parts = urlsplit(value)
    query = otpauth_query(parts.query)
    if len(query.get("issuer", [])) > 1:
        raise VaultError("the otpauth URI repeats a parameter")
    # Anything else may change how codes are made (Steam's encoder, say) and would be lost on saving. The names
    # are not echoed: a malformed URI can carry the seed where a parameter name belongs.
    if set(query) - {"secret", "digits", "period", "algorithm", "issuer", "image", "color"}:
        raise VaultError("the otpauth URI has parameters this helper cannot keep")
    issuer = query.get("issuer", [""])[0]
    issuer = f"&issuer={quote(issuer, safe='')}" if issuer else ""
    return (f"otpauth://totp/{parts.path.lstrip('/')}?secret={secret}{issuer}"
            f"&algorithm={algorithm.upper()}&digits={digits}&period={period}")


def totp_code(secret: str, now: float | None = None) -> str:
    """RFC 6238 code from a base32 secret or an otpauth://totp URI."""
    key, digits, period, algorithm = totp_parameters(secret)
    counter = int((time.time() if now is None else now) // period)
    digest = hmac.new(key, struct.pack(">Q", counter), algorithm).digest()
    offset = digest[-1] & 15
    value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(value % 10**digits).zfill(digits)


def resolve_value(binary: str, item_id: str, selector: str) -> str:
    item = get_item(binary, item_id)
    if selector == "totp":
        # Computed locally: `bw get totp` requires a Premium account.
        return totp_code(resolve_value_from_item(item, "login.totp"))

    if selector.startswith("field:"):
        name = selector[len("field:") :]
        matches = [
            field
            for field in item.get("fields") or []
            if isinstance(field, dict) and field.get("name") == name
        ]
        if not matches:
            raise VaultError(f"custom field is not present: {name}{STALE_HINT}")
        if len(matches) != 1:
            raise VaultError(f"custom field name is ambiguous: {name}")
        field = matches[0]
        value: Any = field.get("value")
        if field.get("linkedId") is not None:
            value, _ = resolve_linked_value(item, field.get("linkedId"))
    else:
        value = resolve_path(item, selector)

    if value is None:
        raise VaultError(f"selector is empty: {selector}{STALE_HINT}")
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (str, int, float)):
        return str(value)
    raise VaultError(f"selector does not identify a scalar value: {selector}")


def protobuf_fields(data: bytes):
    """Yield (field number, value) pairs from a protobuf message (varint and length-delimited only)."""
    position = 0

    def varint() -> int:
        nonlocal position
        value = shift = 0
        while True:
            if position >= len(data):
                raise VaultError("truncated authenticator export")
            byte = data[position]
            position += 1
            value |= (byte & 0x7F) << shift
            shift += 7
            if shift > 70:
                raise VaultError("the authenticator export link is malformed")
            if byte < 0x80:
                return value

    while position < len(data):
        key = varint()
        number, wire_type = key >> 3, key & 7
        if wire_type == 0:
            yield number, varint()
        elif wire_type == 2:
            length = varint()
            if position + length > len(data):
                raise VaultError("truncated authenticator export")
            yield number, data[position : position + length]
            position += length
        else:
            raise VaultError("unsupported authenticator export format")


def migration_accounts(link: str) -> tuple[list[dict[str, Any]], int]:
    """The accounts in a Google Authenticator export link, and how many QR codes the whole export spans."""
    # Percent-decode by hand: parse_qs would turn a literal "+" of the base64 payload into a space.
    try:
        query = urlsplit(link).query
    except ValueError:
        raise VaultError("the authenticator export link is malformed") from None
    payloads = [unquote(part[len("data=") :]) for part in query.split("&") if part.startswith("data=")]
    if len(payloads) != 1:
        raise VaultError("the authenticator export link must have exactly one data parameter")
    payload = payloads[0]
    try:
        data = base64.b64decode(payload + "=" * (-len(payload) % 4), validate=True)
    except ValueError:
        raise VaultError("authenticator export link is not valid base64") from None
    accounts = []
    batch_size = 1
    for number, value in protobuf_fields(data):
        if number == 3 and isinstance(value, int):
            batch_size = value
        if number == 1 and isinstance(value, bytes):
            fields = dict(protobuf_fields(value))
            types = {1: bytes, 2: bytes, 3: bytes, 4: int, 5: int, 6: int}
            if any(not isinstance(fields[key], kind) for key, kind in types.items() if key in fields):
                raise VaultError("the authenticator export link is malformed")
            accounts.append(
                {
                    "secret": fields.get(1, b""),
                    "name": fields.get(2, b"").decode("utf-8", "replace"),
                    "issuer": fields.get(3, b"").decode("utf-8", "replace"),
                    "algorithm": {1: "SHA1", 2: "SHA256", 3: "SHA512"}.get(fields.get(4, 1)),
                    "digits": {1: 6, 2: 8}.get(fields.get(5, 1)),
                    "type": fields.get(6),
                }
            )
    return accounts, batch_size


def migration_secret(link: str, account: str | None) -> str:
    """Return an otpauth://totp URI for one account of a Google Authenticator export link."""
    accounts, batch_size = migration_accounts(link)
    labels = [f"{entry['issuer']}:{entry['name']}" for entry in accounts]
    # One QR code of a multi-part export shows only some accounts, so a lone account there is not the whole choice.
    if batch_size > 1 and account is None:
        raise VaultError(
            f"this QR code is one of {batch_size} in the export; pass --account (it holds: {json.dumps(labels)})"
        )
    if account is not None:
        accounts = [entry for entry in accounts if account in (entry["name"], entry["issuer"], f"{entry['issuer']}:{entry['name']}")]
    if len(accounts) != 1:
        raise VaultError(f"choose one account with --account; the export holds: {json.dumps(labels)}")
    entry = accounts[0]
    if entry["type"] != 2 or entry["algorithm"] is None or entry["digits"] is None or not entry["secret"]:
        raise VaultError("the exported account is not a standard TOTP")
    secret = base64.b32encode(entry["secret"]).decode().rstrip("=")
    if not entry["issuer"] and not entry["name"]:
        if entry["algorithm"] == "SHA1" and entry["digits"] == 6:
            return secret
    # Keep the account's label so the stored seed still says which account it belongs to.
    # Some exports already qualify the name with the issuer ("Example:alice").
    qualified = not entry["issuer"] or entry["name"].startswith(f"{entry['issuer']}:")
    label = quote(entry["name"] if qualified else f"{entry['issuer']}:{entry['name']}", safe="")
    issuer = f"&issuer={quote(entry['issuer'], safe='')}" if entry["issuer"] else ""
    return f"otpauth://totp/{label}?secret={secret}{issuer}&algorithm={entry['algorithm']}&digits={entry['digits']}"


def normalize_totp(value: str, account: str | None) -> str:
    """Accept a base32 secret, an otpauth://totp URI or a Google Authenticator export link; check it works."""
    value = value.strip()
    if value.lower().startswith("otpauth-migration://"):
        value = migration_secret(value, account)
    elif account is not None:
        raise VaultError("--account picks an account from an authenticator export link; this value is not one")
    elif value.lower().startswith("otpauth://hotp"):
        raise VaultError("Bitwarden supports TOTP only, not counter-based HOTP")
    return canonical_totp(value)


def save_item(binary: str, item_id: str, item: dict[str, Any]) -> dict[str, Any]:
    if item.get("id") != item_id:
        raise VaultError("refusing to save an item under a different ID")
    encoded = base64.b64encode(json.dumps(item).encode("utf-8"))
    saved = parse_json(run_bw(binary, ["edit", "item", item_id], encoded), dict, "edit item")
    if saved.get("id") != item_id:
        raise VaultError("Bitwarden saved a different item than requested; inspect the vault")
    return saved


def check_writable(selector: str, hidden: bool) -> None:
    """Reject a selector set cannot write, before anything is read or synced."""
    if selector.startswith("field:"):
        if not selector[len("field:") :]:
            raise VaultError("custom field name cannot be empty")
        return
    if hidden:
        raise VaultError("--hidden applies to new custom fields (field:NAME) only")
    if not WRITABLE_SELECTORS.fullmatch(selector):
        raise VaultError(
            "set writes name, notes, login.username, login.password, login.totp, login.uris[N].uri, "
            "field:NAME, or a card or identity field"
        )


def assign(item: dict[str, Any], selector: str, value: str, hidden: bool) -> Any:
    """Set selector to value in item and return the previous value (None when absent)."""
    if selector.startswith("field:"):
        name = selector[len("field:") :]
        if not name:
            raise VaultError("custom field name cannot be empty")
        fields = item.get("fields") or []
        matches = [field for field in fields if isinstance(field, dict) and field.get("name") == name]
        if len(matches) > 1:
            raise VaultError(f"custom field name is ambiguous: {name}")
        if matches:
            if matches[0].get("linkedId") is not None:
                raise VaultError(f"custom field is linked to another field: {name}")
            if matches[0].get("type") == 2 and value not in ("true", "false"):
                raise VaultError(f"custom field {name} is a checkbox; send true or false")
            if hidden and matches[0].get("type") != 1:
                if is_set(matches[0].get("value")):
                    raise VaultError(f"custom field {name} is visible and holds a value; make it hidden in Bitwarden first")
                matches[0]["type"] = 1
            previous = matches[0].get("value")
            matches[0]["value"] = value
            return previous
        fields.append({"name": name, "value": value, "type": 1 if hidden else 0, "linkedId": None})
        item["fields"] = fields
        return None

    check_writable(selector, hidden)
    tokens = path_tokens(selector)
    if tokens[0] in ("card", "identity") and not isinstance(item.get(tokens[0]), dict):
        raise VaultError(f"{tokens[0]} selectors need a {tokens[0]} item")
    if tokens[0] == "login":
        if item.get("type") != 1:
            raise VaultError("login selectors need a login item")
        if not isinstance(item.get("login"), dict):
            item["login"] = {"uris": [], "username": None, "password": None, "totp": None}
    if tokens[:2] == ["login", "uris"] and len(tokens) == 4 and tokens[3] == "uri":
        uris = item["login"].get("uris") or []
        index = tokens[2]
        if index == len(uris):
            uris.append({"match": None, "uri": value})
            item["login"]["uris"] = uris
            return None
        if index > len(uris):
            raise VaultError(f"next URI index is {len(uris)}")
    parent: Any = item
    for token in tokens[:-1]:
        try:
            parent = parent[token]
        except (KeyError, IndexError, TypeError) as error:
            raise VaultError(f"selector is not present: {selector}") from error
    last = tokens[-1]
    if not isinstance(parent, dict) or isinstance(parent.get(last), (dict, list)):
        raise VaultError(f"selector is not settable: {selector}")
    previous = parent.get(last)
    parent[last] = value
    return previous


UNKNOWN = object()


def revision_millis(value: Any) -> str | None:
    """A revision date cut to milliseconds: the cache keeps seven fractional digits, `bw get item` three."""
    match = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?Z", value) if isinstance(value, str) else None
    return match and f"{match[1]}.{(match[2] or '')[:3]:0<3}"


def autofill_choice(item: dict[str, Any]) -> Any:
    """The login's own "autofill on page load" choice, from the unencrypted metadata in Bitwarden CLI's cache.

    `bw get item` does not show it and `bw edit item` drops it (CLI 2026.3), so a save would reset it. None means
    the login follows the vault default; UNKNOWN means the cache could not show either way. The cached copy counts
    only if its revision matches the item bw-touch just returned, so any of the places the CLI may keep its data
    can be tried: a portable bw-data folder beside the CLI or its Node runtime, and the default."""
    candidates = [Path(os.path.realpath(found)).parent / "bw-data"
                  for found in (shutil.which("bw"), shutil.which("node")) if found]
    candidates.append(Path.home() / "Library/Application Support/Bitwarden CLI")
    for directory in candidates:
        try:
            data = json.loads((directory / "data.json").read_text())
        except (OSError, ValueError):
            continue
        # Only the active account's cache describes the vault bw-touch is editing.
        ciphers = data.get(f"user_{data.get('global_account_activeAccountId')}_ciphers_ciphers")
        cached = ciphers.get(item["id"]) if isinstance(ciphers, dict) else None
        if isinstance(cached, dict) and revision_millis(cached.get("revisionDate")) is not None \
                and revision_millis(cached.get("revisionDate")) == revision_millis(item.get("revisionDate")):
            login = cached.get("login")
            # The cache may omit the property for a login that follows the vault default.
            return login.get("autofillOnPageLoad") if isinstance(login, dict) else UNKNOWN
    return UNKNOWN


def has_decrypt_failure(value: Any) -> bool:
    if isinstance(value, dict):
        return any(has_decrypt_failure(child) for child in value.values())
    if isinstance(value, list):
        return any(has_decrypt_failure(child) for child in value)
    return value == DECRYPT_FAILURE


def write_value(
    binary: str, item_id: str, selector: str, value: str, replace: bool, hidden: bool,
    reset_autofill: bool = False,
) -> dict[str, Any]:
    # The caller syncs first, so the item is the server's current copy and a newer change is not overwritten.
    item = get_item(binary, item_id)
    target_id = item["id"]
    # A field Bitwarden could not decrypt comes back as a placeholder, and saving the item would store it.
    if has_decrypt_failure(item):
        raise VaultError("part of the item could not be decrypted; saving it would overwrite that part")
    if item.get("deletedDate"):
        raise VaultError("the item is in the trash; restore it in the Bitwarden client first")
    if item.get("archivedDate"):
        raise VaultError("the item is archived, and saving it would unarchive it; edit it in the Bitwarden client")
    # A rename's value came through a secret channel, and on a retry the current name is that value: omit it.
    result = {"id": target_id, "selector": selector}
    if selector != "name":
        result["name"] = item.get("name")
    previous = assign(item, selector, value, hidden)
    if previous == value:
        return {**result, "status": "unchanged"}
    if is_set(previous) and not replace:
        raise VaultError(f"{selector} already holds a different value; pass --replace to overwrite it")
    if item.get("type") == 1 and not reset_autofill:
        choice = autofill_choice(item)
        if choice is not None:
            state = "may have" if choice is UNKNOWN else "has"
            raise VaultError(
                f"this login {state} its own autofill-on-page-load choice, which a Bitwarden CLI edit resets to the"
                " vault default; ask the user, then pass --reset-autofill"
            )
    saved = save_item(binary, target_id, item)
    check_selector = "login.totp" if selector == "totp" else selector
    if resolve_value_from_saved(saved, check_selector) != value:
        raise VaultError("Bitwarden did not store the value as sent; inspect the item before retrying")
    return {**result, "status": "replaced" if is_set(previous) else "set"}


def resolve_value_from_saved(item: dict[str, Any], selector: str) -> Any:
    if selector.startswith("field:"):
        name = selector[len("field:") :]
        return next(
            (field.get("value") for field in item.get("fields") or [] if isinstance(field, dict) and field.get("name") == name),
            None,
        )
    return resolve_path(item, selector)


def check_inline_uri(uri: str) -> None:
    """A URI given on the command line must be plain metadata: no credentials, query or fragment."""
    try:
        parts = urlsplit(uri)
        parts.port  # reading the port is what validates it
    except ValueError:
        raise VaultError("the URI is not valid") from None
    if parts.username or parts.password or parts.query or parts.fragment:
        raise VaultError("a URI with credentials, a query or a fragment may carry a secret; set it with --stdin")


def name_search_term(name: str) -> str:
    """A substring of the name that Bitwarden's search is sure to match.

    Bitwarden strips accents from the query but not from item names, so search only with the longest run of
    characters that its accent stripping neither decomposes nor removes, and compare exact names afterwards."""
    runs, current = [], ""
    for character in name:
        # Bitwarden's search applies NFD and removes U+0300-U+036F; a character either changes is not searchable.
        if unicodedata.normalize("NFD", character) == character and not 0x300 <= ord(character) <= 0x36F:
            current += character
        else:
            runs.append(current)
            current = ""
    runs.append(current)
    # Bitwarden lowercases the query and the name separately, which can differ (a Greek final sigma, say), so
    # keep only a term whose lowercase form is still inside the lowercased name.
    folded = name.lower()
    whole = [run.strip() for run in runs if run.strip() and run.strip().lower() in folded]
    if whole:
        return max(whole, key=len)
    return next((character for character in name if not character.isspace() and character.lower() in folded
                 and character in "".join(runs)), "")


def write_lock() -> int:
    """An exclusive lock, in a private per-user directory, held through each write from its sync to its check.

    Bitwarden saves whole items and tolerates a second of revision skew, so two overlapping helper writes could
    otherwise undo each other; another Bitwarden client can still race it."""
    directory = Path.home() / "Library" / "Caches" / "bw-vault"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor = os.open(directory / "write.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    fcntl.flock(descriptor, fcntl.LOCK_EX)
    return descriptor


def create_item(
    binary: str, kind: str, name: str, username: str | None, uris: list[str], allow_duplicate: bool
) -> dict[str, Any]:
    if not name.strip():
        raise VaultError("item name cannot be empty")
    if kind != "login" and (username or uris):
        raise VaultError("--username and --uri apply to login items only")
    for uri in uris:
        check_inline_uri(uri)
    term = "" if allow_duplicate else name_search_term(name)
    if not term and not allow_duplicate:
        raise VaultError(
            "no part of this name is reliably searchable, so duplicates cannot be checked; confirm none exists by its"
            " URL (search --url) or with the user in their Bitwarden client, then pass --allow-duplicate"
        )
    lock = write_lock()
    try:
        run_bw(binary, ["sync", "--force"])
        if not allow_duplicate:
            existing = parse_json(run_bw(binary, ["list", "items", "--search", term]), list, "search")
            duplicates = [summarize_item(item) for item in existing
                          if isinstance(item, dict) and item.get("name") == name]
            if duplicates:
                raise VaultError(
                    "an item with this exact name exists: "
                    + json.dumps(duplicates, ensure_ascii=False)
                    + "; set values on it, or pass --allow-duplicate"
                )
        return save_new_item(binary, kind, name, username, uris)
    finally:
        os.close(lock)


def save_new_item(binary: str, kind: str, name: str, username: str | None, uris: list[str]) -> dict[str, Any]:
    item: dict[str, Any] = {
        "organizationId": None,
        "folderId": None,
        "type": 1 if kind == "login" else 2,
        "name": name,
        "notes": None,
        "favorite": False,
        "fields": [],
        "reprompt": 0,
    }
    if kind == "login":
        item["login"] = {
            "uris": [{"match": None, "uri": uri} for uri in uris],
            "username": username,
            "password": None,
            "totp": None,
        }
    else:
        if username or uris:
            raise VaultError("--username and --uri apply to login items only")
        item["secureNote"] = {"type": 0}
    encoded = base64.b64encode(json.dumps(item).encode("utf-8"))
    created = parse_json(run_bw(binary, ["create", "item"], encoded), dict, "create item")
    return summarize_item(created)


# The general pasteboard, or a named one when BW_VAULT_PASTEBOARD is set (the tests use a private one).
PASTEBOARD = """
ObjC.import("AppKit");
function pasteboard(name) {
  return name ? $.NSPasteboard.pasteboardWithName(name) : $.NSPasteboard.generalPasteboard;
}
"""
# Reads the change count around the text so the pair belongs to one clipboard entry; JXA calls ObjC methods
# without arguments as properties.
PASTEBOARD_READ = PASTEBOARD + """
function run(argv) {
  const board = pasteboard(argv[0]);
  for (let attempt = 0; attempt < 3; attempt++) {
    const before = Number(board.changeCount);
    const text = board.stringForType($.NSPasteboardTypeString);
    if (Number(board.changeCount) === before) {
      return JSON.stringify({count: before, text: text.isNil() ? null : text.js});
    }
  }
  return JSON.stringify({error: "the clipboard kept changing while it was read"});
}
"""
# Clears only if nothing was copied since the snapshot. The check and the clear are separate pasteboard calls, so
# a copy made in the instant between them can still be cleared; this is best effort.
PASTEBOARD_CLEAR = PASTEBOARD + """
function run(argv) {
  const board = pasteboard(argv[1]);
  if (Number(board.changeCount) !== Number(argv[0])) return "kept: something was copied after it was read";
  board.clearContents;
  return "cleared";
}
"""


def osascript(script: str, *arguments: str) -> str:
    try:
        result = subprocess.run(["osascript", "-l", "JavaScript", "-e", script, *arguments],
                                capture_output=True, check=True)
        return result.stdout.decode("utf-8").rstrip("\n")
    except (OSError, subprocess.CalledProcessError, UnicodeDecodeError) as error:
        raise VaultError(f"unable to use the clipboard: {error}") from error


def read_clipboard() -> tuple[int, str]:
    snapshot = json.loads(osascript(PASTEBOARD_READ, os.environ.get("BW_VAULT_PASTEBOARD", "")))
    if "error" in snapshot:
        raise VaultError(snapshot["error"])
    if not isinstance(snapshot.get("text"), str):
        raise VaultError("the clipboard holds no text")
    return int(snapshot["count"]), snapshot["text"]


def clear_clipboard_if(change_count: int) -> str:
    """Clear the clipboard if nothing was copied since the snapshot; a newer copy is left alone."""
    return osascript(PASTEBOARD_CLEAR, str(change_count), os.environ.get("BW_VAULT_PASTEBOARD", ""))


def check_set_request(arguments: argparse.Namespace) -> None:
    """Reject a set request that cannot succeed before it syncs, reads the clipboard or prompts for Touch ID."""
    if arguments.selector == "totp":
        arguments.selector = "login.totp"
    check_writable(arguments.selector, arguments.hidden)
    if arguments.text is not None and not PLAIN_SELECTORS.fullmatch(arguments.selector):
        raise VaultError(
            "--text is only for name, login.username and login.uris[N].uri; "
            "send other values with --stdin or --from ITEM_ID:SELECTOR so they stay out of argv"
        )
    if arguments.text is not None and arguments.selector.startswith("login.uris"):
        check_inline_uri(arguments.text)
    if arguments.source is not None:
        source_id, _, source_selector = arguments.source.partition(":")
        if not source_selector:
            raise VaultError("--from takes ITEM_ID:SELECTOR")
        require_item_id(source_id)
        if source_selector.startswith("field:"):
            if not source_selector[len("field:") :]:
                raise VaultError("custom field name cannot be empty")
        elif source_selector != "totp":
            path_tokens(source_selector)
        if source_selector == "totp" and arguments.selector == "login.totp":
            raise VaultError("totp is the current code; copy the secret with --from SRC_ID:login.totp")
    if arguments.account is not None and arguments.selector != "login.totp":
        raise VaultError("--account applies to login.totp only")
    if arguments.stdin and sys.stdin.isatty():
        raise VaultError("--stdin reads a pipe; typed input would echo on screen, so pipe the value in or use --clipboard")


# bw-touch refuses piped input larger than this, so a bigger value cannot be saved anyway.
MAXIMUM_INPUT_BYTES = 4 * 1024 * 1024


def read_stdin_value() -> str:
    data = sys.stdin.buffer.read(MAXIMUM_INPUT_BYTES + 1)
    if len(data) > MAXIMUM_INPUT_BYTES:
        raise VaultError("the piped value is larger than bw-touch accepts (4 MiB)")
    try:
        value = data.decode("utf-8")
    except UnicodeDecodeError:
        raise VaultError("the piped value is not UTF-8 text") from None
    # Drop one line terminator only; a lone trailing "\r" can be part of the value.
    return value[:-2] if value.endswith("\r\n") else value[:-1] if value.endswith("\n") else value


def value_for_write(arguments: argparse.Namespace, binary: str) -> str:
    if arguments.text is not None:
        value = arguments.text
    elif arguments.clipboard:
        value = arguments.clipboard_snapshot[1]
    elif arguments.stdin:
        value = arguments.stdin_value
    else:
        source_id, _, source_selector = arguments.source.partition(":")
        value = resolve_value(binary, source_id, source_selector)
    if value == DECRYPT_FAILURE:
        raise VaultError("this is Bitwarden's placeholder for a value it could not decrypt; nothing was written")
    if arguments.selector == "login.totp":
        value = normalize_totp(value, arguments.account)
    if value == "" or (arguments.selector == "name" and not value.strip()):
        raise VaultError("refusing to write an empty value")
    return value


def write_json(value: Any) -> None:
    json.dump(value, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")


def normalize_command(arguments: list[str]) -> list[str]:
    command = arguments[1:] if arguments and arguments[0] == "--" else arguments
    if not command:
        raise VaultError("provide a child command after --")
    return command


def run_child(value: str, env_name: str | None, use_stdin: bool, arguments: list[str]) -> int:
    command = normalize_command(arguments)
    environment = clean_environment()
    standard_input: bytes | None = None
    if env_name is not None:
        if not ENV_NAME_RE.fullmatch(env_name):
            raise VaultError(f"invalid environment variable name: {env_name}")
        if "\x00" in value:
            raise VaultError("environment variables cannot contain NUL bytes")
        environment[env_name] = value
    elif use_stdin:
        standard_input = value.encode("utf-8") + b"\n"
    else:
        raise VaultError("choose --env NAME or --stdin")

    try:
        result = subprocess.run(
            command,
            input=standard_input,
            env=environment,
            check=False,
        )
    except OSError as error:
        raise VaultError(f"unable to execute child command: {error}") from error
    return result.returncode


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Low-disclosure Bitwarden access through bw-touch."
    )
    parser.add_argument(
        "--bw-touch",
        metavar="PATH",
        help=argparse.SUPPRESS,
    )
    commands = parser.add_subparsers(dest="command", required=True)

    search = commands.add_parser("search", help="find items and print metadata only")
    source = search.add_mutually_exclusive_group(required=True)
    source.add_argument("query", nargs="?", help="name, service, or account search")
    source.add_argument("--url", help="login URL match")

    inspect = commands.add_parser("inspect", help="list selectors without values")
    inspect.add_argument("item_id")
    fresh_help = "download the whole vault first, when a change made elsewhere has not shown up"
    inspect.add_argument("--fresh", action="store_true", help=fresh_help)

    read = commands.add_parser("read", help="print one explicitly requested value")
    read.add_argument("--fresh", action="store_true", help=fresh_help)
    read.add_argument("item_id")
    read.add_argument("selector")
    read.add_argument(
        "--reveal",
        action="store_true",
        help="confirm that writing the selected value to stdout is intended",
    )

    run = commands.add_parser("run", help="inject one value into one child process")
    run.add_argument("--fresh", action="store_true", help=fresh_help)
    run.add_argument("item_id")
    run.add_argument("selector")
    delivery = run.add_mutually_exclusive_group(required=True)
    delivery.add_argument("--env", metavar="NAME", help="set NAME only for the child")
    delivery.add_argument("--stdin", action="store_true", help="send value plus newline to stdin")
    run.add_argument("child", nargs=argparse.REMAINDER)

    create = commands.add_parser("create", help="create a login or secure-note item without secret values")
    create.add_argument("--type", choices=("login", "note"), default="login")
    create.add_argument("--name", required=True)
    create.add_argument("--username")
    create.add_argument("--uri", action="append", default=[], help="repeat for several URIs")
    create.add_argument("--allow-duplicate", action="store_true", help="create even if the exact name exists")

    set_ = commands.add_parser("set", help="write one value into an item; secrets never come from argv")
    set_.add_argument("item_id")
    set_.add_argument("selector", help="name, notes, login.username, login.password, login.totp, "
                      "login.uris[N].uri, field:NAME, or a card or identity field")
    source = set_.add_mutually_exclusive_group(required=True)
    source.add_argument("--stdin", action="store_true", help="read the value from stdin (one trailing newline dropped)")
    source.add_argument("--clipboard", action="store_true",
                        help="read the macOS clipboard once; clear it after a successful save if it still holds the value")
    source.add_argument("--from", dest="source", metavar="ITEM_ID:SELECTOR", help="copy a value from another item")
    source.add_argument("--text", help="non-secret value given inline (name, username, URI only)")
    set_.add_argument("--replace", action="store_true", help="allow overwriting a different existing value")
    set_.add_argument("--reset-autofill", action="store_true",
                      help="allow the edit to reset a login's own autofill-on-page-load choice")
    set_.add_argument("--hidden", action="store_true", help="create a new custom field as hidden")
    set_.add_argument("--account", help="pick one account from an authenticator export link (login.totp)")
    set_.add_argument("--keep-clipboard", action="store_true",
                      help="leave the clipboard as it is, for importing more accounts from the same export")

    commands.add_parser("sync", help="pull the latest vault data")
    commands.add_parser("lock", help="lock the vault and stop the bw-touch agent")
    return parser


def main() -> int:
    parser = build_parser()
    arguments = parser.parse_args()
    try:
        # bw-touch always uses the default profile, so a different one asked for here would be silently ignored.
        if os.environ.get("BITWARDENCLI_APPDATA_DIR") and arguments.command != "lock":
            raise VaultError("unset BITWARDENCLI_APPDATA_DIR: bw-touch works with the default Bitwarden CLI profile")
        binary = resolve_bw_touch(arguments.bw_touch)
        if arguments.command == "search":
            write_json(search_items(binary, arguments.query, arguments.url))
            return 0
        # Reject a malformed request before syncing, so it has no vault side effects such as a Touch ID prompt.
        if arguments.command in ("inspect", "read", "run", "set"):
            require_item_id(arguments.item_id)
        if arguments.command == "read" and not arguments.reveal:
            raise VaultError("read requires --reveal because it writes a vault value to stdout")
        if arguments.command == "set":
            check_set_request(arguments)
        if arguments.command == "run":
            # Everything after the selector is the child command; check it before the vault is touched.
            arguments.child = normalize_command(arguments.child)
            if arguments.child[0].startswith("-"):
                raise VaultError(f"helper options go before ITEM_ID; {arguments.child[0]} is not a command")
            if arguments.env is not None and not ENV_NAME_RE.fullmatch(arguments.env):
                raise VaultError(f"invalid environment variable name: {arguments.env}")
        if arguments.command in ("inspect", "read", "run"):
            try_sync(binary, arguments.fresh)
        if arguments.command == "inspect":
            write_json(inspect_item(get_item(binary, arguments.item_id)))
            return 0
        if arguments.command == "read":
            value = resolve_value(binary, arguments.item_id, arguments.selector)
            sys.stdout.write(value)
            if not value.endswith("\n"):
                sys.stdout.write("\n")
            return 0
        if arguments.command == "run":
            value = resolve_value(binary, arguments.item_id, arguments.selector)
            return run_child(value, arguments.env, arguments.stdin, arguments.child)
        if arguments.command == "create":
            write_json(create_item(binary, arguments.type, arguments.name, arguments.username,
                                   arguments.uri, arguments.allow_duplicate))
            return 0
        if arguments.command == "set":
            # Take the clipboard first, before a sync or Touch ID prompt gives the user time to copy something else.
            if arguments.clipboard:
                arguments.clipboard_snapshot = read_clipboard()
            # Likewise take piped input before the sync, so the item compared against is newer than the value.
            if arguments.stdin:
                arguments.stdin_value = read_stdin_value()
            # A value already in hand is checked before any vault call; one copied from another item is read after
            # the sync.
            value = value_for_write(arguments, binary) if arguments.source is None else None
            lock = write_lock()
            try:
                # A full sync before reading the source value or the destination item: a plain sync trusts the
                # Mac's clock to decide whether anything changed, and a write must not decide from a stale copy.
                run_bw(binary, ["sync", "--force"])
                if value is None:
                    value = value_for_write(arguments, binary)
                result = write_value(binary, arguments.item_id, arguments.selector, value,
                                     arguments.replace, arguments.hidden, arguments.reset_autofill)
            finally:
                os.close(lock)
            if arguments.clipboard and arguments.keep_clipboard:
                # Asked for when the same export still has other accounts to import.
                result["clipboard"] = "kept: --keep-clipboard"
            elif arguments.clipboard:
                # The value is already saved, so a cleanup failure is reported, not turned into a failed write.
                try:
                    result["clipboard"] = clear_clipboard_if(arguments.clipboard_snapshot[0])
                except VaultError as error:
                    result["clipboard"] = f"not cleared: {error}"
            write_json(result)
            return 0
        if arguments.command == "sync":
            sys.stdout.buffer.write(run_bw(binary, ["sync"]))
            return 0
        if arguments.command == "lock":
            sys.stdout.buffer.write(run_bw(binary, ["lock"]))
            return 0
        parser.error("unknown command")
    except VaultError as error:
        print(f"bw-vault: {error}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
