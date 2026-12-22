"""Load a message and extract decoded header values."""

from __future__ import annotations

import sys
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from pathlib import Path


def read_source(path: str) -> bytes:
    """Read raw message bytes from a file path or stdin (`-`)."""
    if path == "-":
        return sys.stdin.buffer.read()
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"No such file: {path}")
    return file_path.read_bytes()


def parse_message(raw: bytes) -> EmailMessage:
    """Parse RFC 5322 bytes, including header-only files."""
    return BytesParser(policy=policy.default).parsebytes(raw)


def header_values(message: EmailMessage, name: str) -> list[str]:
    """Return unfolded, decoded values for a header name."""
    values: list[str] = []
    for value in message.get_all(name, failobj=[]):
        text = " ".join(str(value).split())
        if text:
            values.append(text)
    return values


def first_header(message: EmailMessage, name: str) -> str | None:
    values = header_values(message, name)
    return values[0] if values else None


def extract_address(header_value: str | None) -> tuple[str | None, str | None]:
    """Return (display_name, addr_spec) from a mailbox header."""
    if not header_value:
        return None, None
    display, addr = parseaddr(header_value)
    display = display.strip() or None
    addr = addr.strip() or None
    if addr and "@" not in addr:
        # parseaddr can return a bare token; treat as missing mailbox.
        if not display:
            display = addr
        addr = None
    return display, addr


def extract_addresses(header_value: str | None) -> list[str]:
    if not header_value:
        return []
    return [addr for _, addr in getaddresses([header_value]) if addr]


def domain_of(address: str | None) -> str | None:
    if not address or "@" not in address:
        return None
    domain = address.rsplit("@", 1)[1].strip().strip(">").lower()
    return domain or None


def normalize_return_path(value: str | None) -> str | None:
    if not value:
        return None
    stripped = value.strip()
    if stripped in {"<>", ""}:
        return None
    _, addr = extract_address(stripped)
    if addr:
        return addr
    return stripped.strip("<>") or None
