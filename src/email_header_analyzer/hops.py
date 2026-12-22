"""Parse Received headers into a chronological hop chain with delays."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import parsedate_to_datetime

from email_header_analyzer.models import Hop
from email_header_analyzer.parser import header_values

SLOW_HOP_SECONDS = 60.0

_FROM_RE = re.compile(
    r"\bfrom\s+(?P<from>.+?)(?=\s+by\s+|\s+with\s+|\s+id\s+|\s+for\s+|;|$)",
    re.IGNORECASE,
)
_BY_RE = re.compile(
    r"\bby\s+(?P<by>.+?)(?=\s+with\s+|\s+id\s+|\s+for\s+|\s+via\s+|;|$)",
    re.IGNORECASE,
)
_WITH_RE = re.compile(r"\bwith\s+(?P<protocol>[A-Za-z0-9/]+)", re.IGNORECASE)
_TLS_PROTOCOL_RE = re.compile(r"smtps|tls|ssl", re.IGNORECASE)
_TLS_COMMENT_RE = re.compile(r"\b(?:using\s+)?(?:TLS|SSL|STARTTLS)\b", re.IGNORECASE)
_HOST_TOKEN_RE = re.compile(
    r"\[(?:IPv6:)?(?P<ip>[^\]]+)\]|(?P<host>[A-Za-z0-9._:-]+)",
    re.IGNORECASE,
)


def _primary_host(clause: str | None) -> str | None:
    if not clause:
        return None
    text = " ".join(clause.split())
    if not text:
        return None
    first = text.split(" ", 1)[0].strip("()<>")
    if first and first.lower() not in {"unknown", "localhost"}:
        return first
    match = _HOST_TOKEN_RE.search(text)
    if not match:
        return first or None
    return match.group("host") or match.group("ip")


def _parse_timestamp(raw: str | None) -> datetime | None:
    if not raw:
        return None
    candidate = raw.strip()
    # Drop trailing comments such as "(UTC)" that some MTAs append.
    candidate = re.sub(r"\s+\([^)]*\)\s*$", "", candidate)
    try:
        parsed = parsedate_to_datetime(candidate)
    except (TypeError, ValueError, IndexError):
        return None
    if parsed is None:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _format_timestamp(value: datetime | None) -> str | None:
    if value is None:
        return None
    return value.isoformat()


def parse_received_header(raw: str, index: int) -> tuple[Hop, datetime | None]:
    """Parse a single Received header. Index is filled in later."""
    text = " ".join(raw.split())
    timestamp_raw = None
    body = text
    if ";" in text:
        body, timestamp_raw = text.rsplit(";", 1)
        timestamp_raw = timestamp_raw.strip() or None
        body = body.strip()

    from_match = _FROM_RE.search(body)
    by_match = _BY_RE.search(body)
    with_match = _WITH_RE.search(body)
    protocol = with_match.group("protocol") if with_match else None
    tls = bool((protocol and _TLS_PROTOCOL_RE.search(protocol)) or _TLS_COMMENT_RE.search(text))
    parsed_time = _parse_timestamp(timestamp_raw)
    hop = Hop(
        index=index,
        from_host=_primary_host(from_match.group("from") if from_match else None),
        by_host=_primary_host(by_match.group("by") if by_match else None),
        protocol=protocol,
        tls=tls,
        timestamp=_format_timestamp(parsed_time),
        timestamp_raw=timestamp_raw,
        delay_seconds=None,
        clock_skew=False,
        slow=False,
        raw=raw,
    )
    return hop, parsed_time


def extract_hops(message: EmailMessage) -> tuple[list[Hop], float | None]:
    """Return hops origin → recipient and total transit seconds."""
    received = header_values(message, "Received")
    # MTAs prepend Received, so reverse to chronological order.
    chronological = list(reversed(received))
    parsed: list[tuple[Hop, datetime | None]] = [
        parse_received_header(raw, index=0) for raw in chronological
    ]

    hops: list[Hop] = []
    previous_time: datetime | None = None
    first_time: datetime | None = None
    last_time: datetime | None = None

    for position, (hop, parsed_time) in enumerate(parsed, start=1):
        delay: float | None = None
        clock_skew = False
        slow = False
        if parsed_time is not None:
            if first_time is None:
                first_time = parsed_time
            last_time = parsed_time
            if previous_time is not None:
                delay = (parsed_time - previous_time).total_seconds()
                clock_skew = delay < 0
                slow = delay > SLOW_HOP_SECONDS
            previous_time = parsed_time
        hops.append(
            Hop(
                index=position,
                from_host=hop.from_host,
                by_host=hop.by_host,
                protocol=hop.protocol,
                tls=hop.tls,
                timestamp=hop.timestamp,
                timestamp_raw=hop.timestamp_raw,
                delay_seconds=delay,
                clock_skew=clock_skew,
                slow=slow,
                raw=hop.raw,
            )
        )

    total: float | None = None
    if first_time is not None and last_time is not None and len(hops) >= 1:
        total = (last_time - first_time).total_seconds()
    return hops, total
