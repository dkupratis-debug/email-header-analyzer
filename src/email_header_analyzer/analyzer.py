"""Orchestrate parsing and analysis of a raw email message."""

from __future__ import annotations

from email_header_analyzer.auth import summarize_authentication
from email_header_analyzer.findings import collect_findings, verdict_for
from email_header_analyzer.hops import extract_hops
from email_header_analyzer.models import AnalysisResult
from email_header_analyzer.parser import (
    domain_of,
    extract_address,
    first_header,
    normalize_return_path,
    parse_message,
)


def _overview(message) -> dict[str, str | None]:
    from_header = first_header(message, "From")
    display, from_addr = extract_address(from_header)
    return_path = normalize_return_path(first_header(message, "Return-Path"))
    reply_header = first_header(message, "Reply-To")
    _, reply_addr = extract_address(reply_header)
    to_header = first_header(message, "To")
    return {
        "from": from_header,
        "from_display_name": display,
        "from_address": from_addr,
        "from_domain": domain_of(from_addr),
        "to": to_header,
        "subject": first_header(message, "Subject"),
        "date": first_header(message, "Date"),
        "message_id": first_header(message, "Message-ID"),
        "return_path": return_path,
        "return_path_domain": domain_of(return_path),
        "reply_to": reply_addr or reply_header,
        "reply_to_domain": domain_of(reply_addr),
    }


def analyze_message(raw: bytes | str) -> AnalysisResult:
    """Analyze a raw RFC 5322 message or header block."""
    if isinstance(raw, str):
        raw = raw.encode("utf-8", errors="replace")
    message = parse_message(raw)
    overview = _overview(message)
    authentication = summarize_authentication(message)
    hops, total_transit = extract_hops(message)
    findings = collect_findings(overview, authentication, hops)
    verdict, summary = verdict_for(findings)
    return AnalysisResult(
        overview=overview,
        authentication=authentication,
        hops=hops,
        total_transit_seconds=total_transit,
        findings=findings,
        verdict=verdict,
        verdict_summary=summary,
    )


def analyze_headers(raw: bytes | str) -> AnalysisResult:
    """Alias for analyze_message; header-only files are supported."""
    return analyze_message(raw)
