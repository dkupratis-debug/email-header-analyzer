"""Human-readable and JSON reports."""

from __future__ import annotations

import json
from typing import Any

from email_header_analyzer.models import AnalysisResult, Hop


def _dash(value: Any) -> str:
    if value is None or value == "":
        return "—"
    return str(value)


def _format_delay(seconds: float | None) -> str:
    if seconds is None:
        return "—"
    sign = "-" if seconds < 0 else ""
    magnitude = abs(seconds)
    if magnitude < 60:
        rendered = f"{magnitude:.1f}s" if magnitude % 1 else f"{int(magnitude)}s"
        return f"{sign}{rendered}"
    minutes, rem = divmod(magnitude, 60)
    if minutes < 60:
        return f"{sign}{int(minutes)}m {int(rem)}s"
    hours, minutes = divmod(int(minutes), 60)
    return f"{sign}{hours}h {minutes}m {int(rem)}s"


def _table(headers: list[str], rows: list[list[str]]) -> str:
    widths = [len(header) for header in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(cell))
    header_line = "  ".join(header.ljust(widths[i]) for i, header in enumerate(headers))
    rule = "  ".join("-" * widths[i] for i in range(len(headers)))
    body = ["  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)) for row in rows]
    return "\n".join([header_line, rule, *body] if rows else [header_line, rule, "(none)"])


def _hop_rows(hops: list[Hop]) -> list[list[str]]:
    rows: list[list[str]] = []
    for hop in hops:
        flags = []
        if hop.slow:
            flags.append("slow")
        if hop.clock_skew:
            flags.append("skew")
        rows.append(
            [
                str(hop.index),
                _dash(hop.from_host),
                _dash(hop.by_host),
                _dash(hop.protocol),
                "yes" if hop.tls else "no",
                _dash(hop.timestamp),
                _format_delay(hop.delay_seconds),
                ",".join(flags) if flags else "",
            ]
        )
    return rows


def _wrap(text: str, width: int = 88) -> list[str]:
    words = text.split()
    if not words:
        return [""]
    lines: list[str] = []
    current = words[0]
    for word in words[1:]:
        if len(current) + 1 + len(word) <= width:
            current = f"{current} {word}"
        else:
            lines.append(current)
            current = word
    lines.append(current)
    return lines


def render_text(result: AnalysisResult) -> str:
    overview = result.overview
    auth = result.authentication
    lines = [
        "Email Header Analyzer",
        "=====================",
        "",
        "Message Overview",
        "----------------",
        f"{'From':<12}: {_dash(overview.get('from'))}",
        f"{'To':<12}: {_dash(overview.get('to'))}",
        f"{'Subject':<12}: {_dash(overview.get('subject'))}",
        f"{'Date':<12}: {_dash(overview.get('date'))}",
        f"{'Message-ID':<12}: {_dash(overview.get('message_id'))}",
        f"{'Return-Path':<12}: {_dash(overview.get('return_path'))}",
        f"{'Reply-To':<12}: {_dash(overview.get('reply_to'))}",
        "",
        "Authentication",
        "--------------",
    ]

    auth_rows = []
    for mechanism in ("spf", "dkim", "dmarc"):
        check = auth[mechanism]
        auth_rows.append(
            [
                mechanism.upper(),
                _dash(check.get("result")),
                _dash(check.get("domain")),
                _dash(check.get("source")),
                _dash(check.get("detail")),
            ]
        )
    lines.append(_table(["Check", "Result", "Domain", "Source", "Detail"], auth_rows))

    signatures = auth.get("dkim_signatures") or []
    if signatures:
        lines.append("")
        lines.append("DKIM signatures:")
        for signature in signatures:
            lines.append(
                "  d={domain} s={selector} a={algorithm}".format(
                    domain=_dash(signature.get("domain")),
                    selector=_dash(signature.get("selector")),
                    algorithm=_dash(signature.get("algorithm")),
                )
            )

    lines.extend(
        [
            "",
            "Delivery Hops (origin → recipient)",
            "----------------------------------",
        ]
    )
    hop_headers = ["#", "From", "By", "Proto", "TLS", "Timestamp", "Delay", "Flags"]
    lines.append(_table(hop_headers, _hop_rows(result.hops)))
    lines.append("")
    lines.append(
        f"Hops: {len(result.hops)}    Total transit: {_format_delay(result.total_transit_seconds)}"
    )

    lines.extend(["", "Findings", "--------"])
    if result.findings:
        for finding in result.findings:
            lines.append(f"[{finding.severity.upper()}] {finding.code}")
            lines.append(f"  {finding.title}")
            for wrapped in _wrap(finding.detail):
                lines.append(f"  {wrapped}")
            lines.append("")
        if lines[-1] == "":
            lines.pop()
    else:
        lines.append("(none)")

    lines.extend(
        [
            "",
            "Verdict",
            "-------",
            f"{result.verdict.upper()} — {result.verdict_summary}",
            "",
        ]
    )
    return "\n".join(lines)


def render_json(result: AnalysisResult) -> str:
    return json.dumps(result.to_dict(), indent=2, sort_keys=False) + "\n"
