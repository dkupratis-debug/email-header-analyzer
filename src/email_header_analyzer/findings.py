"""Spoofing, authentication, and routing anomaly detection."""

from __future__ import annotations

import re

from email_header_analyzer.models import Finding, Hop

_EMAIL_IN_TEXT_RE = re.compile(
    r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
    re.IGNORECASE,
)
_DOMAIN_IN_TEXT_RE = re.compile(
    r"\b(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+[A-Z]{2,}\b",
    re.IGNORECASE,
)

_FAILING = {"fail", "permerror"}
_WEAK = {"softfail", "temperror", "neutral"}


def _auth_findings(authentication: dict) -> list[Finding]:
    findings: list[Finding] = []
    labels = {"spf": "SPF", "dkim": "DKIM", "dmarc": "DMARC"}
    for mechanism, label in labels.items():
        check = authentication[mechanism]
        result = check["result"]
        domain = check.get("domain") or "unknown domain"
        source = check.get("source") or "no auth header"
        if result in _FAILING:
            findings.append(
                Finding(
                    code=f"{mechanism}_{result}",
                    severity="high",
                    title=f"{label} {result}",
                    detail=f"{label} result is {result} for {domain} ({source}).",
                )
            )
        elif result in _WEAK:
            findings.append(
                Finding(
                    code=f"{mechanism}_{result}",
                    severity="warning",
                    title=f"{label} {result}",
                    detail=f"{label} result is {result} for {domain} ({source}).",
                )
            )
        elif result == "none":
            findings.append(
                Finding(
                    code=f"{mechanism}_missing",
                    severity="warning",
                    title=f"{label} result missing",
                    detail=f"No usable {label} verdict was found ({source}).",
                )
            )
    return findings


def _alignment_findings(overview: dict[str, str | None]) -> list[Finding]:
    findings: list[Finding] = []
    from_domain = overview.get("from_domain")
    return_domain = overview.get("return_path_domain")
    reply_domain = overview.get("reply_to_domain")

    if from_domain and return_domain and from_domain != return_domain:
        findings.append(
            Finding(
                code="from_return_path_mismatch",
                severity="high",
                title="From and Return-Path domains differ",
                detail=(
                    f"From domain {from_domain} does not match Return-Path domain {return_domain}."
                ),
            )
        )
    if from_domain and reply_domain and from_domain != reply_domain:
        findings.append(
            Finding(
                code="from_reply_to_mismatch",
                severity="warning",
                title="From and Reply-To domains differ",
                detail=(
                    f"From domain {from_domain} does not match Reply-To domain {reply_domain}."
                ),
            )
        )
    return findings


def _display_name_findings(overview: dict[str, str | None]) -> list[Finding]:
    findings: list[Finding] = []
    display = overview.get("from_display_name") or ""
    from_addr = (overview.get("from_address") or "").lower()
    from_domain = overview.get("from_domain")
    if not display:
        return findings

    embedded_emails = [match.group(0).lower() for match in _EMAIL_IN_TEXT_RE.finditer(display)]
    mismatched_emails = [addr for addr in embedded_emails if addr != from_addr]
    if mismatched_emails:
        findings.append(
            Finding(
                code="display_name_email_spoof",
                severity="high",
                title="Display name contains a different email address",
                detail=(
                    f"From display name {display!r} embeds {', '.join(mismatched_emails)} "
                    f"while the mailbox is {from_addr or 'missing'}."
                ),
            )
        )

    if from_domain:
        embedded_domains = {
            match.group(0).lower() for match in _DOMAIN_IN_TEXT_RE.finditer(display)
        }
        foreign = sorted(
            domain
            for domain in embedded_domains
            if domain != from_domain and not from_domain.endswith("." + domain)
        )
        # Email addresses already covered above also contain domains; keep this
        # finding when a brand/domain token is present without requiring '@'.
        if foreign and not mismatched_emails:
            findings.append(
                Finding(
                    code="display_name_domain_mismatch",
                    severity="warning",
                    title="Display name embeds a mismatched domain",
                    detail=(
                        f"From display name {display!r} mentions {', '.join(foreign)} "
                        f"but the mailbox domain is {from_domain}."
                    ),
                )
            )
        elif foreign and mismatched_emails:
            findings.append(
                Finding(
                    code="display_name_domain_mismatch",
                    severity="info",
                    title="Display name domain does not match mailbox domain",
                    detail=(
                        f"From display name mentions {', '.join(foreign)}; "
                        f"mailbox domain is {from_domain}."
                    ),
                )
            )
    return findings


def _hop_findings(hops: list[Hop]) -> list[Finding]:
    findings: list[Finding] = []
    if not hops:
        findings.append(
            Finding(
                code="missing_received",
                severity="warning",
                title="No Received headers",
                detail="The message has no Received hop chain to reconstruct routing.",
            )
        )
        return findings

    for hop in hops:
        if hop.timestamp is None and hop.timestamp_raw:
            findings.append(
                Finding(
                    code="malformed_hop_timestamp",
                    severity="info",
                    title=f"Hop {hop.index} has an unreadable timestamp",
                    detail=f"Could not parse Received timestamp {hop.timestamp_raw!r}.",
                )
            )
        if hop.slow and hop.delay_seconds is not None:
            findings.append(
                Finding(
                    code="slow_hop",
                    severity="warning",
                    title=f"Slow hop {hop.index}",
                    detail=(
                        f"Hop {hop.index} ({hop.from_host or '?'} → {hop.by_host or '?'}) "
                        f"took {hop.delay_seconds:.0f}s, above the 60s threshold."
                    ),
                )
            )
        if hop.clock_skew and hop.delay_seconds is not None:
            findings.append(
                Finding(
                    code="clock_skew",
                    severity="warning",
                    title=f"Clock skew on hop {hop.index}",
                    detail=(
                        f"Hop {hop.index} timestamp moved backwards by "
                        f"{abs(hop.delay_seconds):.0f}s relative to the previous hop."
                    ),
                )
            )
    return findings


def collect_findings(
    overview: dict[str, str | None],
    authentication: dict,
    hops: list[Hop],
) -> list[Finding]:
    findings = []
    findings.extend(_alignment_findings(overview))
    findings.extend(_display_name_findings(overview))
    findings.extend(_auth_findings(authentication))
    findings.extend(_hop_findings(hops))
    severity_rank = {"high": 0, "warning": 1, "info": 2}
    findings.sort(key=lambda item: (severity_rank.get(item.severity, 9), item.code, item.title))
    return findings


def verdict_for(findings: list[Finding]) -> tuple[str, str]:
    high = sum(1 for finding in findings if finding.severity == "high")
    warnings = sum(1 for finding in findings if finding.severity == "warning")
    if high:
        return (
            "suspicious",
            (f"{high} high-severity finding(s) indicate spoofing or authentication failure."),
        )
    if warnings:
        return (
            "attention",
            (
                f"{warnings} warning(s) found; review authentication and routing "
                "before trusting the message."
            ),
        )
    return "clean", "Authentication passed and no spoofing or routing anomalies were found."
