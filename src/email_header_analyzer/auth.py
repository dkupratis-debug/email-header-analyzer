"""Parse SPF, DKIM, and DMARC verdicts from authentication headers."""

from __future__ import annotations

import re
from email.message import EmailMessage

from email_header_analyzer.models import AUTH_RESULTS, AuthCheck, DkimSignature
from email_header_analyzer.parser import header_values

_RESULT_RE = re.compile(
    r"\b(?P<mech>spf|dkim|dmarc)\s*=\s*(?P<result>[a-z]+)",
    re.IGNORECASE,
)
_PROP_RE = re.compile(
    r"\b(?P<key>smtp\.mailfrom|smtp\.helo|header\.d|header\.i|header\.from|"
    r"header\.b|header\.s|envelope-from)\s*=\s*(?P<value>[^\s;]+)",
    re.IGNORECASE,
)
_RECEIVED_SPF_RE = re.compile(
    r"^\s*(?P<result>pass|fail|softfail|neutral|none|temperror|permerror)\b",
    re.IGNORECASE,
)
_DKIM_TAG_RE = re.compile(r"\b(?P<tag>[a-z]+)\s*=\s*(?P<value>[^;]+)", re.IGNORECASE)
_COMMENT_RE = re.compile(r"\((?:[^()]|\([^()]*\))*\)")


def _normalize_result(value: str | None) -> str:
    if not value:
        return "none"
    lowered = value.strip().lower()
    return lowered if lowered in AUTH_RESULTS else "none"


def _strip_comments(value: str) -> str:
    previous = None
    current = value
    while previous != current:
        previous = current
        current = _COMMENT_RE.sub(" ", current)
    return current


def _properties(segment: str) -> dict[str, str]:
    props: dict[str, str] = {}
    for match in _PROP_RE.finditer(segment):
        props[match.group("key").lower()] = match.group("value").strip().strip('"')
    return props


def _domain_from_props(mechanism: str, props: dict[str, str]) -> str | None:
    if mechanism == "spf":
        mailfrom = props.get("smtp.mailfrom") or props.get("envelope-from")
        if mailfrom:
            if "@" in mailfrom:
                return mailfrom.rsplit("@", 1)[1].lower()
            return mailfrom.lower()
        helo = props.get("smtp.helo")
        return helo.lower() if helo else None
    if mechanism == "dkim":
        domain = props.get("header.d")
        if domain:
            return domain.lower()
        identity = props.get("header.i")
        if identity and "@" in identity:
            return identity.rsplit("@", 1)[1].lower()
        return identity.lower() if identity else None
    header_from = props.get("header.from")
    return header_from.lower() if header_from else None


def _detail_from_props(props: dict[str, str]) -> str | None:
    if not props:
        return None
    return "; ".join(f"{key}={value}" for key, value in props.items())


def parse_authentication_results(header: str, source: str) -> list[AuthCheck]:
    """Extract method=result clauses from Authentication-Results style headers."""
    cleaned = _strip_comments(header)
    checks: list[AuthCheck] = []
    matches = list(_RESULT_RE.finditer(cleaned))
    for index, match in enumerate(matches):
        start = match.end()
        end = matches[index + 1].start() if index + 1 < len(matches) else len(cleaned)
        props = _properties(cleaned[start:end])
        mechanism = match.group("mech").lower()
        checks.append(
            AuthCheck(
                mechanism=mechanism,
                result=_normalize_result(match.group("result")),
                domain=_domain_from_props(mechanism, props),
                detail=_detail_from_props(props),
                source=source,
            )
        )
    return checks


def parse_received_spf(header: str) -> AuthCheck:
    match = _RECEIVED_SPF_RE.search(header)
    result = _normalize_result(match.group("result") if match else None)
    props = _properties(header)
    comment_match = re.search(r"\((?P<comment>.*)\)", header)
    detail_parts = []
    if comment_match:
        detail_parts.append(comment_match.group("comment").strip())
    prop_detail = _detail_from_props(props)
    if prop_detail:
        detail_parts.append(prop_detail)
    return AuthCheck(
        mechanism="spf",
        result=result,
        domain=_domain_from_props("spf", props),
        detail="; ".join(detail_parts) or None,
        source="Received-SPF",
    )


def parse_dkim_signature(header: str) -> DkimSignature:
    tags = {
        match.group("tag").lower(): match.group("value").strip()
        for match in _DKIM_TAG_RE.finditer(header)
    }
    identity = tags.get("i")
    domain = tags.get("d")
    return DkimSignature(
        domain=domain.lower() if domain else None,
        selector=tags.get("s"),
        algorithm=tags.get("a"),
        identity=identity,
    )


def _first_result(checks: list[AuthCheck], mechanism: str) -> AuthCheck | None:
    for check in checks:
        if check.mechanism == mechanism:
            return check
    return None


def summarize_authentication(message: EmailMessage) -> dict:
    """Build SPF/DKIM/DMARC verdicts from all supported auth headers."""
    auth_headers = header_values(message, "Authentication-Results")
    arc_headers = header_values(message, "ARC-Authentication-Results")
    received_spf_headers = header_values(message, "Received-SPF")
    dkim_headers = header_values(message, "DKIM-Signature")

    parsed_auth: list[AuthCheck] = []
    for header in auth_headers:
        parsed_auth.extend(parse_authentication_results(header, "Authentication-Results"))

    parsed_arc: list[AuthCheck] = []
    for header in arc_headers:
        parsed_arc.extend(parse_authentication_results(header, "ARC-Authentication-Results"))

    received_spf = [parse_received_spf(header) for header in received_spf_headers]
    signatures = [parse_dkim_signature(header) for header in dkim_headers]

    spf = (
        _first_result(parsed_auth, "spf")
        or _first_result(parsed_arc, "spf")
        or (received_spf[0] if received_spf else None)
        or AuthCheck(mechanism="spf", result="none", detail="No SPF result headers found")
    )
    dkim = (
        _first_result(parsed_auth, "dkim")
        or _first_result(parsed_arc, "dkim")
        or AuthCheck(
            mechanism="dkim",
            result="none",
            domain=signatures[0].domain if signatures else None,
            detail=(
                "DKIM-Signature present but no verification result"
                if signatures
                else "No DKIM result headers found"
            ),
        )
    )
    dmarc = (
        _first_result(parsed_auth, "dmarc")
        or _first_result(parsed_arc, "dmarc")
        or AuthCheck(mechanism="dmarc", result="none", detail="No DMARC result headers found")
    )

    return {
        "spf": spf.to_dict(),
        "dkim": dkim.to_dict(),
        "dmarc": dmarc.to_dict(),
        "authentication_results": auth_headers,
        "arc_authentication_results": arc_headers,
        "received_spf": received_spf_headers,
        "dkim_signatures": [signature.to_dict() for signature in signatures],
        "parsed_checks": [check.to_dict() for check in parsed_auth + parsed_arc + received_spf],
    }
