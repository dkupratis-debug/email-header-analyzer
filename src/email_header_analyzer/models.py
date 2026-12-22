"""Structured results produced by header analysis."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

AUTH_RESULTS = (
    "pass",
    "fail",
    "softfail",
    "neutral",
    "temperror",
    "permerror",
    "none",
)

SEVERITIES = ("info", "warning", "high")


@dataclass(frozen=True)
class AuthCheck:
    """One SPF, DKIM, or DMARC verdict with source context."""

    mechanism: str
    result: str
    domain: str | None = None
    detail: str | None = None
    source: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class DkimSignature:
    """Fields extracted from a DKIM-Signature header."""

    domain: str | None
    selector: str | None
    algorithm: str | None
    identity: str | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Hop:
    """One Received hop in chronological order (origin → recipient)."""

    index: int
    from_host: str | None
    by_host: str | None
    protocol: str | None
    tls: bool
    timestamp: str | None
    timestamp_raw: str | None
    delay_seconds: float | None
    clock_skew: bool
    slow: bool
    raw: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Finding:
    """A spoofing, authentication, or routing anomaly."""

    code: str
    severity: str
    title: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AnalysisResult:
    """Complete analysis of one message."""

    overview: dict[str, str | None]
    authentication: dict[str, Any]
    hops: list[Hop] = field(default_factory=list)
    total_transit_seconds: float | None = None
    findings: list[Finding] = field(default_factory=list)
    verdict: str = "clean"
    verdict_summary: str = ""

    @property
    def high_severity_count(self) -> int:
        return sum(1 for finding in self.findings if finding.severity == "high")

    def to_dict(self) -> dict[str, Any]:
        return {
            "overview": self.overview,
            "authentication": self.authentication,
            "hops": [hop.to_dict() for hop in self.hops],
            "total_transit_seconds": self.total_transit_seconds,
            "findings": [finding.to_dict() for finding in self.findings],
            "verdict": self.verdict,
            "verdict_summary": self.verdict_summary,
            "high_severity_count": self.high_severity_count,
        }
