"""Shared data models for scan findings, verdicts and reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

SCANNER_NAME = "RATScan"
REPORT_SCHEMA_VERSION = "1.0"


class Severity(StrEnum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]


_SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class Confidence(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"

    @property
    def rank(self) -> int:
        return _CONFIDENCE_RANK[self]


_CONFIDENCE_RANK = {Confidence.LOW: 0, Confidence.MEDIUM: 1, Confidence.HIGH: 2}


class Verdict(StrEnum):
    CLEAN = "CLEAN"
    SUSPICIOUS = "SUSPICIOUS"
    MALICIOUS = "MALICIOUS"
    INCONCLUSIVE = "INCONCLUSIVE"
    ERROR = "ERROR"


# Worst-first ordering used when a collection of files is summarised.
VERDICT_ORDER = {
    Verdict.CLEAN: 0,
    Verdict.INCONCLUSIVE: 1,
    Verdict.ERROR: 2,
    Verdict.SUSPICIOUS: 3,
    Verdict.MALICIOUS: 4,
}

SEVERITIES = tuple(Severity)
CONFIDENCES = tuple(Confidence)
VERDICTS = tuple(Verdict)


@dataclass
class Evidence:
    """One concrete observation that supports a finding."""

    summary: str
    location: str = ""
    detail: str = ""
    kind: str = "indicator"

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": self.summary,
            "location": self.location,
            "detail": self.detail,
            "kind": self.kind,
        }


@dataclass
class Finding:
    """A rule match or direct analyzer observation."""

    rule_id: str
    name: str
    category: str
    severity: Severity
    confidence: Confidence
    explanation: str
    remediation: str = ""
    evidence: list[Evidence] = field(default_factory=list)
    location: str = ""
    class_name: str = ""
    method: str = ""
    score: float = 0.0
    source: str = "ratscan"
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.rule_id,
            "name": self.name,
            "category": self.category,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "explanation": self.explanation,
            "remediation": self.remediation,
            "evidence": [item.to_dict() for item in self.evidence],
            "location": self.location,
            "class": self.class_name,
            "method": self.method,
            "score": round(self.score, 2),
            "source": self.source,
            "tags": list(self.tags),
        }


def severity_breakdown(findings: list[Finding]) -> dict[str, int]:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for finding in findings:
        counts[finding.severity.value] = counts.get(finding.severity.value, 0) + 1
    return counts
