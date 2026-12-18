"""Explainable risk scoring and verdict determination.

Scoring algorithm (see docs/DETECTION_ENGINE.md):

1. Each non-INFO finding gets a base score from severity and confidence:
       LOW=4, MEDIUM=10, HIGH=22, CRITICAL=40
   multiplied by confidence: LOW=0.5, MEDIUM=0.8, HIGH=1.0.
2. Evidence quality: a finding whose evidence spans at least two distinct
   locations gets a 10% bonus.
3. Independent indicators: the summed base score is multiplied by
   1 + 0.1 * (n - 1), capped at 1.5, where n is the number of non-INFO findings.
   Rules already encode relationships between indicators; this factor only
   rewards corroboration by multiple independent findings.
4. The final score is capped at 100.

Verdict rules:
   MALICIOUS    any CRITICAL finding with confidence MEDIUM or HIGH,
                or risk score >= 60.
   SUSPICIOUS   any MEDIUM-or-higher finding, or risk score >= 8.
   CLEAN        coverage is FULL and neither rule above applies.
   INCONCLUSIVE coverage is not FULL and neither rule above applies.
"""

from __future__ import annotations

from collections.abc import Iterable

from ratscan.models import VERDICT_ORDER, Confidence, Finding, Severity, Verdict

SEVERITY_WEIGHTS = {
    Severity.INFO: 0.0,
    Severity.LOW: 4.0,
    Severity.MEDIUM: 10.0,
    Severity.HIGH: 22.0,
    Severity.CRITICAL: 40.0,
}
CONFIDENCE_MULTIPLIERS = {
    Confidence.LOW: 0.5,
    Confidence.MEDIUM: 0.8,
    Confidence.HIGH: 1.0,
}
MALICIOUS_SCORE_THRESHOLD = 60
SUSPICIOUS_SCORE_THRESHOLD = 8
MAX_INDEPENDENCE_BONUS = 0.5
EVIDENCE_LOCATION_BONUS = 1.1


def score_findings(
    findings: Iterable[Finding], coverage: str = "full"
) -> tuple[int, Verdict, Confidence, str]:
    """Assign per-finding scores and return (risk_score, verdict, confidence, coverage)."""
    items = list(findings)
    scored = [finding for finding in items if finding.severity != Severity.INFO]
    for finding in items:
        finding.score = 0.0
    base_total = 0.0
    for finding in scored:
        base = SEVERITY_WEIGHTS[finding.severity] * CONFIDENCE_MULTIPLIERS[finding.confidence]
        locations = {item.location for item in finding.evidence if item.location}
        if len(locations) >= 2:
            base *= EVIDENCE_LOCATION_BONUS
        finding.score = round(base, 2)
        base_total += finding.score
    count = len(scored)
    if count > 1:
        independence = min(1 + 0.1 * (count - 1), 1 + MAX_INDEPENDENCE_BONUS)
    else:
        independence = 1.0
    score = int(round(min(100.0, base_total * independence)))

    critical_confirmed = any(
        finding.severity == Severity.CRITICAL and finding.confidence.rank >= Confidence.MEDIUM.rank
        for finding in scored
    )
    if critical_confirmed or score >= MALICIOUS_SCORE_THRESHOLD:
        verdict = Verdict.MALICIOUS
    elif score >= SUSPICIOUS_SCORE_THRESHOLD or any(
        finding.severity.rank >= Severity.MEDIUM.rank for finding in scored
    ):
        verdict = Verdict.SUSPICIOUS
    elif coverage == "full":
        verdict = Verdict.CLEAN
    else:
        verdict = Verdict.INCONCLUSIVE

    if coverage == "full":
        confidence = Confidence.HIGH
    elif coverage == "partial":
        confidence = Confidence.MEDIUM
    elif coverage == "basic":
        confidence = Confidence.LOW
    else:
        confidence = Confidence.LOW
    if verdict == Verdict.MALICIOUS and critical_confirmed:
        # A confirmed critical finding is a strong conclusion even with partial coverage.
        confidence = Confidence.HIGH if coverage in ("full", "partial") else confidence
    return score, verdict, confidence, coverage


def overall_verdict(verdicts: Iterable[Verdict]) -> Verdict:
    """Return the worst verdict in a collection."""
    items = list(verdicts)
    if not items:
        return Verdict.INCONCLUSIVE
    return max(items, key=lambda verdict: VERDICT_ORDER.get(verdict, 0))


def recommend_actions(findings: list[Finding], verdict: Verdict) -> list[str]:
    """Build user-facing recommended actions from findings and verdict."""
    actions: list[str] = []
    ordered = sorted(findings, key=lambda item: (-item.severity.rank, -item.score))
    if verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS):
        actions.append(
            "Do not run or install this file. Quarantine it and verify that it came from an official, trusted source."
        )
    for finding in ordered:
        if finding.remediation and finding.remediation not in actions:
            actions.append(finding.remediation)
        if len(actions) >= 8:
            break
    if verdict == Verdict.MALICIOUS:
        actions.append(
            "If this file was already run, disconnect from the network and rotate affected passwords, tokens and sessions."
        )
    elif verdict == Verdict.SUSPICIOUS:
        actions.append(
            "Treat the file as untrusted until it can be reviewed by a trusted analyst or scanned with additional engines."
        )
    elif verdict == Verdict.INCONCLUSIVE:
        actions.append(
            "Do not treat this result as safe. Check the file manually, scan it with another engine, or submit it to a sandbox."
        )
    elif verdict == Verdict.CLEAN:
        actions.append(
            "No malicious indicators were found by static analysis. This is not proof of safety; keep the file's source trustworthy and rescan after updates."
        )
    elif verdict == Verdict.ERROR:
        actions.append("Check that the file is readable and retry the scan.")
    # De-duplicate while preserving order.
    unique: list[str] = []
    for action in actions:
        if action not in unique:
            unique.append(action)
    return unique[:10]
