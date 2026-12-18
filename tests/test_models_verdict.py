from __future__ import annotations

import pytest

from ratscan.models import Confidence, Evidence, Finding, Severity, Verdict, severity_breakdown
from ratscan.verdict import (
    MALICIOUS_SCORE_THRESHOLD,
    overall_verdict,
    recommend_actions,
    score_findings,
)


def make_finding(
    severity: Severity = Severity.MEDIUM,
    confidence: Confidence = Confidence.HIGH,
    *,
    rule_id: str = "TEST-001",
    evidence: list[Evidence] | None = None,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        name="Test finding",
        category="test",
        severity=severity,
        confidence=confidence,
        explanation="Test explanation",
        remediation="Test remediation",
        evidence=evidence if evidence is not None else [Evidence(summary="x", location="a.jar")],
    )


def test_single_low_finding_is_not_malicious():
    score, verdict, confidence, coverage = score_findings([make_finding(Severity.LOW)], "full")
    assert verdict == Verdict.CLEAN
    assert score == 4
    assert confidence == Confidence.HIGH
    assert coverage == "full"


def test_low_finding_with_partial_coverage_is_inconclusive():
    _, verdict, confidence, _ = score_findings([make_finding(Severity.LOW)], "partial")
    assert verdict == Verdict.INCONCLUSIVE
    assert confidence == Confidence.MEDIUM


def test_single_suspicious_string_does_not_make_malicious():
    finding = make_finding(Severity.LOW, Confidence.MEDIUM)
    score, verdict, _, _ = score_findings([finding], "full")
    assert score == 3
    assert verdict == Verdict.CLEAN


def test_medium_finding_is_suspicious():
    score, verdict, _, _ = score_findings([make_finding(Severity.MEDIUM, Confidence.HIGH)], "full")
    assert score == 10
    assert verdict == Verdict.SUSPICIOUS


def test_medium_low_confidence_still_suspicious():
    _, verdict, _, _ = score_findings([make_finding(Severity.MEDIUM, Confidence.LOW)], "full")
    assert verdict == Verdict.SUSPICIOUS


def test_high_finding_is_suspicious_but_not_malicious():
    score, verdict, _, _ = score_findings([make_finding(Severity.HIGH, Confidence.HIGH)], "full")
    assert score == 22
    assert verdict == Verdict.SUSPICIOUS


def test_two_high_findings_are_suspicious_with_independence_bonus():
    findings = [
        make_finding(Severity.HIGH, rule_id="A-1"),
        make_finding(Severity.HIGH, rule_id="A-2"),
    ]
    score, verdict, _, _ = score_findings(findings, "full")
    assert score == round(44 * 1.1)
    assert verdict == Verdict.SUSPICIOUS


def test_three_high_findings_become_malicious():
    findings = [make_finding(Severity.HIGH, rule_id=f"A-{i}") for i in range(3)]
    score, verdict, _, _ = score_findings(findings, "full")
    assert score >= MALICIOUS_SCORE_THRESHOLD
    assert verdict == Verdict.MALICIOUS


def test_confirmed_critical_is_malicious_even_with_low_score():
    finding = make_finding(Severity.CRITICAL, Confidence.HIGH)
    score, verdict, confidence, _ = score_findings([finding], "full")
    assert score == 40
    assert verdict == Verdict.MALICIOUS
    assert confidence == Confidence.HIGH


def test_critical_low_confidence_is_not_malicious_alone():
    finding = make_finding(Severity.CRITICAL, Confidence.LOW)
    score, verdict, _, _ = score_findings([finding], "full")
    assert score == 20
    assert verdict == Verdict.SUSPICIOUS


def test_critical_medium_confidence_is_malicious():
    _, verdict, _, _ = score_findings([make_finding(Severity.CRITICAL, Confidence.MEDIUM)], "full")
    assert verdict == Verdict.MALICIOUS


def test_info_findings_do_not_affect_score_or_verdict():
    findings = [make_finding(Severity.INFO), make_finding(Severity.INFO)]
    score, verdict, _, _ = score_findings(findings, "full")
    assert score == 0
    assert verdict == Verdict.CLEAN
    assert all(item.score == 0 for item in findings)


def test_evidence_location_bonus():
    one = make_finding(Severity.HIGH, evidence=[Evidence(summary="a", location="x.jar!A.class")])
    two = make_finding(
        Severity.HIGH,
        evidence=[
            Evidence(summary="a", location="x.jar!A.class"),
            Evidence(summary="b", location="x.jar!B.class"),
        ],
    )
    score_findings([one], "full")
    score_findings([two], "full")
    assert one.score == pytest.approx(22.0)
    assert two.score == pytest.approx(24.2)


def test_same_location_evidence_does_not_get_bonus():
    finding = make_finding(
        Severity.HIGH,
        evidence=[
            Evidence(summary="a", location="same"),
            Evidence(summary="b", location="same"),
            Evidence(summary="c", location=""),
        ],
    )
    score_findings([finding], "full")
    assert finding.score == pytest.approx(22.0)


def test_score_is_capped_at_100_and_independence_bonus_capped():
    findings = [make_finding(Severity.HIGH, rule_id=f"R-{i}") for i in range(10)]
    score, verdict, _, _ = score_findings(findings, "full")
    assert score == 100
    assert verdict == Verdict.MALICIOUS


def test_coverage_controls_clean_vs_inconclusive():
    assert score_findings([], "full")[1] == Verdict.CLEAN
    assert score_findings([], "partial")[1] == Verdict.INCONCLUSIVE
    assert score_findings([], "basic")[1] == Verdict.INCONCLUSIVE
    assert score_findings([], "none")[1] == Verdict.INCONCLUSIVE


def test_confidence_follows_coverage():
    assert score_findings([], "full")[2] == Confidence.HIGH
    assert score_findings([], "partial")[2] == Confidence.MEDIUM
    assert score_findings([], "basic")[2] == Confidence.LOW


def test_high_coverage_with_findings_overrides_inconclusive():
    # Findings make a partially analyzed file suspicious instead of inconclusive.
    _, verdict, _, _ = score_findings([make_finding(Severity.MEDIUM, Confidence.HIGH)], "partial")
    assert verdict == Verdict.SUSPICIOUS
    _, verdict, _, _ = score_findings([make_finding(Severity.CRITICAL, Confidence.HIGH)], "partial")
    assert verdict == Verdict.MALICIOUS


def test_overall_verdict_order():
    assert overall_verdict([Verdict.CLEAN, Verdict.CLEAN]) == Verdict.CLEAN
    assert overall_verdict([Verdict.CLEAN, Verdict.SUSPICIOUS]) == Verdict.SUSPICIOUS
    assert overall_verdict([Verdict.SUSPICIOUS, Verdict.MALICIOUS]) == Verdict.MALICIOUS
    assert overall_verdict([Verdict.INCONCLUSIVE, Verdict.ERROR, Verdict.CLEAN]) == Verdict.ERROR
    assert overall_verdict([]) == Verdict.INCONCLUSIVE


def test_finding_to_dict_contract():
    finding = make_finding(Severity.HIGH, rule_id="RATSCAN-X-001")
    data = finding.to_dict()
    for key in (
        "id",
        "name",
        "category",
        "severity",
        "confidence",
        "explanation",
        "remediation",
        "evidence",
        "location",
        "class",
        "method",
        "score",
        "source",
    ):
        assert key in data
    assert data["id"] == "RATSCAN-X-001"
    assert data["severity"] == "HIGH"
    assert data["evidence"][0]["summary"] == "x"


def test_severity_breakdown_counts():
    findings = [
        make_finding(Severity.HIGH),
        make_finding(Severity.HIGH),
        make_finding(Severity.INFO),
    ]
    assert severity_breakdown(findings) == {
        "CRITICAL": 0,
        "HIGH": 2,
        "MEDIUM": 0,
        "LOW": 0,
        "INFO": 1,
    }


def test_recommend_actions_include_remediation_and_verdict_advice():
    finding = make_finding(Severity.CRITICAL)
    actions = recommend_actions([finding], Verdict.MALICIOUS)
    assert "Do not run or install this file." in actions[0]
    assert any("Test remediation" in item for item in actions)
    assert any("rotate" in item.lower() for item in actions)
    assert recommend_actions([], Verdict.CLEAN)
    assert any("not proof of safety" in item for item in recommend_actions([], Verdict.CLEAN))
    assert any(
        "not treat this result as safe" in item.lower()
        for item in recommend_actions([], Verdict.INCONCLUSIVE)
    )
    assert recommend_actions([], Verdict.ERROR)
