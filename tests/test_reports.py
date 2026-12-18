from __future__ import annotations

import json
import re

from ratscan.config import Config, IntegrationConfig
from ratscan.engine import ScanEngine
from ratscan.reporting import (
    build_report,
    render_html,
    render_json,
    summarize_results,
    write_report,
)
from tests.helpers import WEBHOOK, build_pe, make_clean_fabric_jar, make_suspicious_jar


def make_engine(**config_overrides) -> ScanEngine:
    config = Config(
        history_enabled=False,
        integrations=IntegrationConfig(clamav_enabled=False, yara_enabled=False),
        **config_overrides,
    )
    return ScanEngine(config)


def test_summarize_results_and_build_report(engine, tmp_path):
    clean = engine.scan_file(make_clean_fabric_jar(tmp_path / "clean.jar"))
    suspicious = engine.scan_file(make_suspicious_jar(tmp_path / "bad.jar"))
    summary = summarize_results([clean, suspicious])
    assert summary["files"] == 2
    assert summary["clean"] == 1
    assert summary["malicious"] == 1
    assert summary["overall_verdict"] == "MALICIOUS"
    assert summary["total_findings"] == len(clean["findings"]) + len(suspicious["findings"])
    assert summary["max_risk_score"] == suspicious["risk_score"]
    assert summary["severity_breakdown"]["CRITICAL"] >= 1
    report = build_report(
        [clean, suspicious], scanned_paths=["clean.jar", "bad.jar"], options={"recursive": False}
    )
    assert report["tool"] == "RATScan"
    assert report["schema_version"] == "1.0"
    assert report["report_type"] == "scan"
    assert report["scanned_paths"] == ["clean.jar", "bad.jar"]
    assert report["options"] == {"recursive": False}
    assert re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$", report["generated_at"])
    parsed = json.loads(render_json(report))
    assert parsed == report
    assert summarize_results([])["overall_verdict"] == "INCONCLUSIVE"


def test_json_report_is_serialisable_and_contains_required_fields(engine, tmp_path):
    result = engine.scan_file(make_clean_fabric_jar(tmp_path / "clean.jar"))
    report = build_report([result])
    data = json.loads(render_json(report))
    item = data["results"][0]
    for key in (
        "schema_version",
        "scan_id",
        "timestamp",
        "scanner_version",
        "rules_version",
        "config_fingerprint",
        "name",
        "path",
        "size_bytes",
        "sha256",
        "format",
        "type",
        "verdict",
        "risk_score",
        "confidence",
        "coverage",
        "findings",
        "severity_breakdown",
        "analyzers_used",
        "capabilities",
        "engines",
        "limitations",
        "recommended_actions",
        "duration_ms",
        "metadata",
        "error",
        "from_cache",
    ):
        assert key in item, key
    assert len(item["sha256"]) == 64
    assert item["analyzers_used"]
    assert item["limitations"]
    assert item["recommended_actions"]


def test_html_report_contains_branding_and_sections(engine, tmp_path):
    clean = engine.scan_file(make_clean_fabric_jar(tmp_path / "clean.jar"))
    bad = engine.scan_file(make_suspicious_jar(tmp_path / "bad.jar"))
    report = build_report([clean, bad], scanned_paths=["clean.jar", "bad.jar"])
    html_text = render_html(report)
    assert html_text.startswith("<!DOCTYPE html>")
    assert "<title>RATScan Report - MALICIOUS</title>" in html_text
    assert 'RAT<span class="scan">Scan</span>' in html_text
    assert "Overall verdict: MALICIOUS" in html_text
    assert "clean.jar" in html_text and "bad.jar" in html_text
    assert "Recommended actions" in html_text
    assert "Analysis limitations" in html_text
    assert "Minecraft metadata" in html_text
    assert "Archive inspection" in html_text
    assert "Raw technical metadata" in html_text
    assert "Static analysis only" in html_text


def test_html_report_escapes_untrusted_content(tmp_path):
    nasty_name = '"><script>alert(1)</script>.jar'
    result = {
        "scan_id": "scan-<b>1</b>",
        "timestamp": "2026-01-01T00:00:00Z",
        "scanner_version": "1.0.0",
        "rules_version": "2026.12.1",
        "name": nasty_name,
        "path": "/tmp/<img src=x onerror=alert(2)>.jar",
        "size_bytes": 123,
        "sha256": "a" * 64,
        "format": "jar",
        "type": "Java archive",
        "verdict": "MALICIOUS",
        "risk_score": 80,
        "confidence": "HIGH",
        "coverage": "full",
        "findings": [
            {
                "id": "TEST-001",
                "name": "<script>alert(3)</script> finding",
                "category": "test",
                "severity": "HIGH",
                "confidence": "HIGH",
                "explanation": "<b>bad</b> & dangerous",
                "remediation": "<a href='javascript:alert(4)'>click</a>",
                "score": 22.0,
                "evidence": [
                    {
                        "summary": "<svg onload=alert(5)>",
                        "location": "x.jar!<script>.class",
                        "detail": '" onmouseover="alert(6)',
                    }
                ],
                "location": "<script>loc</script>",
                "class": "a.<b>B</b>",
                "method": "m<i>",
                "source": "ratscan",
            }
        ],
        "severity_breakdown": {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "INFO": 0},
        "analyzers_used": ["java"],
        "capabilities": ["<script>cap</script>"],
        "engines": [
            {
                "name": "clamav",
                "available": False,
                "enabled": True,
                "used": False,
                "detail": "<b>x</b>",
            }
        ],
        "limitations": ["<script>limit</script>"],
        "recommended_actions": ["<script>action</script>"],
        "duration_ms": 5,
        "metadata": {"pe": {"parse_error": "<script>pe</script>"}},
        "error": None,
        "from_cache": False,
    }
    report = build_report([result], scanned_paths=[nasty_name])
    html_text = render_html(report)
    for raw in (
        "<script>alert(1)</script>",
        "<script>alert(3)</script>",
        "<img src=x onerror=alert(2)>",
        "<svg onload=alert(5)>",
        'onmouseover="alert(6)',
        "<script>pe</script>",
        "<script>limit</script>",
    ):
        assert raw not in html_text, raw
    assert "&lt;script&gt;alert(1)&lt;/script&gt;.jar" in html_text
    assert "&lt;b&gt;bad&lt;/b&gt; &amp; dangerous" in html_text


def test_html_report_handles_other_verdicts_and_empty_results():
    for verdict in ("CLEAN", "INCONCLUSIVE", "ERROR"):
        result = {
            "scan_id": "s1",
            "name": "file.bin",
            "path": "/tmp/file.bin",
            "verdict": verdict,
            "risk_score": 0,
            "findings": [],
            "severity_breakdown": {},
            "limitations": [],
            "recommended_actions": [],
            "metadata": {},
            "error": "boom" if verdict == "ERROR" else None,
        }
        html_text = render_html(build_report([result]))
        assert f"v-{verdict.lower()}" in html_text
    empty = render_html(build_report([]))
    assert "No scan results are included" in empty


def test_html_report_renders_pe_metadata(engine, tmp_path):
    path = tmp_path / "sample.exe"
    path.write_bytes(
        build_pe(
            imports={
                "KERNEL32.dll": [
                    "VirtualAllocEx",
                    "WriteProcessMemory",
                    "CreateRemoteThread",
                    "OpenProcess",
                ]
            },
            exports=["RunMe"],
        )
    )
    result = engine.scan_file(path)
    html_text = render_html(build_report([result]))
    assert "Windows PE structure" in html_text
    assert "PE32+" in html_text
    assert "Sections" in html_text
    assert "Imported functions" in html_text
    assert "VirtualAllocEx" in html_text


def test_write_report_by_suffix_and_format(engine, tmp_path):
    result = engine.scan_file(make_clean_fabric_jar(tmp_path / "clean.jar"))
    report = build_report([result])
    json_path = write_report(tmp_path / "out" / "report.json", report)
    assert json_path.is_file()
    assert json.loads(json_path.read_text(encoding="utf-8"))["tool"] == "RATScan"
    html_path = write_report(tmp_path / "report.html", report)
    assert html_path.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")
    explicit = write_report(tmp_path / "report.txt", report, "html")
    assert explicit.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")
    try:
        write_report(tmp_path / "report.txt", report)
    except ValueError as exc:
        assert "Report format" in str(exc)
    else:
        raise AssertionError("expected ValueError for unknown report format")


def test_report_redacts_webhook_tokens(engine, tmp_path):
    result = engine.scan_file(make_suspicious_jar(tmp_path / "bad.jar"))
    html_text = render_html(build_report([result]))
    json_text = render_json(build_report([result]))
    token = WEBHOOK.rsplit("/", 1)[1]
    assert token not in html_text
    assert token not in json_text
    assert "[redacted]" in json_text
