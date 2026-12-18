from __future__ import annotations

import os
import stat
from dataclasses import replace

import pytest

from ratscan.config import Config, IntegrationConfig
from ratscan.context import AnalysisContext
from ratscan.engine import ScanEngine
from ratscan.integrations import _parse_clamav_output, engine_statuses, run_optional_engines
from tests.helpers import WEBHOOK, make_clean_fabric_jar


def make_fake_clamscan(tmp_path, body: str) -> str:
    script = tmp_path / "clamscan"
    script.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return str(script)


def enabled_config(clamav_path: str = "", **overrides) -> Config:
    config = Config(
        history_enabled=False,
        integrations=IntegrationConfig(
            clamav_enabled=True,
            clamav_path=clamav_path,
            yara_enabled=False,
        ),
    )
    return replace(config, **overrides) if overrides else config


def test_optional_engines_not_installed_are_not_used(base_config, tmp_path):
    target = tmp_path / "clean.txt"
    target.write_text("hello", encoding="utf-8")
    ctx = AnalysisContext("clean.txt", base_config.limits, config=base_config)
    findings, status = run_optional_engines(target, ctx, base_config)
    assert findings == []
    by_name = {item["name"]: item for item in status}
    assert by_name["clamav"]["available"] is False
    assert by_name["clamav"]["enabled"] is False
    assert by_name["clamav"]["used"] is False
    assert by_name["yara"]["used"] is False
    assert all(item["findings"] == 0 for item in status)
    assert "clamav" not in ctx.analyzers


def test_clamav_detection_is_reported_as_high(tmp_path):
    executable = make_fake_clamscan(
        tmp_path,
        'echo "$3: Win.Test.EICAR_HDB-1 FOUND"\nexit 1\n',
    )
    config = enabled_config(executable)
    target = tmp_path / "evil.bin"
    target.write_bytes(b"marker")
    engine = ScanEngine(config)
    result = engine.scan_file(target)
    clam = [f for f in result["findings"] if f["source"] == "clamav"]
    assert len(clam) == 1
    assert clam[0]["id"] == "CLAMAV-DETECTION"
    assert clam[0]["category"] == "antivirus"
    assert result["verdict"] in ("SUSPICIOUS", "MALICIOUS")
    status = {item["name"]: item for item in result["engines"]}
    assert status["clamav"]["used"] is True
    assert status["clamav"]["findings"] == 1
    assert "clamav" in result["analyzers_used"]
    assert status["yara"]["used"] is False


def test_clamav_clean_run_is_marked_used_without_findings(tmp_path):
    executable = make_fake_clamscan(tmp_path, 'echo "$3: OK"\nexit 0\n')
    config = enabled_config(executable)
    target = tmp_path / "clean.bin"
    target.write_bytes(b"clean marker")
    result = ScanEngine(config).scan_file(target)
    assert [f for f in result["findings"] if f["source"] == "clamav"] == []
    status = {item["name"]: item for item in result["engines"]}
    assert status["clamav"]["used"] is True
    assert "no detection" in status["clamav"]["detail"]
    assert "clamav" in result["analyzers_used"]


def test_clamav_error_marks_scan_incomplete(tmp_path):
    executable = make_fake_clamscan(tmp_path, "exit 2\n")
    config = enabled_config(executable)
    target = tmp_path / "file.bin"
    target.write_bytes(b"data")
    result = ScanEngine(config).scan_file(target)
    status = {item["name"]: item for item in result["engines"]}
    assert status["clamav"]["used"] is True
    assert "exited with code 2" in status["clamav"]["detail"]
    assert any("ClamAV reported an error" in limitation for limitation in result["limitations"])
    assert result["coverage"] != "full" or result["verdict"] == "INCONCLUSIVE"


def test_clamav_exit_one_without_detection_marks_scan_incomplete(tmp_path):
    executable = make_fake_clamscan(tmp_path, 'echo "unexpected junk output"\nexit 1\n')
    config = enabled_config(executable)
    target = tmp_path / "file.bin"
    target.write_bytes(b"data")
    result = ScanEngine(config).scan_file(target)
    status = {item["name"]: item for item in result["engines"]}["clamav"]
    assert status["used"] is True
    assert "no detection line" in status["detail"]
    assert any("no parseable detection" in lim for lim in result["limitations"])
    assert result["coverage"] != "full"
    assert result["verdict"] == "INCONCLUSIVE"


def test_clamav_failure_keeps_clean_jar_inconclusive(tmp_path):
    executable = make_fake_clamscan(tmp_path, "exit 1\n")
    jar = make_clean_fabric_jar(tmp_path / "clean.jar")
    result = ScanEngine(enabled_config(executable)).scan_file(jar)
    assert result["verdict"] == "INCONCLUSIVE"
    assert result["coverage"] != "full"
    assert any("no parseable detection" in lim for lim in result["limitations"])


def test_clamav_timeout_marks_scan_incomplete(tmp_path, monkeypatch):
    import subprocess

    import ratscan.integrations as integrations

    def raise_timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd="clamscan", timeout=1)

    monkeypatch.setattr(integrations.subprocess, "run", raise_timeout)
    executable = make_fake_clamscan(tmp_path, "exit 0\n")
    config = enabled_config(executable)
    target = tmp_path / "file.bin"
    target.write_bytes(b"data")
    ctx = AnalysisContext("file.bin", config.limits, config=config)
    findings, status = run_optional_engines(target, ctx, config)
    assert findings == []
    assert {item["name"]: item for item in status}["clamav"]["used"] is False
    assert ctx.coverage != "full"
    assert any("ClamAV engine failed to run" in lim for lim in ctx.limitations)


def test_yara_compile_and_match_failures_mark_scan_incomplete(tmp_path, monkeypatch):
    import sys
    import types

    import ratscan.integrations as integrations

    monkeypatch.setattr(integrations, "yara_available", lambda: True)
    rules_dir = tmp_path / "yara"
    rules_dir.mkdir()
    (rules_dir / "rule.yar").write_text("rule test { condition: true }", encoding="utf-8")
    config = Config(
        history_enabled=False,
        integrations=IntegrationConfig(
            clamav_enabled=False, yara_enabled=True, yara_rules_dir=str(rules_dir)
        ),
    )
    target = tmp_path / "x.bin"
    target.write_bytes(b"x")

    def fail_compile(**kwargs):
        raise RuntimeError("bad rules")

    monkeypatch.setitem(sys.modules, "yara", types.SimpleNamespace(compile=fail_compile))
    ctx = AnalysisContext("x.bin", config.limits, config=config)
    findings, status = run_optional_engines(target, ctx, config)
    assert findings == []
    assert {item["name"]: item for item in status}["yara"]["used"] is False
    assert ctx.coverage != "full"
    assert any("YARA rules failed to compile" in lim for lim in ctx.limitations)

    class FailingCompiled:
        def match(self, data):
            raise RuntimeError("match boom")

    monkeypatch.setitem(
        sys.modules,
        "yara",
        types.SimpleNamespace(compile=lambda **kwargs: FailingCompiled()),
    )
    ctx2 = AnalysisContext("x.bin", config.limits, config=config)
    findings2, _ = run_optional_engines(target, ctx2, config)
    assert findings2 == []
    assert ctx2.coverage != "full"
    assert any("YARA matching failed" in lim for lim in ctx2.limitations)

    clean_jar = make_clean_fabric_jar(tmp_path / "clean.jar")
    result = ScanEngine(replace(config, history_enabled=False)).scan_file(clean_jar)
    assert result["verdict"] == "INCONCLUSIVE"
    assert result["coverage"] != "full"


def test_clamav_disabled_or_optional_removed(tmp_path):
    executable = make_fake_clamscan(tmp_path, "exit 0\n")
    disabled = Config(
        history_enabled=False,
        integrations=IntegrationConfig(
            clamav_enabled=False, clamav_path=executable, yara_enabled=False
        ),
    )
    target = tmp_path / "a.bin"
    target.write_bytes(b"x")
    ctx = AnalysisContext("a.bin", disabled.limits, config=disabled)
    _, status = run_optional_engines(target, ctx, disabled)
    assert {item["name"]: item for item in status}["clamav"]["enabled"] is False
    assert (
        "Disabled in configuration" in {item["name"]: item for item in status}["clamav"]["detail"]
    )

    no_optional = replace(
        disabled,
        enabled_analyzers=("archive", "java", "pe", "script", "text"),
        integrations=replace(disabled.integrations, clamav_enabled=True),
    )
    ctx2 = AnalysisContext("a.bin", no_optional.limits, config=no_optional)
    _, status2 = run_optional_engines(target, ctx2, no_optional)
    assert (
        "Optional analyzers are disabled"
        in {item["name"]: item for item in status2}["clamav"]["detail"]
    )


def test_clamav_not_run_for_archives_or_oversized(tmp_path, base_config):
    executable = make_fake_clamscan(tmp_path, "exit 1\n")
    config = enabled_config(executable, limits=replace(base_config.limits, max_file_size=1000))
    target = tmp_path / "big.bin"
    target.write_bytes(b"x" * 10)
    ctx = AnalysisContext("big.bin", config.limits, config=config)
    findings, status = run_optional_engines(target, ctx, config, allow_clamav=False)
    assert findings == []
    assert {item["name"]: item for item in status}["clamav"]["used"] is False
    big = tmp_path / "huge.bin"
    big.write_bytes(b"x" * 2000)
    ctx2 = AnalysisContext("huge.bin", base_config.limits, config=base_config)
    import ratscan.integrations as integrations

    monkeypatch_limit = 1000
    original_limit = integrations.MAX_ENGINE_INPUT_BYTES
    integrations.MAX_ENGINE_INPUT_BYTES = monkeypatch_limit
    try:
        findings, status = run_optional_engines(big, ctx2, config)
    finally:
        integrations.MAX_ENGINE_INPUT_BYTES = original_limit
    assert findings == []
    assert {item["name"]: item for item in status}["clamav"]["used"] is False
    assert any("too large" in limitation for limitation in ctx2.limitations)


def test_parse_clamav_output_handles_noise():
    output = "\n".join(
        [
            "/tmp/a: Win.Trojan.Agent-123 FOUND",
            "garbage line",
            "/tmp/b: OK",
            "/tmp/c: Heuristics.Encrypted.Zip FOUND",
        ]
    )
    findings = _parse_clamav_output(output, "label")
    assert [f.name for f in findings] == [
        "ClamAV detection: Win.Trojan.Agent-123",
        "ClamAV detection: Heuristics.Encrypted.Zip",
    ]
    assert all(f.severity.value == "HIGH" for f in findings)


def test_yara_missing_or_unconfigured_never_reports_detection(tmp_path, monkeypatch):
    import ratscan.integrations as integrations

    monkeypatch.setattr(integrations, "yara_available", lambda: True)
    config = replace(
        Config(
            history_enabled=False,
            integrations=IntegrationConfig(clamav_enabled=False, yara_enabled=True),
        ),
    )
    target = tmp_path / "x.bin"
    target.write_bytes(b"x")
    ctx = AnalysisContext("x.bin", config.limits, config=config)
    findings, status = run_optional_engines(target, ctx, config)
    assert findings == []
    assert "not configured" in {item["name"]: item for item in status}["yara"]["detail"]

    rules_dir = tmp_path / "yara"
    rules_dir.mkdir()
    (rules_dir / "rule.yar").write_text("rule test { condition: true }", encoding="utf-8")
    config2 = replace(
        config, integrations=replace(config.integrations, yara_rules_dir=str(rules_dir))
    )
    ctx2 = AnalysisContext("x.bin", config2.limits, config=config2)
    findings2, status2 = run_optional_engines(target, ctx2, config2)
    yara = {item["name"]: item for item in status2}["yara"]
    assert findings2 == []
    assert yara["used"] is False
    assert yara["findings"] == 0


def test_engine_statuses_shape():
    statuses = engine_statuses(Config())
    assert [item["name"] for item in statuses] == ["yara", "clamav"]
    for item in statuses:
        assert set(item) >= {"name", "available", "enabled", "detail"}
        assert isinstance(item["available"], bool)
        assert isinstance(item["enabled"], bool)


@pytest.mark.skipif(os.name == "nt", reason="POSIX shell stub is used for the fake engine")
def test_engine_findings_have_evidence_labels(tmp_path):
    executable = make_fake_clamscan(tmp_path, 'echo "$3: Test.Signature FOUND"\nexit 1\n')
    target = tmp_path / "with-webhook.txt"
    target.write_text(f"visit {WEBHOOK}\n", encoding="utf-8")
    result = ScanEngine(enabled_config(executable)).scan_file(target)
    clam = [f for f in result["findings"] if f["source"] == "clamav"][0]
    assert clam["evidence"][0]["location"] == "with-webhook.txt"
    assert clam["location"] == "with-webhook.txt"
