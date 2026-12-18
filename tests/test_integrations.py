from __future__ import annotations

import os
import stat
import sys
import types
from dataclasses import replace
from pathlib import Path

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


# ---------------------------------------------------------------------------
# Cache fingerprinting for optional integrations
# ---------------------------------------------------------------------------


def _install_fake_yara(monkeypatch):
    class NoMatches:
        def match(self, data):
            return []

    fake_module = types.SimpleNamespace(compile=lambda **kwargs: NoMatches(), __version__="4.5.0")
    monkeypatch.setitem(sys.modules, "yara", fake_module)
    import ratscan.engine as engine_module
    import ratscan.integrations as integrations

    monkeypatch.setattr(integrations, "yara_available", lambda: True)
    monkeypatch.setattr(engine_module, "yara_available", lambda: True)
    return fake_module


def test_cache_is_invalidated_when_yara_rule_content_changes(tmp_path, monkeypatch):
    _install_fake_yara(monkeypatch)
    rules_dir = tmp_path / "yara"
    rules_dir.mkdir()
    rule_file = rules_dir / "rule.yar"
    rule_file.write_text("rule test { condition: true }", encoding="utf-8")
    config = Config(
        history_enabled=True,
        integrations=IntegrationConfig(
            clamav_enabled=False, yara_enabled=True, yara_rules_dir=str(rules_dir)
        ),
    )
    jar = make_clean_fabric_jar(tmp_path / "clean.jar")
    engine = ScanEngine(config)
    first = engine.scan_file(jar, use_cache=True)
    assert first["verdict"] == "CLEAN"
    assert first.get("from_cache") is False
    cached = engine.scan_file(jar, use_cache=True)
    assert cached.get("from_cache") is True

    rule_file.write_text("rule test { condition: true } // changed", encoding="utf-8")
    fresh = engine.scan_file(jar, use_cache=True)
    assert fresh.get("from_cache") is False
    assert fresh["verdict"] == "CLEAN"

    rule_file.write_text("rule other { condition: false } // version two", encoding="utf-8")
    fresh_again = engine.scan_file(jar, use_cache=True)
    assert fresh_again.get("from_cache") is False


def test_cache_is_not_reused_when_yara_rules_are_unreadable(tmp_path, monkeypatch):
    import ratscan.engine as engine_module

    _install_fake_yara(monkeypatch)
    rules_dir = tmp_path / "yara"
    rules_dir.mkdir()
    rule_file = rules_dir / "rule.yar"
    rule_file.write_text("rule test { condition: true }", encoding="utf-8")
    config = Config(
        history_enabled=True,
        integrations=IntegrationConfig(
            clamav_enabled=False, yara_enabled=True, yara_rules_dir=str(rules_dir)
        ),
    )
    jar = make_clean_fabric_jar(tmp_path / "clean.jar")
    original_open = Path.open

    def guarded_open(self, *args, **kwargs):
        if self == rule_file:
            raise PermissionError("denied")
        return original_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", guarded_open)
    assert engine_module._yara_cache_state(config) == ("", False)
    engine = ScanEngine(config)
    first = engine.scan_file(jar, use_cache=True)
    assert first.get("from_cache") is False
    second = engine.scan_file(jar, use_cache=True)
    assert second.get("from_cache") is False


@pytest.mark.skipif(os.name == "nt", reason="POSIX shell stub is used for the fake ClamAV engine")
def test_cache_is_invalidated_when_clamav_database_changes(tmp_path):
    executable = make_fake_clamscan(tmp_path, "exit 0\n")
    database = tmp_path / "clamdb"
    database.mkdir()
    main_db = database / "main.cvd"
    main_db.write_bytes(b"ClamAV-VDB:test:1")
    config = Config(
        history_enabled=True,
        integrations=IntegrationConfig(
            clamav_enabled=True,
            clamav_path=executable,
            clamav_database=str(database),
            yara_enabled=False,
        ),
    )
    jar = make_clean_fabric_jar(tmp_path / "clean.jar")
    engine = ScanEngine(config)
    first = engine.scan_file(jar, use_cache=True)
    assert first["verdict"] == "CLEAN"
    assert first.get("from_cache") is False
    cached = engine.scan_file(jar, use_cache=True)
    assert cached.get("from_cache") is True

    main_db.write_bytes(b"ClamAV-VDB:test:2-updated")
    updated = engine.scan_file(jar, use_cache=True)
    assert updated.get("from_cache") is False

    (database / "daily.ndb").write_bytes(b"Test.Sig:0:*:41424344")
    added = engine.scan_file(jar, use_cache=True)
    assert added.get("from_cache") is False
    cached_again = engine.scan_file(jar, use_cache=True)
    assert cached_again.get("from_cache") is True

    (database / "daily.ndb").unlink()
    removed = engine.scan_file(jar, use_cache=True)
    # The database state now matches the earlier main.cvd-only scan, so that
    # matching cached result is safe to reuse.
    assert removed.get("from_cache") is True
    assert removed["cached_scan_id"] == updated["scan_id"]
    main_db.write_bytes(b"ClamAV-VDB:test:3-updated-again")
    reupdated = engine.scan_file(jar, use_cache=True)
    assert reupdated.get("from_cache") is False


@pytest.mark.skipif(os.name == "nt", reason="POSIX shell stub is used for the fake ClamAV engine")
@pytest.mark.parametrize("database_kind", ["empty", "missing"])
def test_cache_is_not_reused_when_clamav_database_is_unavailable(tmp_path, database_kind):
    executable = make_fake_clamscan(tmp_path, "exit 0\n")
    database = tmp_path / "clamdb"
    if database_kind == "empty":
        database.mkdir()
    config = Config(
        history_enabled=True,
        integrations=IntegrationConfig(
            clamav_enabled=True,
            clamav_path=executable,
            clamav_database=str(database),
            yara_enabled=False,
        ),
    )
    jar = make_clean_fabric_jar(tmp_path / "clean.jar")
    engine = ScanEngine(config)
    first = engine.scan_file(jar, use_cache=True)
    assert first.get("from_cache") is False
    second = engine.scan_file(jar, use_cache=True)
    assert second.get("from_cache") is False


def test_cache_is_reused_when_enabled_engine_is_not_installed(tmp_path):
    config = Config(
        history_enabled=True,
        integrations=IntegrationConfig(
            clamav_enabled=True,
            clamav_path=str(tmp_path / "missing-clamscan"),
            yara_enabled=False,
        ),
    )
    jar = make_clean_fabric_jar(tmp_path / "clean.jar")
    first = ScanEngine(config).scan_file(jar, use_cache=True)
    assert first.get("from_cache") is False
    second = ScanEngine(config).scan_file(jar, use_cache=True)
    assert second.get("from_cache") is True


@pytest.mark.skipif(os.name == "nt", reason="POSIX shell stub is used for the fake ClamAV engine")
def test_clamav_database_option_is_passed_to_command(tmp_path):
    args_file = tmp_path / "args.txt"
    executable = make_fake_clamscan(tmp_path, f'printf "%s\\n" "$@" > "{args_file}"\nexit 0\n')
    database = tmp_path / "custom-db"
    database.mkdir()
    (database / "main.cvd").write_bytes(b"ClamAV-VDB:test:1")
    config = Config(
        history_enabled=False,
        integrations=IntegrationConfig(
            clamav_enabled=True,
            clamav_path=executable,
            clamav_database=str(database),
            yara_enabled=False,
        ),
    )
    target = tmp_path / "sample.bin"
    target.write_bytes(b"data")
    ScanEngine(config).scan_file(target)
    arguments = args_file.read_text(encoding="utf-8").splitlines()
    assert f"--database={database}" in arguments
    assert arguments[0] == "--no-summary"
    assert arguments[-1] == str(target.resolve())


def test_engine_statuses_include_clamav_database(base_config):
    config = replace(
        base_config,
        integrations=replace(base_config.integrations, clamav_database="/var/lib/clamav"),
    )
    statuses = {item["name"]: item for item in engine_statuses(config)}
    assert statuses["clamav"]["database"] == "/var/lib/clamav"


def test_cache_is_invalidated_when_yara_library_version_changes(tmp_path, monkeypatch):
    fake_module = _install_fake_yara(monkeypatch)
    import ratscan.engine as engine_module

    def fake_version(name):
        if name == "yara-python":
            raise engine_module.importlib.metadata.PackageNotFoundError(name)
        return "0"

    monkeypatch.setattr(engine_module.importlib.metadata, "version", fake_version)
    rules_dir = tmp_path / "yara"
    rules_dir.mkdir()
    (rules_dir / "rule.yar").write_text("rule test { condition: true }", encoding="utf-8")
    config = Config(
        history_enabled=True,
        integrations=IntegrationConfig(
            clamav_enabled=False, yara_enabled=True, yara_rules_dir=str(rules_dir)
        ),
    )
    jar = make_clean_fabric_jar(tmp_path / "clean.jar")
    engine = ScanEngine(config)
    assert engine.scan_file(jar, use_cache=True).get("from_cache") is False
    assert engine.scan_file(jar, use_cache=True).get("from_cache") is True
    fake_module.__version__ = "4.5.1"
    fresh = engine.scan_file(jar, use_cache=True)
    assert fresh.get("from_cache") is False


def test_cache_tracks_yara_include_files_and_rejects_external_includes(tmp_path, monkeypatch):
    import ratscan.engine as engine_module

    _install_fake_yara(monkeypatch)
    rules_dir = tmp_path / "yara"
    rules_dir.mkdir()
    extra = rules_dir / "extra.yar"
    extra.write_text("rule extra { condition: true }", encoding="utf-8")
    main_rule = rules_dir / "main.yar"
    main_rule.write_text('include "extra.yar"\nrule main { condition: true }', encoding="utf-8")
    config = Config(
        history_enabled=True,
        integrations=IntegrationConfig(
            clamav_enabled=False, yara_enabled=True, yara_rules_dir=str(rules_dir)
        ),
    )
    jar = make_clean_fabric_jar(tmp_path / "clean.jar")
    engine = ScanEngine(config)
    assert engine.scan_file(jar, use_cache=True).get("from_cache") is False
    assert engine.scan_file(jar, use_cache=True).get("from_cache") is True
    extra.write_text("rule extra { condition: false } // changed", encoding="utf-8")
    fresh = engine.scan_file(jar, use_cache=True)
    assert fresh.get("from_cache") is False

    outside = tmp_path / "outside.yar"
    outside.write_text("rule outside { condition: true }", encoding="utf-8")
    main_rule.write_text(
        'include "../outside.yar"\nrule main { condition: true }', encoding="utf-8"
    )
    assert engine_module._yara_cache_state(config) == ("", False)
    again = engine.scan_file(jar, use_cache=True)
    assert again.get("from_cache") is False


@pytest.mark.skipif(os.name == "nt", reason="POSIX shell stub is used for the fake ClamAV engine")
def test_cache_is_invalidated_when_clamav_binary_changes(tmp_path):
    executable = make_fake_clamscan(tmp_path, "exit 0\n")
    database = tmp_path / "clamdb"
    database.mkdir()
    (database / "main.cvd").write_bytes(b"ClamAV-VDB:test:1")
    config = Config(
        history_enabled=True,
        integrations=IntegrationConfig(
            clamav_enabled=True,
            clamav_path=executable,
            clamav_database=str(database),
            yara_enabled=False,
        ),
    )
    jar = make_clean_fabric_jar(tmp_path / "clean.jar")
    engine = ScanEngine(config)
    assert engine.scan_file(jar, use_cache=True).get("from_cache") is False
    assert engine.scan_file(jar, use_cache=True).get("from_cache") is True
    make_fake_clamscan(tmp_path, "exit 0\n# updated binary\n")
    fresh = engine.scan_file(jar, use_cache=True)
    assert fresh.get("from_cache") is False


@pytest.mark.skipif(os.name == "nt", reason="POSIX shell stub is used for the fake ClamAV engine")
def test_cache_detects_large_clamav_database_change_with_same_mtime(tmp_path):
    executable = make_fake_clamscan(tmp_path, "exit 0\n")
    database = tmp_path / "clamdb"
    database.mkdir()
    main_db = database / "main.cvd"
    chunk = b"A" * (1024 * 1024)
    with main_db.open("wb") as handle:
        for _ in range(33):
            handle.write(chunk)
    config = Config(
        history_enabled=True,
        integrations=IntegrationConfig(
            clamav_enabled=True,
            clamav_path=executable,
            clamav_database=str(database),
            yara_enabled=False,
        ),
    )
    jar = make_clean_fabric_jar(tmp_path / "clean.jar")
    engine = ScanEngine(config)
    assert engine.scan_file(jar, use_cache=True).get("from_cache") is False
    assert engine.scan_file(jar, use_cache=True).get("from_cache") is True
    original_stat = main_db.stat()
    with main_db.open("r+b") as handle:
        handle.seek(-1, 2)
        handle.write(b"B")
    os.utime(main_db, ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns))
    assert main_db.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert main_db.stat().st_size == original_stat.st_size
    fresh = engine.scan_file(jar, use_cache=True)
    assert fresh.get("from_cache") is False


@pytest.mark.skipif(os.name == "nt", reason="POSIX shell stub is used for the fake ClamAV engine")
def test_cache_uses_unambiguous_autodiscovered_clamav_database(tmp_path, monkeypatch):
    import ratscan.engine as engine_module

    executable = make_fake_clamscan(tmp_path, "exit 0\n")
    database = tmp_path / "auto-db"
    database.mkdir()
    (database / "main.cvd").write_bytes(b"ClamAV-VDB:auto:1")
    monkeypatch.setattr(engine_module, "_clamav_database_candidates", lambda executable: [database])
    config = Config(
        history_enabled=True,
        integrations=IntegrationConfig(
            clamav_enabled=True, clamav_path=executable, yara_enabled=False
        ),
    )
    jar = make_clean_fabric_jar(tmp_path / "clean.jar")
    engine = ScanEngine(config)
    assert engine.scan_file(jar, use_cache=True).get("from_cache") is False
    assert engine.scan_file(jar, use_cache=True).get("from_cache") is True
    (database / "main.cvd").write_bytes(b"ClamAV-VDB:auto:2")
    fresh = engine.scan_file(jar, use_cache=True)
    assert fresh.get("from_cache") is False


@pytest.mark.skipif(os.name == "nt", reason="POSIX shell stub is used for the fake ClamAV engine")
def test_cache_disabled_when_clamav_database_discovery_is_ambiguous(tmp_path, monkeypatch):
    import ratscan.engine as engine_module

    executable = make_fake_clamscan(tmp_path, "exit 0\n")
    first_db = tmp_path / "db1"
    second_db = tmp_path / "db2"
    first_db.mkdir()
    second_db.mkdir()
    (first_db / "main.cvd").write_bytes(b"ClamAV-VDB:one")
    (second_db / "main.cvd").write_bytes(b"ClamAV-VDB:two")
    monkeypatch.setattr(
        engine_module, "_clamav_database_candidates", lambda executable: [first_db, second_db]
    )
    config = Config(
        history_enabled=True,
        integrations=IntegrationConfig(
            clamav_enabled=True, clamav_path=executable, yara_enabled=False
        ),
    )
    jar = make_clean_fabric_jar(tmp_path / "clean.jar")
    engine = ScanEngine(config)
    assert engine.scan_file(jar, use_cache=True).get("from_cache") is False
    second = engine.scan_file(jar, use_cache=True)
    assert second.get("from_cache") is False
