from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

import ratscan
from ratscan import cli
from tests.helpers import make_clean_fabric_jar, make_suspicious_jar, write_jar


def run_cli(capsys, *args: str) -> tuple[int, str, str]:
    code = cli.main(list(args))
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_version_commands(capsys):
    code, out, err = run_cli(capsys, "version")
    assert code == 0
    assert f"RATScan {ratscan.__version__}" in out
    assert "Rules" in out
    assert err == ""
    code, out, _ = run_cli(capsys, "version", "--json")
    data = json.loads(out)
    assert data["name"] == "RATScan"
    assert data["rule_count"] == 70
    assert data["data_dir"]


def test_scan_clean_text_exit_zero(capsys, tmp_path):
    target = tmp_path / "hello.txt"
    target.write_text("hello world", encoding="utf-8")
    code, out, _ = run_cli(capsys, "scan", str(target), "--no-history", "--no-color")
    assert code == 0
    assert "INCONCLUSIVE" in out
    assert "Scan summary" in out
    assert "Static analysis cannot guarantee" in out
    assert "hello.txt" in out


def test_scan_suspicious_jar_exit_one_and_json(capsys, tmp_path):
    jar = make_suspicious_jar(tmp_path / "bad.jar")
    code, out, _ = run_cli(capsys, "scan", str(jar), "--no-history", "--json")
    assert code == 1
    report = json.loads(out)
    assert report["tool"] == "RATScan"
    assert report["summary"]["malicious"] == 1
    assert report["results"][0]["verdict"] == "MALICIOUS"
    assert report["results"][0]["findings"]


def test_scan_clean_jar_verbose_and_quiet(capsys, tmp_path):
    jar = make_clean_fabric_jar(tmp_path / "clean.jar")
    code, out, _ = run_cli(capsys, "scan", str(jar), "--no-history", "--verbose", "--no-color")
    assert code == 0
    assert "CLEAN" in out
    assert "Limitations" in out
    assert "Capabilities" in out
    assert "Analyzers" in out
    code, out, _ = run_cli(capsys, "scan", str(jar), "--no-history", "--quiet")
    assert code == 0
    lines = [line for line in out.strip().splitlines() if line]
    assert lines == ["CLEAN\tclean.jar\trisk=0"]


def test_scan_writes_json_and_html_reports(capsys, tmp_path):
    jar = make_clean_fabric_jar(tmp_path / "clean.jar")
    html_path = tmp_path / "report.html"
    json_path = tmp_path / "report.json"
    code, out, _ = run_cli(
        capsys,
        "scan",
        str(jar),
        "--no-history",
        "--no-color",
        "--html",
        str(html_path),
        "--output",
        str(json_path),
    )
    assert code == 0
    assert "Report written" in out
    assert html_path.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data["summary"]["clean"] == 1


def test_scan_usage_and_configuration_errors(capsys, tmp_path):
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["scan"])
    assert excinfo.value.code == 2
    target = tmp_path / "a.txt"
    target.write_text("x", encoding="utf-8")
    code, _, err = run_cli(capsys, "scan", str(target), "--config", str(tmp_path / "missing.toml"))
    assert code == 2
    assert "configuration error" in err
    code, _, err = run_cli(capsys, "scan", str(target), "--output", str(tmp_path / "out.txt"))
    assert code == 2
    assert "Report output needs" in err
    code, _, err = run_cli(capsys, "scan", str(target), "--max-file-size", "0")
    assert code == 2
    assert "Size must be positive" in err


def test_scan_missing_target_returns_error_exit_two(capsys, tmp_path):
    missing = tmp_path / "nope.bin"
    code, out, _ = run_cli(capsys, "scan", str(missing), "--no-history", "--json")
    assert code == 2
    report = json.loads(out)
    assert report["results"][0]["verdict"] == "ERROR"
    assert report["results"][0]["error"]


def test_scan_directory_recursive_and_exclude(capsys, tmp_path):
    root = tmp_path / "mods"
    root.mkdir()
    make_clean_fabric_jar(root / "clean.jar")
    sub = root / "sub"
    sub.mkdir()
    import zipfile

    with zipfile.ZipFile(sub / "traversal.zip", "w") as archive:
        archive.writestr("../outside.txt", "escape attempt")
    (root / "ignored.log").write_text("log", encoding="utf-8")
    code, out, _ = run_cli(capsys, "scan", str(root), "--no-history", "--quiet")
    assert code == 0
    lines = [line for line in out.strip().splitlines() if line]
    assert lines == ["CLEAN\tclean.jar\trisk=0"]

    code, out, _ = run_cli(capsys, "scan", str(root), "--no-history", "--recursive", "--quiet")
    assert code == 1
    names = [line.split("\t")[1] for line in out.strip().splitlines() if line]
    assert "traversal.zip" in names

    code, out, _ = run_cli(
        capsys,
        "scan",
        str(root),
        "--no-history",
        "--recursive",
        "--exclude",
        "*.zip",
        "--quiet",
    )
    assert code == 0
    names = [line.split("\t")[1] for line in out.strip().splitlines() if line]
    assert names == ["clean.jar"]


def test_scan_cli_overrides_limits(capsys, tmp_path):
    target = tmp_path / "big.txt"
    target.write_text("A" * 5000, encoding="utf-8")
    code, out, _ = run_cli(
        capsys, "scan", str(target), "--no-history", "--max-file-size", "100", "--json"
    )
    assert code == 0
    data = json.loads(out)
    assert data["results"][0]["verdict"] == "INCONCLUSIVE"
    assert data["results"][0]["coverage"] == "none"


def test_info_command(capsys, tmp_path):
    jar = make_clean_fabric_jar(tmp_path / "clean.jar")
    code, out, _ = run_cli(capsys, "info", str(jar), "--no-color")
    assert code == 0
    assert "RATScan info: clean.jar" in out
    assert "fabric" in out.lower()
    code, out, _ = run_cli(capsys, "info", str(jar), "--json")
    data = json.loads(out)
    assert data["name"] == "clean.jar"
    assert data["format"] == "jar"
    code, _, err = run_cli(capsys, "info", str(tmp_path / "missing.jar"))
    assert code == 2
    assert "not found" in err.lower()


def test_rules_commands(capsys, tmp_path):
    code, out, _ = run_cli(capsys, "rules", "list", "--no-color")
    assert code == 0
    assert "RATScan rules" in out
    assert "70 active rule(s)" in out
    code, out, _ = run_cli(capsys, "rules", "list", "--json")
    data = json.loads(out)
    assert data["count"] == 70
    assert data["rules_version"] == "2026.12.1"
    code, out, _ = run_cli(capsys, "rules", "validate")
    assert code == 0
    assert "70 rule(s)" in out
    bad = tmp_path / "badrules"
    bad.mkdir()
    (bad / "broken.json").write_text("{", encoding="utf-8")
    code, _, err = run_cli(capsys, "rules", "validate", str(bad))
    assert code == 1
    assert "validation" in err.lower()


def test_rules_update_from_local_pack(capsys, tmp_path):
    pack = tmp_path / "pack"
    (pack / "rules").mkdir(parents=True)
    rule = {
        "id": "TEST-CLI-001",
        "name": "CLI test rule",
        "category": "test",
        "description": "Test rule installed through the CLI.",
        "severity": "LOW",
        "confidence": "MEDIUM",
        "conditions": {"signal": "test.signal"},
        "evidence_required": ["test.signal"],
        "remediation": "No action.",
        "tests": [
            {"name": "positive", "expect": True, "signals": ["test.signal"]},
            {"name": "negative", "expect": False, "signals": []},
        ],
    }
    rule_bytes = json.dumps(rule).encode()
    (pack / "rules" / "test.json").write_bytes(rule_bytes)
    manifest = {
        "rules_version": "2027.2.0",
        "files": [{"path": "rules/test.json", "sha256": hashlib.sha256(rule_bytes).hexdigest()}],
    }
    (pack / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    code, out, _ = run_cli(capsys, "rules", "update", "--from", str(pack))
    assert code == 0
    assert "Installed rule pack 2027.2.0" in out
    home = Path(cli.data_dir())
    assert (home / "rules" / "test.json").is_file()
    installed = json.loads((home / "installed_manifest.json").read_text(encoding="utf-8"))
    assert installed["rules_version"] == "2027.2.0"
    code, _, err = run_cli(capsys, "rules", "update", "--from", str(tmp_path / "missing-pack"))
    assert code == 2
    assert "rule update failed" in err


def test_config_and_engines_commands(capsys, tmp_path):
    config_file = tmp_path / "ratscan.toml"
    config_file.write_text(
        '[limits]\nmax_archive_entries = 33\n[logging]\nlevel = "INFO"\n', encoding="utf-8"
    )
    code, out, _ = run_cli(capsys, "config", "show", "--json", "--config", str(config_file))
    assert code == 0
    data = json.loads(out)
    assert data["limits"]["max_archive_entries"] == 33
    assert data["logging"]["level"] == "INFO"
    assert data["fingerprint"]
    code, out, _ = run_cli(capsys, "config", "path")
    assert code == 0
    assert "data dir" in out
    assert "history db" in out
    code, _, err = run_cli(capsys, "config", "show", "--config", str(tmp_path / "missing.toml"))
    assert code == 2
    assert "configuration error" in err
    code, out, _ = run_cli(capsys, "engines", "--json")
    assert code == 0
    data = json.loads(out)
    assert [item["name"] for item in data["engines"]] == ["yara", "clamav"]


def test_history_workflow_with_cache_and_export(capsys, tmp_path):
    jar = make_suspicious_jar(tmp_path / "bad.jar")
    code, out, _ = run_cli(capsys, "scan", str(jar), "--json")
    assert code == 1
    scan_id = json.loads(out)["results"][0]["scan_id"]
    code, out, _ = run_cli(capsys, "history", "list", "--json")
    assert code == 0
    listed = json.loads(out)
    assert listed["count"] == 1
    assert listed["scans"][0]["scan_id"] == scan_id
    code, out, _ = run_cli(capsys, "history", "--limit", "5", "--no-color")
    assert code == 0
    assert "bad.jar" in out
    code, out, _ = run_cli(capsys, "history", "search", "bad.jar", "--json")
    assert code == 0
    assert json.loads(out)["count"] == 1
    code, out, _ = run_cli(capsys, "history", "show", scan_id, "--json")
    assert code == 0
    assert json.loads(out)["verdict"] == "MALICIOUS"
    export_path = tmp_path / "exported.html"
    code, out, _ = run_cli(capsys, "history", "export", scan_id, "-o", str(export_path))
    assert code == 0
    assert export_path.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")
    code, out, _ = run_cli(capsys, "scan", str(jar), "--json", "--use-cache")
    assert code == 1
    cached = json.loads(out)["results"][0]
    assert cached["from_cache"] is True
    assert cached["scan_id"] == scan_id
    code, out, _ = run_cli(capsys, "history", "rescan", scan_id, "--no-color")
    assert code == 1
    assert "MALICIOUS" in out
    code, _, err = run_cli(capsys, "history", "show", "does-not-exist")
    assert code == 2
    assert "not found" in err
    code, _, err = run_cli(capsys, "history", "clear")
    assert code == 2
    assert "refusing" in err.lower()
    code, out, _ = run_cli(capsys, "history", "clear", "--yes")
    assert code == 0
    assert "Cleared 2" in out


def test_scan_preserves_target_order(capsys, tmp_path):
    good = tmp_path / "a.txt"
    good.write_text("hello", encoding="utf-8")
    missing1 = tmp_path / "missing1.jar"
    missing2 = tmp_path / "missing2.jar"
    code, out, _ = run_cli(
        capsys,
        "scan",
        str(good),
        str(missing1),
        str(missing2),
        "--no-history",
        "--json",
    )
    assert code == 2
    results = json.loads(out)["results"]
    assert [item["name"] for item in results] == ["a.txt", "missing1.jar", "missing2.jar"]
    assert [item["verdict"] for item in results] == ["INCONCLUSIVE", "ERROR", "ERROR"]


def test_info_and_scan_handle_deep_metadata_without_traceback(capsys, tmp_path):
    deep = "[" * 3000 + "]" * 3000
    jar = write_jar(
        tmp_path / "deep.jar",
        {"plugin.yml": "name: Deep\nversion: 1.0\nmain: com.example.Main\ncommands: " + deep},
    )
    code, out, err = run_cli(capsys, "info", str(jar), "--json")
    assert code == 0
    assert "Traceback" not in err
    info = json.loads(out)
    assert info["metadata"]["minecraft"]["issues"]
    code, out, err = run_cli(capsys, "scan", str(jar), "--no-history", "--json")
    assert code == 0
    assert "Traceback" not in err
    result = json.loads(out)["results"][0]
    assert result["verdict"] != "ERROR"
    assert any(finding["id"] == "MC_META_MALFORMED" for finding in result["findings"])


def test_rules_update_rejects_invalid_config(capsys, tmp_path):
    code, _, err = run_cli(
        capsys,
        "rules",
        "update",
        "--from",
        str(tmp_path),
        "--config",
        str(tmp_path / "missing.toml"),
    )
    assert code == 2
    assert "configuration error" in err


def test_history_empty_database(capsys):
    code, out, _ = run_cli(capsys, "history", "--no-color")
    assert code == 0
    assert "No scan history found" in out
