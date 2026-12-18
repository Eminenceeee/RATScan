from __future__ import annotations

import json

import pytest

from ratscan import api
from ratscan.config import Config, ConfigError, IntegrationConfig
from tests.helpers import build_pe, make_clean_fabric_jar, make_suspicious_jar


def quiet_config(**overrides) -> Config:
    values = {
        "history_enabled": False,
        "integrations": IntegrationConfig(clamav_enabled=False, yara_enabled=False),
    }
    values.update(overrides)
    return Config(**values)


def test_version_info_and_rules_report():
    info = api.version_info(config=quiet_config())
    for key in (
        "name",
        "version",
        "api_version",
        "python_version",
        "platform",
        "rules_version",
        "data_directory",
        "history_database",
    ):
        assert key in info
    assert info["name"] == "RATScan"
    assert info["version"] == "1.0.0"
    assert info["api_version"] == "1.0"
    report = api.list_rules_report(config=quiet_config(disabled_rules=("RATSCAN-GEN-001",)))
    assert report["version"] == "2026.12.1"
    assert report["count"] == 69
    assert all(rule["id"] != "RATSCAN-GEN-001" for rule in report["rules"])
    assert all(
        {"id", "name", "category", "severity", "confidence", "remediation"} <= set(rule)
        for rule in report["rules"]
    )
    limited = api.list_rules_report(
        config=quiet_config(enabled_rules=("RATSCAN-JAVA-001",), disabled_rules=("NOPE-1",))
    )
    assert limited["count"] == 1
    assert limited["warnings"]


def test_scan_path_and_inspect_path(tmp_path):
    clean = make_clean_fabric_jar(tmp_path / "clean.jar")
    result = api.scan_path(clean, config=quiet_config())
    assert result["verdict"] == "CLEAN"
    info = api.inspect_path(clean, config=quiet_config())
    assert info["name"] == "clean.jar"
    assert info["format"] == "jar"
    assert len(info["sha256"]) == 64
    assert info["metadata"]["minecraft"] or "minecraft" in info["metadata"]
    with pytest.raises(FileNotFoundError):
        api.scan_path(tmp_path / "missing.jar", config=quiet_config())
    with pytest.raises(FileNotFoundError):
        api.inspect_path(tmp_path / "missing.jar", config=quiet_config())


def test_scan_paths_returns_full_report(tmp_path):
    clean_jar = make_clean_fabric_jar(tmp_path / "clean.jar")
    suspicious_jar = make_suspicious_jar(tmp_path / "bad.jar")
    report = api.scan_paths(
        [clean_jar, suspicious_jar, tmp_path / "missing.bin"], config=quiet_config()
    )
    assert report["tool"] == "RATScan"
    assert report["summary"]["files"] == 3
    verdicts = sorted(item["verdict"] for item in report["results"])
    assert verdicts == ["CLEAN", "ERROR", "MALICIOUS"]
    assert report["summary"]["overall_verdict"] == "MALICIOUS"
    json_text = api.report_to_json(report)
    assert json.loads(json_text)["summary"]["files"] == 3
    html_text = api.report_to_html(report)
    assert "<!DOCTYPE html>" in html_text


def test_scan_paths_can_save_and_list_history(tmp_path):
    config = quiet_config(history_enabled=True)
    clean_jar = make_clean_fabric_jar(tmp_path / "clean.jar")
    api.scan_path(clean_jar, config=config, save_history=True)
    overview = api.history_overview(config=config)
    assert len(overview) == 1
    assert overview[0]["file_name"] == "clean.jar"
    assert overview[0]["verdict"] == "CLEAN"
    assert api.history_overview(config=config, search="clean")[0]["file_name"] == "clean.jar"
    assert api.history_overview(config=config, search="nothing-matches") == []


def test_scan_paths_excludes_and_recursive(tmp_path):
    (tmp_path / "top.txt").write_text("hello", encoding="utf-8")
    sub = tmp_path / "sub"
    sub.mkdir()
    (sub / "nested.txt").write_text("hello nested", encoding="utf-8")
    (tmp_path / "ignored.log").write_text("log", encoding="utf-8")
    config = quiet_config(exclusions=("*.log",))
    top_only = api.scan_paths([tmp_path], config=config)
    assert top_only["summary"]["files"] == 1
    recursive = api.scan_paths([tmp_path], recursive=True, config=config)
    assert recursive["summary"]["files"] == 2
    assert {item["name"] for item in recursive["results"]} == {"top.txt", "nested.txt"}


def test_pe_scan_through_api(tmp_path):
    exe = tmp_path / "inj.exe"
    exe.write_bytes(
        build_pe(
            imports={
                "KERNEL32.dll": [
                    "OpenProcess",
                    "VirtualAllocEx",
                    "WriteProcessMemory",
                    "CreateRemoteThread",
                ]
            }
        )
    )
    result = api.scan_path(exe, config=quiet_config())
    assert result["format"] == "pe"
    assert any(finding["id"] == "RATSCAN-PE-001" for finding in result["findings"])


def test_load_config_for_api(tmp_path):
    path = tmp_path / "ratscan.toml"
    path.write_text("[limits]\nmax_archive_entries = 12\n", encoding="utf-8")
    config = api.load_config_for_api(path)
    assert config.limits.max_archive_entries == 12
    assert isinstance(api.load_config_for_api(), Config)
    with pytest.raises(ConfigError):
        api.load_config_for_api(tmp_path / "missing.toml")


def test_api_does_not_print(tmp_path, capsys):
    clean = make_clean_fabric_jar(tmp_path / "clean.jar")
    api.scan_path(clean, config=quiet_config())
    api.list_rules_report(config=quiet_config())
    api.version_info(config=quiet_config())
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""
