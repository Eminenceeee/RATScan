from __future__ import annotations

from dataclasses import replace

import pytest

from ratscan.config import (
    KNOWN_ANALYZERS,
    Config,
    ConfigError,
    Limits,
    config_from_dict,
    config_to_dict,
    load_config,
)


def test_default_config_is_secure():
    config = Config()
    assert config.limits.max_archive_entries == 5000
    assert config.limits.max_member_uncompressed == 100 * 1024 * 1024
    assert config.limits.max_total_uncompressed == 500 * 1024 * 1024
    assert config.limits.max_nesting_depth == 3
    assert config.limits.timeout_seconds > 0
    assert config.history_enabled is True
    assert config.enabled_analyzers == KNOWN_ANALYZERS
    assert config.log_level == "WARNING"


def test_full_valid_config_from_dict():
    raw = {
        "limits": {
            "max_file_size": 1024 * 1024,
            "max_archive_entries": 100,
            "max_nesting_depth": 2,
            "timeout_seconds": 5.5,
        },
        "analysis": {"enabled_analyzers": ["archive", "java"], "jobs": 2},
        "detection": {"enabled_rules": ["RATSCAN-JAVA-001"], "disabled_rules": ["RATSCAN-GEN-001"]},
        "exclusions": {"patterns": ["*.log"]},
        "reports": {"directory": "out"},
        "history": {"enabled": False, "database": "custom.db"},
        "logging": {"level": "debug"},
        "updates": {"rules_source": "/tmp/rules", "intel_source": "/tmp/intel.json"},
        "integrations": {
            "clamav_enabled": False,
            "clamav_path": "/usr/bin/clamscan",
            "clamav_database": "/var/lib/clamav",
            "yara_enabled": True,
            "yara_rules_dir": "/tmp/yara",
        },
    }
    config = config_from_dict(raw)
    assert config.limits.max_file_size == 1024 * 1024
    assert config.limits.timeout_seconds == 5.5
    assert config.enabled_analyzers == ("archive", "java")
    assert config.jobs == 2
    assert config.disabled_rules == ("RATSCAN-GEN-001",)
    assert config.exclusions == ("*.log",)
    assert config.report_directory == "out"
    assert config.history_enabled is False
    assert config.history_database == "custom.db"
    assert config.log_level == "DEBUG"
    assert config.integrations.clamav_path == "/usr/bin/clamscan"
    assert config.integrations.clamav_database == "/var/lib/clamav"
    data = config_to_dict(config)
    assert data["limits"]["max_archive_entries"] == 100
    assert data["fingerprint"] == config.fingerprint()


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        ({"unknown": {}}, "Unknown configuration section"),
        ({"limits": {"nope": 1}}, "Unknown limits key"),
        ({"limits": {"max_file_size": "big"}}, "must be an integer"),
        ({"limits": {"max_file_size": True}}, "must be an integer"),
        ({"limits": {"max_file_size": 0}}, "at least"),
        ({"limits": {"max_file_size": 10**15}}, "hard safety ceiling"),
        ({"limits": {"max_nesting_depth": 99}}, "hard safety ceiling"),
        ({"limits": {"max_compression_ratio": "fast"}}, "must be a number"),
        ({"limits": {"timeout_seconds": 0}}, "at least"),
        ({"analysis": {"enabled_analyzers": ["archive", "magic"]}}, "Unknown analyzer"),
        ({"analysis": {"enabled_analyzers": []}}, "at least one analyzer"),
        ({"analysis": {"enabled_analyzers": "java"}}, "list of strings"),
        ({"analysis": {"jobs": 100}}, "between 0 and 32"),
        ({"analysis": {"jobs": True}}, "must be int"),
        ({"detection": {"disabled_rules": "X"}}, "list of strings"),
        ({"exclusions": {"patterns": "*.log"}}, "list of strings"),
        ({"reports": {"directory": 5}}, "must be str"),
        ({"history": {"enabled": "yes"}}, "bool"),
        ({"logging": {"level": "LOUD"}}, "logging.level"),
        ({"updates": {"rules_source": 1}}, "must be str"),
        ({"integrations": {"clamav_enabled": 1}}, "bool"),
        ({"integrations": {"clamav_database": 5}}, "must be str"),
        ({"integrations": {"mystery": True}}, "Unknown integrations key"),
    ],
)
def test_invalid_config_is_rejected(raw, message):
    with pytest.raises(ConfigError, match=message):
        config_from_dict(raw)


def test_limits_cannot_be_disabled_silently():
    limits = Limits()
    with pytest.raises((AttributeError, TypeError)):
        limits.max_archive_entries = 0  # type: ignore[misc]
    assert replace(limits, max_archive_entries=10).max_archive_entries == 10


def test_load_config_from_file(tmp_path):
    path = tmp_path / "ratscan.toml"
    path.write_text(
        '[limits]\nmax_archive_entries = 42\n[logging]\nlevel = "INFO"\n', encoding="utf-8"
    )
    config = load_config(path, explicit=True)
    assert config.limits.max_archive_entries == 42
    assert config.log_level == "INFO"


def test_load_config_missing_explicit_file(tmp_path):
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "missing.toml", explicit=True)


def test_load_config_invalid_toml(tmp_path):
    path = tmp_path / "bad.toml"
    path.write_text("[limits\nmax = 1", encoding="utf-8")
    with pytest.raises(ConfigError, match="Invalid TOML"):
        load_config(path, explicit=True)


def test_default_config_path_uses_cwd_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert load_config().limits.max_archive_entries == 5000
    (tmp_path / "ratscan.toml").write_text("[limits]\nmax_archive_entries = 7\n", encoding="utf-8")
    assert load_config().limits.max_archive_entries == 7


def test_config_env_override(tmp_path, monkeypatch):
    path = tmp_path / "env.toml"
    path.write_text("[limits]\nmax_archive_entries = 8\n", encoding="utf-8")
    monkeypatch.setenv("RATSCAN_CONFIG", str(path))
    assert load_config().limits.max_archive_entries == 8


def test_fingerprint_changes_with_analysis_settings_only():
    base = Config()
    assert base.fingerprint() == Config().fingerprint()
    assert (
        base.fingerprint()
        != replace(base, limits=replace(base.limits, max_archive_entries=10)).fingerprint()
    )
    assert base.fingerprint() != replace(base, enabled_analyzers=("archive",)).fingerprint()
    assert base.fingerprint() != replace(base, disabled_rules=("RATSCAN-GEN-001",)).fingerprint()
    assert (
        base.fingerprint()
        != replace(
            base, integrations=replace(base.integrations, clamav_enabled=False)
        ).fingerprint()
    )
    # Presentation/history settings do not change analysis results.
    assert (
        base.fingerprint()
        == replace(base, exclusions=("*.x",), report_directory="x", log_level="DEBUG").fingerprint()
    )
