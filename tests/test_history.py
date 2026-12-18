from __future__ import annotations

import sqlite3

import pytest

from ratscan.config import Config
from ratscan.history import (
    HistoryError,
    add_scan,
    clear_history,
    default_db_path,
    find_valid_scan,
    get_scan,
    list_scans,
)


def make_result(**overrides):
    result = {
        "scan_id": "scan-1",
        "timestamp": "2026-01-01T00:00:00Z",
        "name": "mod.jar",
        "path": "/tmp/mod.jar",
        "sha256": "a" * 64,
        "size_bytes": 1234,
        "format": "jar",
        "verdict": "CLEAN",
        "risk_score": 0,
        "confidence": "HIGH",
        "findings": [{"id": "R-1", "name": "Example", "severity": "LOW"}],
        "scanner_version": "1.0.0",
        "rules_version": "2026.12.1",
        "config_fingerprint": "fp-1",
        "duration_ms": 12,
    }
    result.update(overrides)
    return result


def test_add_and_retrieve_scan(tmp_path):
    db = tmp_path / "history.db"
    add_scan(db, make_result())
    stored = get_scan(db, "scan-1")
    assert stored is not None
    assert stored["name"] == "mod.jar"
    assert stored["findings"][0]["id"] == "R-1"
    assert get_scan(db, "missing") is None
    rows = list_scans(db)
    assert len(rows) == 1
    assert rows[0]["file_hash"] == "a" * 64
    assert rows[0]["findings_count"] == 1
    assert rows[0]["findings"][0]["severity"] == "LOW"


def test_history_stores_full_result_not_file_copy(tmp_path):
    db = tmp_path / "history.db"
    add_scan(db, make_result())
    connection = sqlite3.connect(db)
    columns = [row[1] for row in connection.execute("PRAGMA table_info(scans)")]
    connection.close()
    assert "result_json" in columns
    assert "file_path" in columns
    assert not any("content" in column or "blob" in column for column in columns)


def test_cache_reuse_requires_matching_context(tmp_path):
    db = tmp_path / "history.db"
    add_scan(db, make_result())
    kwargs = {
        "scanner_version": "1.0.0",
        "rules_version": "2026.12.1",
        "config_fingerprint": "fp-1",
    }
    assert find_valid_scan(db, "A" * 64, **kwargs)["scan_id"] == "scan-1"
    assert find_valid_scan(db, "b" * 64, **kwargs) is None
    assert find_valid_scan(db, "a" * 64, **{**kwargs, "scanner_version": "1.0.1"}) is None
    assert find_valid_scan(db, "a" * 64, **{**kwargs, "rules_version": "2026.12.2"}) is None
    assert find_valid_scan(db, "a" * 64, **{**kwargs, "config_fingerprint": "fp-2"}) is None


def test_error_results_are_never_reused(tmp_path):
    db = tmp_path / "history.db"
    add_scan(db, make_result(verdict="ERROR"))
    assert (
        find_valid_scan(
            db,
            "a" * 64,
            scanner_version="1.0.0",
            rules_version="2026.12.1",
            config_fingerprint="fp-1",
        )
        is None
    )


def test_find_valid_scan_missing_or_corrupt(tmp_path):
    assert (
        find_valid_scan(
            tmp_path / "missing.db",
            "a" * 64,
            scanner_version="1.0.0",
            rules_version="2026.12.1",
            config_fingerprint="fp-1",
        )
        is None
    )
    db = tmp_path / "history.db"
    add_scan(db, make_result())
    connection = sqlite3.connect(db)
    connection.execute("UPDATE scans SET result_json = 'not json'")
    connection.commit()
    connection.close()
    assert (
        find_valid_scan(
            db,
            "a" * 64,
            scanner_version="1.0.0",
            rules_version="2026.12.1",
            config_fingerprint="fp-1",
        )
        is None
    )
    with pytest.raises(HistoryError, match="corrupt"):
        get_scan(db, "scan-1")


def test_newest_valid_result_wins(tmp_path):
    db = tmp_path / "history.db"
    add_scan(db, make_result(scan_id="older", timestamp="2026-01-01T00:00:00Z", verdict="CLEAN"))
    add_scan(
        db, make_result(scan_id="newer", timestamp="2026-02-01T00:00:00Z", verdict="SUSPICIOUS")
    )
    add_scan(db, make_result(scan_id="errored", timestamp="2026-03-01T00:00:00Z", verdict="ERROR"))
    cached = find_valid_scan(
        db,
        "a" * 64,
        scanner_version="1.0.0",
        rules_version="2026.12.1",
        config_fingerprint="fp-1",
    )
    assert cached["scan_id"] == "newer"


def test_list_filters_and_ordering(tmp_path):
    db = tmp_path / "history.db"
    add_scan(db, make_result(scan_id="s1", name="alpha.jar", timestamp="2026-01-01T00:00:00Z"))
    add_scan(
        db,
        make_result(
            scan_id="s2",
            name="beta.zip",
            verdict="SUSPICIOUS",
            timestamp="2026-01-02T00:00:00Z",
            sha256="b" * 64,
        ),
    )
    add_scan(
        db,
        make_result(
            scan_id="s3", name="100%_weird.exe", timestamp="2026-01-03T00:00:00Z", sha256="c" * 64
        ),
    )
    assert [row["scan_id"] for row in list_scans(db)] == ["s3", "s2", "s1"]
    assert [row["scan_id"] for row in list_scans(db, limit=1)] == ["s3"]
    assert [row["scan_id"] for row in list_scans(db, verdict="SUSPICIOUS")] == ["s2"]
    assert [row["scan_id"] for row in list_scans(db, search="alpha")] == ["s1"]
    assert [row["scan_id"] for row in list_scans(db, search="100%_")] == ["s3"]
    assert [row["scan_id"] for row in list_scans(db, search="b" * 12)] == ["s2"]
    with pytest.raises(HistoryError, match="verdict"):
        list_scans(db, verdict="MAYBE")
    with pytest.raises(HistoryError, match="limit"):
        list_scans(db, limit=0)


def test_missing_database_is_empty_not_error(tmp_path):
    db = tmp_path / "none.db"
    assert list_scans(db) == []
    assert get_scan(db, "x") is None
    assert clear_history(db) == 0


def test_clear_history(tmp_path):
    db = tmp_path / "history.db"
    add_scan(db, make_result(scan_id="s1"))
    add_scan(db, make_result(scan_id="s2"))
    assert clear_history(db) == 2
    assert list_scans(db) == []


def test_incomplete_result_is_rejected(tmp_path):
    with pytest.raises(HistoryError, match="incomplete"):
        add_scan(tmp_path / "h.db", {"scan_id": "x"})


def test_default_db_path_uses_config_env_and_home(tmp_path, monkeypatch):
    config = Config(history_database=str(tmp_path / "custom.db"))
    assert default_db_path(config) == tmp_path / "custom.db"
    monkeypatch.setenv("RATSCAN_HISTORY_DB", str(tmp_path / "env.db"))
    assert default_db_path(Config()) == tmp_path / "env.db"
    monkeypatch.delenv("RATSCAN_HISTORY_DB")
    assert default_db_path(Config()).name == "history.db"
    assert default_db_path(Config()).parent.name == "ratscan-home"


def test_unwritable_database_raises_history_error(tmp_path):
    folder = tmp_path / "as_dir"
    folder.mkdir()
    with pytest.raises(HistoryError):
        add_scan(folder, make_result())
    with pytest.raises(HistoryError):
        list_scans(folder)
