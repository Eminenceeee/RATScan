"""Local SQLite scan history.

History is local to the user, stores the JSON report (not copies of scanned
files), and never treats a cached result as valid when the scanner version,
rule pack or analysis configuration has changed.
"""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from typing import Any

from ratscan.config import Config, data_dir

VERDICTS = ("CLEAN", "SUSPICIOUS", "MALICIOUS", "INCONCLUSIVE", "ERROR")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    scan_id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    file_name TEXT NOT NULL,
    file_path TEXT NOT NULL DEFAULT '',
    file_hash TEXT NOT NULL DEFAULT '',
    file_size INTEGER NOT NULL DEFAULT 0,
    file_type TEXT NOT NULL DEFAULT '',
    verdict TEXT NOT NULL,
    risk_score INTEGER NOT NULL DEFAULT 0,
    confidence TEXT NOT NULL DEFAULT '',
    findings_summary TEXT NOT NULL DEFAULT '[]',
    scanner_version TEXT NOT NULL DEFAULT '',
    rules_version TEXT NOT NULL DEFAULT '',
    config_fingerprint TEXT NOT NULL DEFAULT '',
    cache_key TEXT NOT NULL DEFAULT '',
    duration_ms INTEGER NOT NULL DEFAULT 0,
    result_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scans_hash ON scans(file_hash);
CREATE INDEX IF NOT EXISTS idx_scans_timestamp ON scans(timestamp);
"""


class HistoryError(RuntimeError):
    """Raised when scan history cannot be read or written."""


def default_db_path(config: Config | None = None) -> Path:
    if config is not None and config.history_database:
        return Path(config.history_database).expanduser()
    override = os.environ.get("RATSCAN_HISTORY_DB")
    if override:
        return Path(override).expanduser()
    return data_dir() / "history.db"


def _connect(db_path: str | os.PathLike[str], *, create: bool = True) -> sqlite3.Connection:
    path = Path(db_path)
    if not create and not path.exists():
        raise HistoryError(f"History database not found: {path}")
    try:
        if create:
            path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(str(path), timeout=10)
        connection.row_factory = sqlite3.Row
        if create:
            connection.executescript(_SCHEMA)
            columns = {row[1] for row in connection.execute("PRAGMA table_info(scans)")}
            if "cache_key" not in columns:
                connection.execute(
                    "ALTER TABLE scans ADD COLUMN cache_key TEXT NOT NULL DEFAULT ''"
                )
                connection.commit()
        return connection
    except (sqlite3.Error, OSError) as exc:
        raise HistoryError(f"Cannot open history database: {exc}") from exc


def _findings_summary(result: dict[str, Any]) -> list[dict[str, str]]:
    summary: list[dict[str, str]] = []
    for finding in result.get("findings", [])[:25]:
        if isinstance(finding, dict):
            summary.append(
                {
                    "id": str(finding.get("id", "")),
                    "name": str(finding.get("name", "")),
                    "severity": str(finding.get("severity", "")),
                }
            )
    return summary


def add_scan(
    db_path: str | os.PathLike[str], result: dict[str, Any], *, cache_key: str | None = None
) -> None:
    """Store one scan result. Replaces an entry with the same scan id."""
    required = ("scan_id", "timestamp", "verdict")
    missing = [key for key in required if not result.get(key)]
    if missing:
        raise HistoryError(f"Cannot store incomplete scan result: missing {', '.join(missing)}")
    record = (
        str(result["scan_id"]),
        str(result["timestamp"]),
        str(result.get("name", "")),
        str(result.get("path", "")),
        str(result.get("sha256", "")).lower(),
        int(result.get("size_bytes", 0) or 0),
        str(result.get("format", "")),
        str(result["verdict"]),
        int(result.get("risk_score", 0) or 0),
        str(result.get("confidence", "")),
        json.dumps(_findings_summary(result), ensure_ascii=False, separators=(",", ":")),
        str(result.get("scanner_version", "")),
        str(result.get("rules_version", "")),
        str(result.get("config_fingerprint", "")),
        cache_key if cache_key is not None else str(result.get("config_fingerprint", "")),
        int(result.get("duration_ms", 0) or 0),
        json.dumps(result, ensure_ascii=False, separators=(",", ":")),
    )
    connection = _connect(db_path)
    try:
        connection.execute(
            """
            INSERT OR REPLACE INTO scans (
                scan_id, timestamp, file_name, file_path, file_hash, file_size, file_type,
                verdict, risk_score, confidence, findings_summary, scanner_version,
                rules_version, config_fingerprint, cache_key, duration_ms, result_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            record,
        )
        connection.commit()
    except sqlite3.Error as exc:
        raise HistoryError(f"Cannot save scan history: {exc}") from exc
    finally:
        connection.close()


def find_valid_scan(
    db_path: str | os.PathLike[str],
    sha256: str,
    *,
    scanner_version: str,
    rules_version: str,
    config_fingerprint: str,
    cache_key: str | None = None,
) -> dict[str, Any] | None:
    """Return a cached result when hash, scanner version, rules, config and inputs match.

    ``cache_key`` is optional for backward compatibility. When given, it must match
    the stored key in addition to the other fields.
    """
    path = Path(db_path)
    if not sha256 or not path.exists():
        return None
    connection = _connect(path, create=False)
    try:
        if cache_key is not None:
            row = connection.execute(
                """
                SELECT result_json FROM scans
                WHERE file_hash = ? AND scanner_version = ? AND rules_version = ?
                  AND config_fingerprint = ? AND cache_key = ? AND verdict != 'ERROR'
                ORDER BY timestamp DESC, rowid DESC LIMIT 1
                """,
                (sha256.lower(), scanner_version, rules_version, config_fingerprint, cache_key),
            ).fetchone()
        else:
            row = connection.execute(
                """
                SELECT result_json FROM scans
                WHERE file_hash = ? AND scanner_version = ? AND rules_version = ?
                  AND config_fingerprint = ? AND verdict != 'ERROR'
                ORDER BY timestamp DESC, rowid DESC LIMIT 1
                """,
                (sha256.lower(), scanner_version, rules_version, config_fingerprint),
            ).fetchone()
    except sqlite3.Error as exc:
        raise HistoryError(f"Cannot read scan history: {exc}") from exc
    finally:
        connection.close()
    if row is None:
        return None
    try:
        data = json.loads(row["result_json"])
    except (TypeError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _summary_row(row: sqlite3.Row) -> dict[str, Any]:
    try:
        findings = json.loads(row["findings_summary"]) if row["findings_summary"] else []
    except (TypeError, json.JSONDecodeError):
        findings = []
    return {
        "scan_id": row["scan_id"],
        "timestamp": row["timestamp"],
        "file_name": row["file_name"],
        "file_path": row["file_path"],
        "file_hash": row["file_hash"],
        "file_size": row["file_size"],
        "file_type": row["file_type"],
        "verdict": row["verdict"],
        "risk_score": row["risk_score"],
        "confidence": row["confidence"],
        "findings_count": len(findings),
        "findings": findings,
        "scanner_version": row["scanner_version"],
        "rules_version": row["rules_version"],
        "duration_ms": row["duration_ms"],
    }


def list_scans(
    db_path: str | os.PathLike[str],
    *,
    limit: int = 20,
    search: str | None = None,
    verdict: str | None = None,
) -> list[dict[str, Any]]:
    """Return scan summaries, newest first."""
    path = Path(db_path)
    if not path.exists():
        return []
    if limit < 1 or limit > 10_000:
        raise HistoryError("limit must be between 1 and 10000.")
    clauses: list[str] = []
    params: list[Any] = []
    if verdict:
        normalized = verdict.upper()
        if normalized not in VERDICTS:
            raise HistoryError(f"Unknown verdict filter: {verdict}")
        clauses.append("verdict = ?")
        params.append(normalized)
    if search:
        escaped = search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        clauses.append(
            "(file_name LIKE ? ESCAPE '\\' OR file_hash LIKE ? ESCAPE '\\' OR scan_id LIKE ? ESCAPE '\\')"
        )
        pattern = f"%{escaped}%"
        params.extend([pattern, pattern, pattern])
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    params.append(limit)
    connection = _connect(path, create=False)
    try:
        rows = connection.execute(
            f"""
            SELECT scan_id, timestamp, file_name, file_path, file_hash, file_size, file_type,
                   verdict, risk_score, confidence, findings_summary, scanner_version,
                   rules_version, duration_ms
            FROM scans{where}
            ORDER BY timestamp DESC, rowid DESC LIMIT ?
            """,
            params,
        ).fetchall()
    except sqlite3.Error as exc:
        raise HistoryError(f"Cannot read scan history: {exc}") from exc
    finally:
        connection.close()
    return [_summary_row(row) for row in rows]


def get_scan(db_path: str | os.PathLike[str], scan_id: str) -> dict[str, Any] | None:
    path = Path(db_path)
    if not path.exists():
        return None
    connection = _connect(path, create=False)
    try:
        row = connection.execute(
            "SELECT result_json FROM scans WHERE scan_id = ?", (scan_id,)
        ).fetchone()
    except sqlite3.Error as exc:
        raise HistoryError(f"Cannot read scan history: {exc}") from exc
    finally:
        connection.close()
    if row is None:
        return None
    try:
        data = json.loads(row["result_json"])
    except (TypeError, json.JSONDecodeError) as exc:
        raise HistoryError(f"Stored scan result is corrupt: {exc}") from exc
    return data if isinstance(data, dict) else None


def clear_history(db_path: str | os.PathLike[str]) -> int:
    path = Path(db_path)
    if not path.exists():
        return 0
    connection = _connect(path, create=False)
    try:
        cursor = connection.execute("DELETE FROM scans")
        connection.commit()
        return int(cursor.rowcount or 0)
    except sqlite3.Error as exc:
        raise HistoryError(f"Cannot clear scan history: {exc}") from exc
    finally:
        connection.close()
