"""Stable, UI-independent Python API for RATScan.

Every function returns JSON-serialisable dictionaries or lists and never
prints to stdout/stderr. A future desktop frontend (for example Tauri +
React) should call the CLI with ``--json`` or embed this module through a
local sidecar process. See docs/DESKTOP_INTEGRATION.md.
"""

from __future__ import annotations

import platform
import sys
from pathlib import Path
from typing import Any

from ratscan import __version__
from ratscan.config import Config, data_dir, default_config_path, load_config
from ratscan.engine import ScanEngine, utc_now_iso
from ratscan.history import default_db_path, list_scans
from ratscan.reporting import build_report, render_html, render_json
from ratscan.rules import load_rules

API_VERSION = "1.0"


def _engine(config: Config | None = None) -> ScanEngine:
    return ScanEngine(config)


def scan_path(
    path: str | Path,
    *,
    config: Config | None = None,
    use_cache: bool = False,
    save_history: bool = False,
) -> dict[str, Any]:
    """Scan one file and return its result dictionary.

    Raises FileNotFoundError or ValueError when ``path`` is not a regular file.
    """
    return _engine(config).scan_file(path, use_cache=use_cache, save_history=save_history)


def scan_paths(
    paths: list[str | Path],
    *,
    recursive: bool = False,
    config: Config | None = None,
    use_cache: bool = False,
    save_history: bool = False,
    jobs: int | None = None,
) -> dict[str, Any]:
    """Scan files/directories and return a full collection report dictionary."""
    config = config or Config()
    engine = ScanEngine(config)
    results = engine.scan_targets(
        list(paths),
        recursive=recursive,
        jobs=jobs,
        use_cache=use_cache,
        save_history=save_history,
    )
    return build_report(
        results,
        scanned_paths=[str(path) for path in paths],
        options={"recursive": recursive},
    )


def inspect_path(path: str | Path, *, config: Config | None = None) -> dict[str, Any]:
    """Return file facts and format metadata without producing a verdict."""
    return _engine(config).inspect_file(path)


def list_rules_report(*, config: Config | None = None) -> dict[str, Any]:
    """Return the active rule set (after allow/deny lists from config)."""
    config = config or Config()
    ruleset = load_rules()
    selected, warnings = ruleset.select(config.enabled_rules, config.disabled_rules)
    return {
        "version": ruleset.version,
        "rules_version": ruleset.version,
        "sources": list(ruleset.sources),
        "count": len(selected),
        "warnings": warnings + ruleset.errors,
        "rules": [
            {
                "id": rule.rule_id,
                "name": rule.name,
                "category": rule.category,
                "severity": rule.severity.value,
                "confidence": rule.confidence.value,
                "remediation": rule.remediation,
                "tags": list(rule.tags),
                "origin": rule.origin,
            }
            for rule in selected
        ],
    }


def version_info(*, config: Config | None = None) -> dict[str, Any]:
    """Return version and environment information."""
    config = config or Config()
    ruleset = load_rules()
    return {
        "name": "RATScan",
        "version": __version__,
        "api_version": API_VERSION,
        "python_version": sys.version.split()[0],
        "platform": platform.platform(),
        "rules_version": ruleset.version,
        "config_fingerprint": config.fingerprint(),
        "data_directory": str(data_dir()),
        "data_dir": str(data_dir()),
        "config_path": str(default_config_path() or ""),
        "history_database": str(default_db_path(config)),
        "history_db": str(default_db_path(config)),
        "report_schema_version": "1.0",
    }


def history_overview(
    *, limit: int = 20, config: Config | None = None, search: str | None = None
) -> list[dict[str, Any]]:
    """Return recent scan summaries from local history."""
    config = config or Config()
    return list_scans(default_db_path(config), limit=limit, search=search)


def load_config_for_api(path: str | Path | None = None) -> Config:
    """Load configuration, raising ratscan.config.ConfigError on invalid input."""
    return load_config(path, explicit=path is not None)


def report_to_json(report: dict[str, Any]) -> str:
    return render_json(report)


def report_to_html(report: dict[str, Any]) -> str:
    return render_html(report)


__all__ = [
    "API_VERSION",
    "history_overview",
    "inspect_path",
    "list_rules_report",
    "load_config_for_api",
    "report_to_html",
    "report_to_json",
    "scan_path",
    "scan_paths",
    "utc_now_iso",
    "version_info",
]
