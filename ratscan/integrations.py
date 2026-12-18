"""Optional external engine integrations (YARA, ClamAV).

Both engines are optional. RATScan remains fully functional without them.
An engine is reported as "used" only if it actually executed for the scan,
and detections are never invented for engines that were not run.
"""

from __future__ import annotations

import importlib.util
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ratscan.config import Config
from ratscan.context import AnalysisContext
from ratscan.models import Confidence, Evidence, Finding, Severity

MAX_ENGINE_INPUT_BYTES = 64 * 1024 * 1024
CLAMAV_TIMEOUT_CAP_SECONDS = 120
MAX_YARA_RULE_FILES = 512


@dataclass
class EngineReport:
    name: str
    available: bool
    enabled: bool
    used: bool = False
    detail: str = ""
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "available": self.available,
            "enabled": self.enabled,
            "used": self.used,
            "detail": self.detail,
            "findings": len(self.findings),
        }


def yara_available() -> bool:
    try:
        return importlib.util.find_spec("yara") is not None
    except (ImportError, ValueError):
        return False


def find_clamav(config: Config) -> str | None:
    candidate = config.integrations.clamav_path.strip() or "clamscan"
    return shutil.which(candidate)


def _run_yara(
    path: Path, ctx: AnalysisContext, config: Config, report: EngineReport
) -> list[Finding]:
    rules_dir = (
        Path(config.integrations.yara_rules_dir).expanduser()
        if config.integrations.yara_rules_dir
        else None
    )
    if rules_dir is None or not rules_dir.is_dir():
        report.detail = "YARA rules directory is not configured or does not exist."
        if config.integrations.yara_rules_dir:
            ctx.add_limitation("YARA rules directory does not exist; YARA was not run.")
            ctx.mark_incomplete()
        return []
    try:
        import yara  # type: ignore[import-not-found]
    except Exception as exc:  # noqa: BLE001
        report.detail = f"YARA module could not be imported: {type(exc).__name__}"
        ctx.add_limitation(f"YARA module could not be imported: {type(exc).__name__}")
        ctx.mark_incomplete()
        return []
    rule_files: dict[str, str] = {}
    try:
        candidates = sorted(rules_dir.iterdir())
    except OSError as exc:
        report.detail = f"YARA rules directory could not be read: {type(exc).__name__}"
        ctx.add_limitation(f"YARA rules directory could not be read: {type(exc).__name__}")
        ctx.mark_incomplete()
        return []
    for candidate in candidates:
        if candidate.suffix.lower() in (".yar", ".yara") and candidate.is_file():
            rule_files[f"rule_{len(rule_files)}"] = str(candidate)
    if not rule_files:
        report.detail = "No .yar/.yara files found in the YARA rules directory."
        ctx.add_limitation("No YARA rule files were found; YARA was not run.")
        ctx.mark_incomplete()
        return []
    if len(rule_files) > MAX_YARA_RULE_FILES:
        report.detail = (
            f"YARA rules directory has more than {MAX_YARA_RULE_FILES} rule files; "
            "YARA was not run."
        )
        ctx.add_limitation(
            f"YARA rules directory exceeds the {MAX_YARA_RULE_FILES}-file limit; YARA was not run."
        )
        ctx.mark_incomplete()
        return []
    try:
        compiled = yara.compile(filepaths=rule_files)
    except Exception as exc:  # noqa: BLE001
        report.detail = f"YARA rules could not be compiled: {type(exc).__name__}"
        ctx.add_limitation(f"YARA rules failed to compile: {type(exc).__name__}")
        ctx.mark_incomplete()
        return []
    try:
        if path.stat().st_size > MAX_ENGINE_INPUT_BYTES:
            report.detail = "File exceeds the YARA engine input limit; YARA was not run."
            ctx.add_limitation("File was too large for the optional YARA engine.")
            ctx.mark_incomplete()
            return []
        data = path.read_bytes()
    except OSError as exc:
        report.detail = f"File could not be read for YARA: {type(exc).__name__}"
        ctx.add_limitation(f"File could not be read for YARA: {type(exc).__name__}")
        ctx.mark_incomplete()
        return []
    if len(data) > MAX_ENGINE_INPUT_BYTES:
        report.detail = "File exceeds the YARA engine input limit; YARA was not run."
        ctx.add_limitation("File was too large for the optional YARA engine.")
        ctx.mark_incomplete()
        return []
    report.used = True
    report.detail = f"Scanned with {len(rule_files)} YARA rule file(s)."
    ctx.add_analyzer("yara")
    ctx.add_capability("YARA rule matching (optional engine)")
    findings: list[Finding] = []
    try:
        matches = compiled.match(data=data)
    except Exception as exc:  # noqa: BLE001
        report.detail = f"YARA matching failed: {type(exc).__name__}"
        ctx.add_limitation(f"YARA matching failed: {type(exc).__name__}")
        ctx.mark_incomplete()
        return []
    for match in matches[:100]:
        meta = getattr(match, "meta", {}) or {}
        severity_text = str(meta.get("severity", "MEDIUM")).upper()
        try:
            severity = Severity(severity_text)
        except ValueError:
            severity = Severity.MEDIUM
        description = str(meta.get("description") or f"YARA rule '{match.rule}' matched.")
        finding = Finding(
            rule_id=f"YARA-{match.rule}",
            name=f"YARA rule match: {match.rule}",
            category="yara",
            severity=severity,
            confidence=Confidence.MEDIUM,
            explanation=description,
            remediation="Review the YARA rule and the matched region before running this file.",
            evidence=[
                Evidence(
                    summary=f"YARA rule {match.rule} matched",
                    location=ctx.target_label,
                    detail=str(meta.get("author", "YARA rule match"))[:240],
                    kind="yara",
                )
            ],
            location=ctx.target_label,
            source="yara",
            tags=["yara"],
        )
        findings.append(finding)
    report.findings = findings
    return findings


def _parse_clamav_output(output: str, label: str) -> list[Finding]:
    findings: list[Finding] = []
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped.endswith("FOUND"):
            continue
        parts = stripped.rsplit(":", 1)
        if len(parts) != 2:
            continue
        signature = parts[1].strip()
        if signature.endswith("FOUND"):
            signature = signature[: -len("FOUND")].strip()
        if not signature:
            signature = "unknown signature"
        findings.append(
            Finding(
                rule_id="CLAMAV-DETECTION",
                name=f"ClamAV detection: {signature}",
                category="antivirus",
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                explanation=f"ClamAV reported the file as infected (signature: {signature}).",
                remediation="Do not run this file. Quarantine it and verify the download source.",
                evidence=[
                    Evidence(
                        summary=f"ClamAV signature: {signature}",
                        location=label,
                        detail="Reported by the local ClamAV engine",
                        kind="antivirus",
                    )
                ],
                location=label,
                source="clamav",
                tags=["clamav", "antivirus"],
            )
        )
    return findings


def _run_clamav(
    path: Path, ctx: AnalysisContext, config: Config, executable: str, report: EngineReport
) -> list[Finding]:
    try:
        is_file = path.is_file()
        size = path.stat().st_size if is_file else 0
    except OSError as exc:
        report.detail = f"Target file metadata could not be read for ClamAV: {type(exc).__name__}"
        ctx.add_limitation(
            f"Optional ClamAV engine could not read target metadata: {type(exc).__name__}"
        )
        ctx.mark_incomplete()
        return []
    if not is_file:
        report.detail = "ClamAV was not run because the target is not a regular file."
        return []
    if size > MAX_ENGINE_INPUT_BYTES:
        report.detail = "File exceeds the ClamAV engine input limit; ClamAV was not run."
        ctx.add_limitation("File was too large for the optional ClamAV engine.")
        ctx.mark_incomplete()
        return []
    command = [executable, "--no-summary", "--stdout"]
    database = config.integrations.clamav_database.strip()
    if database:
        command.append(f"--database={Path(database).expanduser()}")
    command.append(str(path.resolve()))
    timeout = max(1.0, min(CLAMAV_TIMEOUT_CAP_SECONDS, ctx.remaining()))
    try:
        completed = subprocess.run(  # noqa: S603 - fixed argv, shell=False, user-configured executable
            command,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
            shell=False,
            stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        report.detail = f"ClamAV could not be executed: {type(exc).__name__}"
        ctx.add_limitation(f"Optional ClamAV engine failed to run: {type(exc).__name__}")
        ctx.mark_incomplete()
        return []
    report.used = True
    ctx.add_analyzer("clamav")
    ctx.add_capability("ClamAV antivirus scan (optional engine)")
    output = (completed.stdout or "") + "\n" + (completed.stderr or "")
    findings = _parse_clamav_output(output, ctx.target_label)
    if completed.returncode == 0:
        report.detail = "ClamAV scan completed: no detection."
    elif completed.returncode == 1 and findings:
        report.detail = f"ClamAV reported {len(findings)} detection(s)."
    elif completed.returncode == 1:
        report.detail = "ClamAV exited with code 1 but no detection line could be parsed."
        ctx.add_limitation("ClamAV exited with code 1 but produced no parseable detection.")
        ctx.mark_incomplete()
    else:
        report.detail = f"ClamAV exited with code {completed.returncode}."
        ctx.add_limitation(f"ClamAV reported an error (exit code {completed.returncode}).")
        ctx.mark_incomplete()
    report.findings = findings
    return findings


def run_optional_engines(
    path: Path | None,
    ctx: AnalysisContext,
    config: Config,
    *,
    allow_clamav: bool = True,
) -> tuple[list[Finding], list[dict[str, Any]]]:
    """Run enabled optional engines on the root file and return (findings, status)."""
    findings: list[Finding] = []
    reports: list[EngineReport] = []
    optional_enabled = "optional" in config.enabled_analyzers

    yara_report = EngineReport(
        name="yara",
        available=yara_available(),
        enabled=bool(config.integrations.yara_enabled and optional_enabled),
    )
    if not yara_report.enabled:
        yara_report.detail = (
            "Disabled in configuration."
            if not config.integrations.yara_enabled
            else "Optional analyzers are disabled."
        )
    elif not yara_report.available:
        yara_report.detail = "Not installed (optional dependency 'yara-python')."
    elif path is not None:
        findings.extend(_run_yara(path, ctx, config, yara_report))
    reports.append(yara_report)

    executable = find_clamav(config) if config.integrations.clamav_enabled else None
    clamav_report = EngineReport(
        name="clamav",
        available=executable is not None,
        enabled=bool(config.integrations.clamav_enabled and optional_enabled),
    )
    if not clamav_report.enabled:
        clamav_report.detail = (
            "Disabled in configuration."
            if not config.integrations.clamav_enabled
            else "Optional analyzers are disabled."
        )
    elif executable is None:
        clamav_report.detail = "Not installed (clamscan executable not found on PATH)."
    elif path is not None and allow_clamav:
        findings.extend(_run_clamav(path, ctx, config, executable, clamav_report))
    reports.append(clamav_report)
    return findings, [report.to_dict() for report in reports]


def engine_statuses(config: Config) -> list[dict[str, Any]]:
    """Return engine availability without running anything (for ``ratscan engines``)."""
    optional_enabled = "optional" in config.enabled_analyzers
    yara_avail = yara_available()
    clamav_path = find_clamav(config)
    return [
        {
            "name": "yara",
            "available": yara_avail,
            "enabled": bool(config.integrations.yara_enabled and optional_enabled),
            "rules_directory": config.integrations.yara_rules_dir,
            "detail": "installed"
            if yara_avail
            else "not installed (optional dependency 'yara-python')",
        },
        {
            "name": "clamav",
            "available": clamav_path is not None,
            "enabled": bool(config.integrations.clamav_enabled and optional_enabled),
            "path": clamav_path or "",
            "database": config.integrations.clamav_database,
            "detail": clamav_path or "clamscan executable not found on PATH",
        },
    ]
