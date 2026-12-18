"""Command-line interface for RATScan."""

from __future__ import annotations

import argparse
import json
import logging
import os
import platform
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any, TextIO

from ratscan import __version__, reporting, updater
from ratscan import history as history_mod
from ratscan.config import (
    LIMIT_CEILINGS,
    LIMIT_MINIMUMS,
    Config,
    ConfigError,
    config_to_dict,
    data_dir,
    default_config_path,
    load_config,
)
from ratscan.engine import ScanEngine
from ratscan.history import HistoryError, default_db_path
from ratscan.integrations import engine_statuses
from ratscan.models import Finding  # noqa: F401 - re-exported for type checkers
from ratscan.rules import (
    builtin_rules_dir,
    load_rules,
    validate_rule_files,
)

VERDICT_COLORS = {
    "CLEAN": "32",
    "SUSPICIOUS": "33",
    "MALICIOUS": "1;31",
    "INCONCLUSIVE": "36",
    "ERROR": "35",
}
SEVERITY_COLORS = {
    "CRITICAL": "1;31",
    "HIGH": "31",
    "MEDIUM": "33",
    "LOW": "34",
    "INFO": "90",
}
VERDICT_EXIT_THREAT = {"SUSPICIOUS", "MALICIOUS"}

EXAMPLES = """examples:
  ratscan scan suspicious.jar
  ratscan scan ./mods/ --recursive
  ratscan scan suspicious.exe --json
  ratscan scan suspicious.jar --html report.html
  ratscan info suspicious.jar
  ratscan history
  ratscan rules list
  ratscan rules update --from ./ratscan-pack
  ratscan version

exit codes:
  0  scan completed without SUSPICIOUS or MALICIOUS verdicts (CLEAN or INCONCLUSIVE)
  1  at least one file was SUSPICIOUS or MALICIOUS
  2  usage or configuration error, or a scan ERROR without a threat verdict
"""


class Palette:
    """Small ANSI colour helper that degrades to plain text."""

    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def paint(self, text: str, code: str) -> str:
        if not self.enabled or not code:
            return text
        return f"\x1b[{code}m{text}\x1b[0m"

    def verdict(self, verdict: str) -> str:
        padded = f"[{verdict}]".ljust(14)
        return self.paint(padded, VERDICT_COLORS.get(verdict, ""))

    def severity(self, severity: str) -> str:
        padded = severity.ljust(8)
        return self.paint(padded, SEVERITY_COLORS.get(severity, ""))

    def dim(self, text: str) -> str:
        return self.paint(text, "90")

    def bold(self, text: str) -> str:
        return self.paint(text, "1")

    def ok(self, text: str) -> str:
        return self.paint(text, "32")

    def warn(self, text: str) -> str:
        return self.paint(text, "33")

    def err(self, text: str) -> str:
        return self.paint(text, "31")


def _out(text: str = "", *, stream: TextIO | None = None, end: str = "\n") -> None:
    target = stream or sys.stdout
    try:
        print(text, file=target, end=end, flush=True)
    except UnicodeEncodeError:
        encoding = getattr(target, "encoding", None) or "ascii"
        safe = text.encode(encoding, errors="replace").decode(encoding, errors="replace")
        print(safe, file=target, end=end, flush=True)


def _err(text: str, *, stream: TextIO | None = None) -> None:
    _out(text, stream=stream or sys.stderr)


def _enable_windows_ansi() -> bool:
    if os.name != "nt":
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_ulong()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except Exception:  # noqa: BLE001
        return False


def _use_color(stream: TextIO, force_off: bool = False) -> bool:
    if force_off or os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    if not getattr(stream, "isatty", lambda: False)():
        return False
    return _enable_windows_ansi()


def _parse_size(text: str) -> int:
    raw = text.strip().upper().replace("_", "")
    multiplier = 1
    for suffix, factor in (
        ("KIB", 1024),
        ("MIB", 1024**2),
        ("GIB", 1024**3),
        ("KB", 1024),
        ("MB", 1024**2),
        ("GB", 1024**3),
        ("K", 1024),
        ("M", 1024**2),
        ("G", 1024**3),
        ("B", 1),
    ):
        if raw.endswith(suffix):
            multiplier = factor
            raw = raw[: -len(suffix)].strip()
            break
    try:
        value = int(float(raw) * multiplier)
    except (ValueError, OverflowError) as exc:
        raise ValueError(f"Invalid size value: {text!r}") from exc
    if value < 1:
        raise ValueError(f"Size must be positive: {text!r}")
    return value


def _load_config(args: argparse.Namespace) -> Config:
    config_path = getattr(args, "config", None) or getattr(args, "global_config", None)
    config = load_config(config_path, explicit=config_path is not None)
    limit_changes: dict[str, Any] = {}
    if getattr(args, "max_file_size", None) is not None:
        limit_changes["max_file_size"] = _parse_size(args.max_file_size)
    if getattr(args, "max_archive_entries", None) is not None:
        if args.max_archive_entries < 1:
            raise ConfigError("--max-archive-entries must be at least 1.")
        limit_changes["max_archive_entries"] = int(args.max_archive_entries)
    if getattr(args, "timeout", None) is not None:
        if args.timeout <= 0:
            raise ConfigError("--timeout must be positive.")
        limit_changes["timeout_seconds"] = float(args.timeout)
    for key, value in limit_changes.items():
        if value < LIMIT_MINIMUMS[key] or value > LIMIT_CEILINGS[key]:
            raise ConfigError(
                f"{key} must be between {LIMIT_MINIMUMS[key]} and {LIMIT_CEILINGS[key]}."
            )
    if limit_changes:
        config = replace(config, limits=replace(config.limits, **limit_changes))
    excludes = list(config.exclusions)
    for pattern in getattr(args, "exclude", None) or []:
        if pattern not in excludes:
            excludes.append(pattern)
    if excludes != list(config.exclusions):
        config = replace(config, exclusions=tuple(excludes))
    if getattr(args, "jobs", None) is not None:
        if args.jobs < 1 or args.jobs > 32:
            raise ConfigError("--jobs must be between 1 and 32.")
        config = replace(config, jobs=args.jobs)
    return config


def _configure_logging(config: Config) -> None:
    level = getattr(logging, config.log_level, logging.WARNING)
    logging.basicConfig(
        level=level, format="RATScan: %(levelname)s: %(message)s", stream=sys.stderr
    )


def _exit_code(results: list[dict[str, Any]]) -> int:
    verdicts = [str(item.get("verdict", "")).upper() for item in results]
    if any(verdict in VERDICT_EXIT_THREAT for verdict in verdicts):
        return 1
    if any(verdict == "ERROR" for verdict in verdicts):
        return 2
    return 0


# ---------------------------------------------------------------------------
# Human-readable rendering
# ---------------------------------------------------------------------------


def _print_result(result: dict[str, Any], style: Palette, verbose: bool = False) -> None:
    verdict = str(result.get("verdict", "ERROR")).upper()
    name = str(result.get("name", "?"))
    risk = result.get("risk_score", 0)
    findings = result.get("findings") or []
    duration = result.get("duration_ms", 0)
    cached = style.dim(" (cached)") if result.get("from_cache") else ""
    _out(
        f"{style.verdict(verdict)} {name}  risk {risk}/100  {len(findings)} finding(s)  {duration} ms{cached}"
    )
    if not verbose:
        return
    _out(f"    Type        : {result.get('type', '')} [{result.get('format', '')}]")
    _out(f"    Path        : {result.get('path', '')}")
    _out(f"    Size        : {result.get('size_bytes', 0)} bytes")
    _out(f"    SHA-256     : {result.get('sha256') or 'not calculated'}")
    _out(
        f"    Verdict     : {verdict} (risk {risk}/100, confidence {result.get('confidence', '')}, "
        f"coverage {result.get('coverage', 'none')})"
    )
    if result.get("error"):
        _out(f"    Error       : {result.get('error')}")
    for finding in findings:
        severity = str(finding.get("severity", "INFO")).upper()
        _out(
            f"    {style.severity(severity)} {finding.get('name', '')} [{finding.get('id', '')}] "
            f"confidence {finding.get('confidence', '')} score {finding.get('score', 0)}"
        )
        _out(f"             {finding.get('explanation', '')}")
        for item in finding.get("evidence") or []:
            location = item.get("location") or ""
            detail = item.get("detail") or ""
            _out(
                f"             - {item.get('summary', '')} @ {location} {('- ' + detail) if detail else ''}".rstrip()
            )
        if finding.get("remediation"):
            _out(f"             Action: {finding.get('remediation')}")
    analyzers = result.get("analyzers_used") or []
    if analyzers:
        _out(f"    Analyzers   : {', '.join(str(item) for item in analyzers)}")
    capabilities = result.get("capabilities") or []
    if capabilities:
        _out(f"    Capabilities: {'; '.join(str(item) for item in capabilities)}")
    limitations = result.get("limitations") or []
    if limitations:
        _out("    Limitations :")
        for item in limitations:
            _out(f"      - {item}")
    actions = result.get("recommended_actions") or []
    if actions:
        _out("    Next steps  :")
        for item in actions:
            _out(f"      - {item}")


def _print_summary(report: dict[str, Any], style: Palette) -> None:
    summary = report.get("summary") or {}
    overall = str(summary.get("overall_verdict", "INCONCLUSIVE"))
    _out("")
    _out(style.bold("Scan summary"))
    _out(f"  Files analyzed : {summary.get('files', 0)}")
    for key in ("CLEAN", "SUSPICIOUS", "MALICIOUS", "INCONCLUSIVE", "ERROR"):
        count = summary.get(key.lower(), 0)
        _out(f"  {key:<14} : {count}")
    _out(f"  Total findings : {summary.get('total_findings', 0)}")
    _out(f"  Highest risk   : {summary.get('max_risk_score', 0)}/100")
    _out(f"  Overall verdict: {style.verdict(overall)}")
    _out(f"  Total duration : {summary.get('total_duration_ms', 0)} ms")
    _out(style.dim("  Static analysis cannot guarantee that a CLEAN file is safe."))


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


def cmd_scan(args: argparse.Namespace) -> int:
    try:
        config = _load_config(args)
    except (ConfigError, ValueError) as exc:
        _err(f"RATScan: configuration error: {exc}")
        return 2
    _configure_logging(config)

    output_plan: list[tuple[Path, str]] = []
    try:
        if args.output:
            output_plan.append((Path(args.output), _resolve_format(args.output, args.format)))
        if args.html:
            output_plan.append((Path(args.html), "html"))
    except ValueError as exc:
        _err(f"RATScan: {exc}")
        return 2

    engine = ScanEngine(config)
    if engine.ruleset.errors and not args.json and not args.quiet:
        for message in engine.ruleset.errors[:3]:
            _err(f"RATScan: rule warning: {message}")
    if engine.rule_warnings and args.verbose and not args.json:
        for message in engine.rule_warnings[:10]:
            _err(f"RATScan: {message}")

    style = Palette(_use_color(sys.stdout, args.no_color))
    use_cache = bool(args.use_cache and not args.no_history)
    save_history = False if args.no_history else None
    human = not args.json and not args.quiet
    progress_enabled = (
        human and getattr(sys.stderr, "isatty", lambda: False)() and not args.no_color
    )

    def progress(done: int, total: int, result: dict[str, Any]) -> None:
        if progress_enabled:
            name = str(result.get("name", ""))[:48]
            _err(f"\rScanning [{done}/{total}] {name:<48}", end="")
        elif human and total > 1 and not progress_enabled:
            pass

    if human:
        _out(f"{style.bold('RATScan ' + __version__)} {style.dim('- static malware inspection')}")
    try:
        results = engine.scan_targets(
            args.targets,
            recursive=args.recursive,
            jobs=args.jobs,
            use_cache=use_cache,
            save_history=save_history,
            progress=progress,
        )
    except KeyboardInterrupt:
        if progress_enabled:
            _err("")
        _err("RATScan: scan interrupted.")
        return 130
    if progress_enabled:
        _err("\r" + " " * 78 + "\r", end="")

    report = reporting.build_report(
        results,
        scanned_paths=list(args.targets),
        options={
            "recursive": bool(args.recursive),
            "jobs": engine._resolve_jobs(args.jobs),
            "use_cache": use_cache,
            "exclusions": list(config.exclusions),
            "max_file_size": config.limits.max_file_size,
            "max_archive_entries": config.limits.max_archive_entries,
        },
    )
    written: list[Path] = []
    for target, fmt in output_plan:
        try:
            written.append(reporting.write_report(target, report, fmt))
        except (OSError, ValueError) as exc:
            _err(f"RATScan: could not write report {target}: {exc}")
            return 2

    if args.json:
        _out(json.dumps(report, indent=2, ensure_ascii=True))
    elif args.quiet:
        for result in results:
            _out(
                f"{result.get('verdict', 'ERROR')}\t{result.get('name', '')}\trisk={result.get('risk_score', 0)}"
            )
    else:
        for result in results:
            _print_result(result, style, verbose=args.verbose)
        _print_summary(report, style)
        for path in written:
            _out(f"Report written: {path}")
        if not written and not args.verbose:
            _out(
                style.dim(
                    "Tip: use --json for automation, --html report.html for a full report, or --verbose for details."
                )
            )
    return _exit_code(results)


def _resolve_format(path: str | os.PathLike[str], fmt: str | None) -> str:
    if fmt:
        chosen = fmt.lower()
    else:
        suffix = Path(path).suffix.lower()
        chosen = {".json": "json", ".html": "html", ".htm": "html"}.get(suffix, "")
    if chosen not in ("json", "html"):
        raise ValueError("Report output needs a .json or .html file name (or --format json|html).")
    return chosen


def cmd_info(args: argparse.Namespace) -> int:
    try:
        config = _load_config(args)
    except (ConfigError, ValueError) as exc:
        _err(f"RATScan: configuration error: {exc}")
        return 2
    _configure_logging(config)
    engine = ScanEngine(config)
    try:
        info = engine.inspect_file(args.file)
    except (OSError, ValueError) as exc:
        _err(f"RATScan: {exc}")
        return 2
    except Exception as exc:  # noqa: BLE001 - never print a traceback from info
        _err(f"RATScan: inspection failed: {type(exc).__name__}: {exc}")
        return 2
    if args.json:
        _out(json.dumps(info, indent=2, ensure_ascii=True))
        return 0
    style = Palette(_use_color(sys.stdout, args.no_color))
    _out(style.bold(f"RATScan info: {info['name']}"))
    _out(f"  Path        : {info['path']}")
    _out(f"  Size        : {info['size_bytes']} bytes")
    _out(f"  SHA-256     : {info['sha256'] or 'not calculated'}")
    _out(f"  Type        : {info['type']} [{info['format']}]")
    metadata = info.get("metadata") or {}
    mc = metadata.get("minecraft")
    if isinstance(mc, dict):
        _out("")
        _out(style.bold("Minecraft metadata"))
        _out(f"  Platforms   : {', '.join(mc.get('platforms') or []) or 'none detected'}")
        for mod in mc.get("mods") or []:
            _out(
                f"  Mod         : {mod.get('name')} (id {mod.get('id')}, version {mod.get('version')}, "
                f"platform {mod.get('platform')})"
            )
            if mod.get("minecraft_versions"):
                _out(f"    Minecraft : {', '.join(str(v) for v in mod['minecraft_versions'])}")
            if mod.get("entrypoints"):
                flat = [
                    f"{key}={', '.join(values) if isinstance(values, list) else values}"
                    for key, values in mod["entrypoints"].items()
                ]
                _out(f"    Entrypoint: {'; '.join(flat)}")
            if mod.get("authors"):
                _out(f"    Authors   : {', '.join(mod['authors'])}")
        for plugin in mc.get("plugins") or []:
            _out(
                f"  Plugin      : {plugin.get('name')} (version {plugin.get('version')}, "
                f"main {plugin.get('main')}, api {plugin.get('api_version') or 'unspecified'})"
            )
            if plugin.get("commands"):
                _out(f"    Commands  : {', '.join(plugin['commands'][:20])}")
        for issue in mc.get("issues") or []:
            _out(
                f"  Issue       : {issue.get('archive')}!{issue.get('file')}: {issue.get('message')}"
            )
        obf = mc.get("obfuscation")
        if isinstance(obf, dict):
            _out(f"  Obfuscation : {obf.get('level')} (score {obf.get('score')}/100)")
        stats = mc.get("stats")
        if isinstance(stats, dict):
            _out(
                f"  Java        : {stats.get('classes', 0)} class(es), "
                f"{stats.get('parse_failures', 0)} parse failure(s)"
            )
        _out(f"  Signed JAR  : {'yes (presence only, not verified)' if mc.get('signed') else 'no'}")
    java_meta = metadata.get("java")
    if isinstance(java_meta, dict) and not mc:
        _out("")
        _out(f"Java classes analyzed: {java_meta.get('classes', 0)}")
    archives = metadata.get("archives")
    if isinstance(archives, list) and archives:
        _out("")
        _out(style.bold("Archives"))
        for item in archives:
            _out(
                f"  {item.get('label')} (depth {item.get('depth')}): {item.get('entries', 0)} entries, "
                f"{item.get('entries_analyzed', 0)} read, {item.get('entries_skipped', 0)} skipped, "
                f"{item.get('nested_archives', 0)} nested"
                + (" [truncated]" if item.get("truncated") else "")
            )
    pe = metadata.get("pe")
    if isinstance(pe, dict):
        _out("")
        _out(style.bold("Windows PE"))
        if pe.get("parse_error"):
            _out(f"  Parse error : {pe.get('parse_error')}")
        else:
            _out(
                f"  Architecture: {pe.get('machine_name')} ({'PE32+' if pe.get('is_pe32_plus') else 'PE32'})"
            )
            _out(
                f"  Subsystem   : {pe.get('subsystem_name')} ({'DLL' if pe.get('is_dll') else 'program'})"
            )
            _out(f"  Entry point : RVA 0x{int(pe.get('entry_point_rva', 0) or 0):x}")
            _out(f"  Compiled    : {pe.get('timestamp_iso') or 'unknown'}")
            _out(
                f"  Imports     : {pe.get('import_count', 0)} from {len(pe.get('imports') or {})} DLL(s)"
            )
            _out(f"  Exports     : {pe.get('export_count', 0)}")
            _out(f"  .NET        : {'yes (IL not analyzed)' if pe.get('dotnet') else 'no'}")
            _out(
                f"  Signed      : {'certificate table present (not verified)' if pe.get('signed') else 'no'}"
            )
            for section in pe.get("sections") or []:
                _out(
                    f"  Section     : {section.get('name')} {section.get('permissions')} "
                    f"entropy {section.get('entropy')} size {section.get('raw_size')}"
                )
    ole = metadata.get("ole")
    if isinstance(ole, dict):
        _out("")
        _out(
            f"OLE/MSI: {ole.get('strings_extracted', 0)} strings extracted (structural analysis not implemented)"
        )
    if info.get("limitations"):
        _out("")
        _out(style.bold("Limitations"))
        for item in info["limitations"]:
            _out(f"  - {item}")
    return 0


def cmd_history(args: argparse.Namespace) -> int:
    try:
        config = _load_config(args)
    except (ConfigError, ValueError) as exc:
        _err(f"RATScan: configuration error: {exc}")
        return 2
    _configure_logging(config)
    db_path = default_db_path(config)
    style = Palette(_use_color(sys.stdout, getattr(args, "no_color", False)))
    action = getattr(args, "history_command", None) or "list"
    try:
        if action in ("list", "search"):
            search = getattr(args, "search", None)
            if action == "search":
                search = args.query
            scans = history_mod.list_scans(
                db_path,
                limit=args.limit,
                search=search,
                verdict=getattr(args, "verdict", None),
            )
            if getattr(args, "json", False):
                _out(
                    json.dumps(
                        {"database": str(db_path), "count": len(scans), "scans": scans}, indent=2
                    )
                )
                return 0
            if not scans:
                _out("No scan history found.")
                return 0
            _out(style.dim(f"History database: {db_path}"))
            for item in scans:
                verdict = str(item.get("verdict", "")).upper()
                _out(
                    f"{item.get('scan_id', '')[:12]}  {item.get('timestamp', '')}  {style.verdict(verdict)} "
                    f"{str(item.get('file_name', ''))[:48]:<48}  risk {item.get('risk_score', 0):>3}  "
                    f"findings {item.get('findings_count', 0)}"
                )
            return 0
        if action == "show":
            result = history_mod.get_scan(db_path, args.scan_id)
            if result is None:
                _err(f"RATScan: scan id not found: {args.scan_id}")
                return 2
            if args.json:
                _out(json.dumps(result, indent=2, ensure_ascii=True))
                return 0
            _print_result(result, style, verbose=True)
            return 0
        if action == "export":
            result = history_mod.get_scan(db_path, args.scan_id)
            if result is None:
                _err(f"RATScan: scan id not found: {args.scan_id}")
                return 2
            try:
                fmt = _resolve_format(args.output, args.format)
            except ValueError as exc:
                _err(f"RATScan: {exc}")
                return 2
            report = reporting.build_report([result], scanned_paths=[result.get("path", "")])
            try:
                written = reporting.write_report(args.output, report, fmt)
            except (OSError, ValueError) as exc:
                _err(f"RATScan: could not write report: {exc}")
                return 2
            _out(f"Exported scan {args.scan_id} to {written}")
            return 0
        if action == "rescan":
            result = history_mod.get_scan(db_path, args.scan_id)
            if result is None:
                _err(f"RATScan: scan id not found: {args.scan_id}")
                return 2
            path = result.get("path", "")
            if not path or not Path(path).exists():
                _err(f"RATScan: original path is not accessible for rescan: {path}")
                return 2
            engine = ScanEngine(config)
            new_result = engine.scan_file(path, use_cache=False)
            _print_result(new_result, style, verbose=bool(args.verbose))
            return _exit_code([new_result])
        if action == "clear":
            if not args.yes:
                _err("RATScan: refusing to clear history without --yes.")
                return 2
            count = history_mod.clear_history(db_path)
            _out(f"Cleared {count} scan history entries from {db_path}")
            return 0
    except HistoryError as exc:
        _err(f"RATScan: {exc}")
        return 2
    _err("RATScan: unknown history command.")
    return 2


def cmd_rules(args: argparse.Namespace) -> int:
    action = getattr(args, "rules_command", None) or "list"
    if action == "validate":
        target = Path(args.path).expanduser() if args.path else builtin_rules_dir()
        rules, errors = validate_rule_files(target)
        if errors:
            for message in errors:
                _err(f"RATScan: rule validation error: {message}")
            _err(f"Rule validation failed: {len(rules)} valid rule(s), {len(errors)} error(s).")
            return 1
        _out(
            f"Validated {len(rules)} rule(s) in {target}: all schema checks and rule self-tests passed."
        )
        return 0
    if action == "update":
        try:
            _load_config(args)
        except (ConfigError, ValueError) as exc:
            _err(f"RATScan: configuration error: {exc}")
            return 2
        try:
            summary = updater.update_from_source(args.from_source, expected_sha256=args.sha256)
        except updater.UpdateError as exc:
            _err(f"RATScan: rule update failed: {exc}")
            return 2
        _out(f"Installed rule pack {summary['rules_version']} from {summary['source']}")
        _out(f"  Target directory : {summary['target_directory']}")
        _out(f"  Files installed  : {', '.join(summary['installed_files'])}")
        _out(f"  Manifest SHA-256 : {summary['manifest_sha256']}")
        _out("Run 'ratscan rules list' to verify the active rules.")
        return 0
    try:
        config = _load_config(args)
    except (ConfigError, ValueError) as exc:
        _err(f"RATScan: configuration error: {exc}")
        return 2
    ruleset = load_rules()
    selected, warnings = ruleset.select(config.enabled_rules, config.disabled_rules)
    if getattr(args, "json", False):
        payload = {
            "version": ruleset.version,
            "rules_version": ruleset.version,
            "sources": ruleset.sources,
            "count": len(selected),
            "warnings": warnings + ruleset.errors,
            "rules": [
                {
                    "id": rule.rule_id,
                    "name": rule.name,
                    "category": rule.category,
                    "severity": rule.severity.value,
                    "confidence": rule.confidence.value,
                    "origin": rule.origin,
                    "description": rule.description,
                    "remediation": rule.remediation,
                    "tags": list(rule.tags),
                }
                for rule in selected
            ],
        }
        _out(json.dumps(payload, indent=2))
        return 0
    style = Palette(_use_color(sys.stdout, getattr(args, "no_color", False)))
    _out(
        style.bold(f"RATScan rules {ruleset.version}")
        + style.dim(f" - {len(selected)} active rule(s)")
    )
    for rule in selected:
        _out(
            f"{style.severity(rule.severity.value)} {rule.rule_id:<22} {rule.confidence.value:<6} {rule.category:<20} {rule.name}"
        )
    for message in (*warnings, *ruleset.errors):
        _err(f"RATScan: rule warning: {message}")
    return 0


def cmd_config(args: argparse.Namespace) -> int:
    try:
        config = _load_config(args)
    except (ConfigError, ValueError) as exc:
        _err(f"RATScan: configuration error: {exc}")
        return 2
    action = getattr(args, "config_command", None) or "show"
    if action == "path":
        _out(f"config file : {default_config_path() or '(none; using built-in defaults)'}")
        _out(f"data dir    : {data_dir()}")
        _out(f"history db  : {default_db_path(config)}")
        return 0
    data = config_to_dict(config)
    if args.json:
        _out(json.dumps(data, indent=2))
        return 0
    _out(json.dumps(data, indent=2))
    return 0


def cmd_engines(args: argparse.Namespace) -> int:
    try:
        config = _load_config(args)
    except (ConfigError, ValueError) as exc:
        _err(f"RATScan: configuration error: {exc}")
        return 2
    statuses = engine_statuses(config)
    if args.json:
        _out(json.dumps({"engines": statuses}, indent=2))
        return 0
    _out("Optional external engines (RATScan works without them):")
    for item in statuses:
        _out(
            f"  {item['name']:<8} available={'yes' if item['available'] else 'no':<3} "
            f"enabled={'yes' if item['enabled'] else 'no':<3} {item['detail']}"
        )
        if item.get("path"):
            _out(f"           path: {item['path']}")
    return 0


def cmd_version(args: argparse.Namespace) -> int:
    try:
        config = _load_config(args)
    except (ConfigError, ValueError) as exc:
        _err(f"RATScan: configuration error: {exc}")
        return 2
    ruleset = load_rules()
    info = {
        "name": "RATScan",
        "version": __version__,
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "rules_version": ruleset.version,
        "rule_count": len(ruleset.rules),
        "data_dir": str(data_dir()),
        "data_directory": str(data_dir()),
        "history_db": str(default_db_path(config)),
        "history_database": str(default_db_path(config)),
        "api_version": "1.0",
        "config_fingerprint": config.fingerprint(),
    }
    if getattr(args, "json", False):
        _out(json.dumps(info, indent=2))
        return 0
    _out(f"RATScan {__version__}")
    _out(f"  Python       : {info['python']}")
    _out(f"  Platform     : {info['platform']}")
    _out(f"  Rules        : {info['rules_version']} ({info['rule_count']} rules)")
    _out(f"  Data dir     : {info['data_dir']}")
    _out(f"  History DB   : {info['history_db']}")
    return 0


# ---------------------------------------------------------------------------
# Argument parser
# ---------------------------------------------------------------------------


def _add_config_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--config", metavar="PATH", help="Path to a RATScan TOML configuration file."
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ratscan",
        description="RATScan - static malware inspection for Minecraft mods, plugins and other files. Scanned files are never executed.",
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"RATScan {__version__}")
    parser.add_argument(
        "--config",
        dest="global_config",
        metavar="PATH",
        help="Path to a RATScan TOML configuration file.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser("scan", help="Scan files or directories.")
    scan.add_argument("targets", nargs="+", metavar="TARGET", help="Files or directories to scan.")
    scan.add_argument("-r", "--recursive", action="store_true", help="Recurse into subdirectories.")
    scan.add_argument("--json", action="store_true", help="Print the JSON report to stdout.")
    scan.add_argument(
        "-o", "--output", metavar="FILE", help="Write the report to FILE (.json or .html)."
    )
    scan.add_argument("--format", choices=("json", "html"), help="Report format for --output.")
    scan.add_argument("--html", metavar="FILE", help="Write an HTML report to FILE.")
    verbosity = scan.add_mutually_exclusive_group()
    verbosity.add_argument(
        "-v", "--verbose", action="store_true", help="Show findings, evidence and limitations."
    )
    verbosity.add_argument(
        "-q", "--quiet", action="store_true", help="Print one result line per file only."
    )
    scan.add_argument("--no-color", action="store_true", help="Disable ANSI colours.")
    scan.add_argument(
        "--exclude",
        action="append",
        metavar="PATTERN",
        help="Glob pattern to exclude (repeatable).",
    )
    scan.add_argument(
        "--max-file-size", metavar="SIZE", help="Override the maximum file size (for example 100M)."
    )
    scan.add_argument(
        "--max-archive-entries", type=int, metavar="N", help="Override the archive entry limit."
    )
    scan.add_argument(
        "--timeout", type=float, metavar="SECONDS", help="Override the per-file time limit."
    )
    scan.add_argument(
        "--jobs", type=int, metavar="N", help="Number of parallel workers for multi-file scans."
    )
    scan.add_argument(
        "--no-history", action="store_true", help="Do not read or write local scan history."
    )
    scan.add_argument(
        "--use-cache",
        action="store_true",
        help="Reuse a history result when hash, scanner, rules and config are unchanged.",
    )
    _add_config_option(scan)
    scan.set_defaults(func=cmd_scan)

    info = subparsers.add_parser("info", help="Show format facts and metadata for one file.")
    info.add_argument("file", metavar="FILE")
    info.add_argument("--json", action="store_true", help="Print JSON to stdout.")
    info.add_argument("--no-color", action="store_true")
    _add_config_option(info)
    info.set_defaults(func=cmd_info)

    hist = subparsers.add_parser("history", help="View local scan history.")
    _add_config_option(hist)
    hist.add_argument("--no-color", action="store_true")
    hist.add_argument("--limit", type=int, default=20)
    hist.add_argument("--search", metavar="TEXT", help="Filter by file name, hash or scan id.")
    hist.add_argument(
        "--verdict", choices=("CLEAN", "SUSPICIOUS", "MALICIOUS", "INCONCLUSIVE", "ERROR")
    )
    hist.add_argument("--json", action="store_true")
    hist_sub = hist.add_subparsers(dest="history_command")
    hist_list = hist_sub.add_parser("list", help="List previous scans (default).")
    hist_list.add_argument("--limit", type=int, default=20)
    hist_list.add_argument("--search", metavar="TEXT", help="Filter by file name, hash or scan id.")
    hist_list.add_argument(
        "--verdict", choices=("CLEAN", "SUSPICIOUS", "MALICIOUS", "INCONCLUSIVE", "ERROR")
    )
    hist_list.add_argument("--json", action="store_true")
    hist_list.add_argument("--no-color", action="store_true")
    hist_list.add_argument("--config", metavar="PATH")
    hist_list.set_defaults(func=cmd_history, history_command="list")
    hist_search = hist_sub.add_parser(
        "search", help="Search history by file name, hash or scan id."
    )
    hist_search.add_argument("query", metavar="TEXT")
    hist_search.add_argument("--limit", type=int, default=20)
    hist_search.add_argument("--json", action="store_true")
    hist_search.add_argument("--no-color", action="store_true")
    hist_search.add_argument("--config", metavar="PATH")
    hist_search.set_defaults(func=cmd_history, history_command="search")
    hist_show = hist_sub.add_parser("show", help="Show one stored scan result.")
    hist_show.add_argument("scan_id", metavar="SCAN_ID")
    hist_show.add_argument("--json", action="store_true")
    hist_show.add_argument("--no-color", action="store_true")
    hist_show.add_argument("--config", metavar="PATH")
    hist_show.set_defaults(func=cmd_history, history_command="show")
    hist_export = hist_sub.add_parser("export", help="Export a stored scan as JSON or HTML.")
    hist_export.add_argument("scan_id", metavar="SCAN_ID")
    hist_export.add_argument("-o", "--output", required=True, metavar="FILE")
    hist_export.add_argument("--format", choices=("json", "html"))
    hist_export.add_argument("--no-color", action="store_true")
    hist_export.add_argument("--config", metavar="PATH")
    hist_export.set_defaults(func=cmd_history, history_command="export")
    hist_rescan = hist_sub.add_parser("rescan", help="Scan the original file again.")
    hist_rescan.add_argument("scan_id", metavar="SCAN_ID")
    hist_rescan.add_argument("-v", "--verbose", action="store_true")
    hist_rescan.add_argument("--no-color", action="store_true")
    hist_rescan.add_argument("--config", metavar="PATH")
    hist_rescan.set_defaults(func=cmd_history, history_command="rescan")
    hist_clear = hist_sub.add_parser("clear", help="Delete all local scan history.")
    hist_clear.add_argument("--yes", action="store_true", help="Confirm deletion.")
    hist_clear.add_argument("--config", metavar="PATH")
    hist_clear.set_defaults(func=cmd_history, history_command="clear")
    hist.set_defaults(
        func=cmd_history, history_command="list", limit=20, search=None, verdict=None, json=False
    )

    rules = subparsers.add_parser("rules", help="List, validate or update detection rules.")
    rules.add_argument("--no-color", action="store_true")
    rules_sub = rules.add_subparsers(dest="rules_command")
    rules_list = rules_sub.add_parser("list", help="List active detection rules.")
    rules_list.add_argument("--json", action="store_true")
    rules_list.add_argument("--no-color", action="store_true")
    _add_config_option(rules_list)
    rules_list.set_defaults(func=cmd_rules, rules_command="list")
    rules_validate = rules_sub.add_parser(
        "validate", help="Validate rule files and run rule self-tests."
    )
    rules_validate.add_argument(
        "path", nargs="?", metavar="PATH", help="Rule directory (default: built-in rules)."
    )
    rules_validate.add_argument("--config", metavar="PATH")
    rules_validate.set_defaults(func=cmd_rules, rules_command="validate")
    rules_update = rules_sub.add_parser(
        "update", help="Install a verified signature pack from a local directory or HTTPS URL."
    )
    rules_update.add_argument("--from", dest="from_source", required=True, metavar="SOURCE")
    rules_update.add_argument(
        "--sha256", metavar="HEX", help="Expected SHA-256 of manifest.json (required for URLs)."
    )
    rules_update.add_argument("--config", metavar="PATH")
    rules_update.set_defaults(func=cmd_rules, rules_command="update")
    rules.set_defaults(func=cmd_rules, rules_command="list", json=False)

    config_parser = subparsers.add_parser("config", help="Show effective configuration and paths.")
    config_parser.add_argument("--json", action="store_true")
    _add_config_option(config_parser)
    config_sub = config_parser.add_subparsers(dest="config_command")
    config_show = config_sub.add_parser("show", help="Show effective configuration (default).")
    config_show.add_argument("--json", action="store_true")
    _add_config_option(config_show)
    config_show.set_defaults(func=cmd_config, config_command="show")
    config_path = config_sub.add_parser("path", help="Show config, data and history paths.")
    _add_config_option(config_path)
    config_path.set_defaults(func=cmd_config, config_command="path")
    config_parser.set_defaults(func=cmd_config, config_command="show", json=False)

    engines = subparsers.add_parser("engines", help="Show optional engine availability.")
    engines.add_argument("--json", action="store_true")
    _add_config_option(engines)
    engines.set_defaults(func=cmd_engines)

    version = subparsers.add_parser("version", help="Show version and environment information.")
    version.add_argument("--json", action="store_true")
    _add_config_option(version)
    version.set_defaults(func=cmd_version)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args) or 0)
    except BrokenPipeError:
        try:
            devnull = open(os.devnull, "w")  # noqa: SIM115
            sys.stdout = devnull
        except OSError:
            pass
        return 0
    except KeyboardInterrupt:
        _err("RATScan: interrupted.")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
