"""Scan orchestrator: format detection, routing, analyzer execution and reporting."""

from __future__ import annotations

import fnmatch
import gzip
import hashlib
import importlib
import importlib.metadata
import io
import json
import logging
import os
import re
import stat
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ratscan import __version__
from ratscan.archive import MemberPayload, analyze_archive, open_bounded_zip
from ratscan.config import Config
from ratscan.context import AnalysisContext, MetadataFile, ScanTimeout, sha256_file
from ratscan.formats import FileType, detect_file_type
from ratscan.integrations import (
    MAX_YARA_RULE_FILES,
    find_clamav,
    run_optional_engines,
    yara_available,
)
from ratscan.intel import IntelStore, load_intel
from ratscan.java import analyzer as java_analyzer
from ratscan.java.metadata import metadata_kind_for, normalize_archive_path
from ratscan.models import REPORT_SCHEMA_VERSION, Finding, Verdict
from ratscan.pe import MAX_PE_PARSE_BYTES, analyze_pe
from ratscan.rules import RuleExecutionError, RuleSet, load_rules
from ratscan.scripts import analyze_script, decode_script_text
from ratscan.stringextract import extract_strings
from ratscan.textscan import classify_string_value, scan_text_blob
from ratscan.verdict import recommend_actions, score_findings

logger = logging.getLogger("ratscan")

MAX_BASIC_STRING_BYTES = 16 * 1024 * 1024
MAX_GZIP_OUTPUT_BYTES = 32 * 1024 * 1024
NATIVE_EXTENSIONS = (".so", ".dll", ".dylib", ".exe", ".sys", ".msi", ".elf", ".o", ".a")
STATIC_LIMITATION = "RATScan performs static analysis only and never executes scanned files."

CLAMAV_DATABASE_EXTENSIONS = frozenset(
    {
        ".cvd",
        ".cld",
        ".cdb",
        ".ndb",
        ".hdb",
        ".ldb",
        ".sdb",
        ".mdb",
        ".msb",
        ".pdb",
        ".wdb",
        ".crb",
        ".cat",
        ".fp",
        ".ign",
        ".ign2",
    }
)
MAX_YARA_RULE_FILE_BYTES = 64 * 1024 * 1024
_YARA_INCLUDE_RE = re.compile(rb'(?m)^[ \t]*include[ \t]+"([^"\r\n]+)"')
_YARA_INCLUDE_LINE_RE = re.compile(rb"(?m)^[ \t]*include\b")


def utc_now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _yara_library_version() -> str | None:
    """Return the installed yara-python version, or None if it is unknown."""
    try:
        version = importlib.metadata.version("yara-python")
    except Exception:  # noqa: BLE001 - optional dependency metadata may be absent
        version = None
    if isinstance(version, str) and version.strip():
        return version.strip()
    try:
        module = importlib.import_module("yara")
    except Exception:  # noqa: BLE001 - optional engine is absent
        return None
    attribute = getattr(module, "__version__", None) or getattr(module, "VERSION", None)
    if isinstance(attribute, str) and attribute.strip():
        return attribute.strip()
    return None


def _yara_rule_files_fingerprint(
    directory: Path, rule_files: list[Path], version: str
) -> str | None:
    """Hash rule files and any files they ``include``; None if not reliable."""
    try:
        root = directory.resolve()
    except OSError:
        return None
    pending = list(rule_files)
    seen: set[Path] = set()
    collected: list[tuple[str, bytes]] = []
    while pending:
        path = pending.pop()
        try:
            resolved = path.resolve()
            relative = resolved.relative_to(root)
        except (OSError, ValueError):
            return None
        if resolved in seen:
            continue
        try:
            info = resolved.stat()
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_YARA_RULE_FILE_BYTES:
                return None
            content = resolved.read_bytes()
        except OSError:
            return None
        seen.add(resolved)
        if len(seen) > MAX_YARA_RULE_FILES:
            return None
        collected.append((relative.as_posix(), content))
        matched_lines: set[int] = set()
        for match in _YARA_INCLUDE_RE.finditer(content):
            matched_lines.add(match.start())
            target = os.fsdecode(match.group(1))
            if not target.strip():
                return None
            pending.append((resolved.parent / target).resolve())
        for line_match in _YARA_INCLUDE_LINE_RE.finditer(content):
            if line_match.start() not in matched_lines:
                return None
    collected.sort(key=lambda item: item[0])
    digest = hashlib.sha256()
    digest.update(f"yara-python:{version}\0".encode("utf-8", "replace"))
    for relative_name, content in collected:
        digest.update(relative_name.encode("utf-8", "replace"))
        digest.update(b"\0")
        digest.update(hashlib.sha256(content).digest())
        digest.update(b"\0")
    return digest.hexdigest()


def _yara_cache_state(config: Config) -> tuple[str, bool]:
    """Return (fingerprint, reliable) for YARA inputs that affect scan results."""
    if not config.integrations.yara_enabled or "optional" not in config.enabled_analyzers:
        return "disabled", True
    if not yara_available():
        return "not-installed", True
    version = _yara_library_version()
    if version is None:
        return "", False
    raw_dir = config.integrations.yara_rules_dir.strip()
    if not raw_dir:
        return "unconfigured", True
    directory = Path(raw_dir).expanduser()
    try:
        mode = os.stat(directory).st_mode
    except FileNotFoundError:
        return f"missing:{directory}", True
    except OSError:
        return "", False
    if not stat.S_ISDIR(mode):
        return f"not-a-directory:{directory}", True
    try:
        candidates = sorted(directory.iterdir(), key=lambda item: item.name)
    except OSError:
        return "", False
    rule_files: list[Path] = []
    for candidate in candidates:
        try:
            if candidate.suffix.lower() not in (".yar", ".yara") or not candidate.is_file():
                continue
        except OSError:
            return "", False
        rule_files.append(candidate)
        if len(rule_files) > MAX_YARA_RULE_FILES:
            return "", False
    if not rule_files:
        return f"empty:{directory}", True
    fingerprint = _yara_rule_files_fingerprint(directory, rule_files, version)
    if fingerprint is None:
        return "", False
    return fingerprint, True


def _clamav_binary_identity(executable: str) -> tuple[int, int] | None:
    try:
        info = os.stat(executable)
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode):
        return None
    return int(info.st_size), int(info.st_mtime_ns)


def _clamav_database_candidates(executable: str) -> list[Path]:
    home = Path.home()
    candidates = [
        Path("/var/lib/clamav"),
        Path("/usr/local/share/clamav"),
        Path("/usr/local/var/lib/clamav"),
        Path("/opt/homebrew/var/lib/clamav"),
        Path("/opt/local/share/clamav"),
        home / ".local" / "share" / "clamav",
    ]
    if os.name == "nt":
        program_files = os.environ.get("ProgramFiles", r"C:\Program Files")
        candidates.insert(0, Path(program_files) / "ClamAV" / "database")
    exe_dir = Path(executable).parent
    candidates.extend(
        [
            exe_dir / "database",
            exe_dir / "db",
            exe_dir.parent / "share" / "clamav",
            exe_dir.parent / "var" / "lib" / "clamav",
        ]
    )
    return candidates


def _discover_clamav_database(executable: str) -> Path | None:
    seen: set[str] = set()
    found: list[Path] = []
    for candidate in _clamav_database_candidates(executable):
        key = str(candidate)
        if key in seen:
            continue
        seen.add(key)
        try:
            if not candidate.is_dir():
                continue
            for entry in candidate.iterdir():
                if entry.suffix.lower() in CLAMAV_DATABASE_EXTENSIONS and entry.is_file():
                    found.append(candidate)
                    break
        except OSError:
            continue
    if len(found) != 1:
        # Zero or multiple candidate database directories are ambiguous; the
        # cache must not guess which database ClamAV will actually load.
        return None
    return found[0]


def _clamav_cache_state(config: Config) -> tuple[str, bool]:
    """Return (fingerprint, reliable) for the ClamAV binary and signature DB."""
    if not config.integrations.clamav_enabled or "optional" not in config.enabled_analyzers:
        return "disabled", True
    executable = find_clamav(config)
    if executable is None:
        return "not-installed", True
    binary_identity = _clamav_binary_identity(executable)
    if binary_identity is None:
        return "", False
    configured = config.integrations.clamav_database.strip()
    if configured:
        database_path: Path | None = Path(configured).expanduser()
    else:
        database_path = _discover_clamav_database(executable)
        if database_path is None:
            return "", False
    try:
        database_stat = os.stat(database_path)
    except OSError:
        return "", False
    files: list[Path] = []
    if stat.S_ISREG(database_stat.st_mode):
        files = [database_path]
    elif stat.S_ISDIR(database_stat.st_mode):
        try:
            entries = sorted(database_path.iterdir(), key=lambda item: item.name)
        except OSError:
            return "", False
        for entry in entries:
            try:
                entry_stat = entry.stat()
            except OSError:
                return "", False
            if (
                stat.S_ISREG(entry_stat.st_mode)
                and entry.suffix.lower() in CLAMAV_DATABASE_EXTENSIONS
            ):
                files.append(entry)
    if not files:
        return "", False
    digest = hashlib.sha256()
    digest.update(
        f"clamav-bin:{executable}:{binary_identity[0]}:{binary_identity[1]}\0".encode(
            "utf-8", "replace"
        )
    )
    digest.update(f"database:{database_path}\0".encode("utf-8", "replace"))
    for entry in files:
        try:
            entry_stat = os.stat(entry)
            if not stat.S_ISREG(entry_stat.st_mode):
                return "", False
            file_digest = hashlib.sha256()
            with entry.open("rb") as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    file_digest.update(chunk)
        except OSError:
            return "", False
        digest.update(
            f"{entry.name}|{entry_stat.st_size}|{entry_stat.st_mtime_ns}|"
            f"{file_digest.hexdigest()}\0".encode("utf-8", "replace")
        )
    return digest.hexdigest(), True


class ScanEngine:
    """Runs static scans. Independent from the CLI and safe for repeated use."""

    def __init__(
        self,
        config: Config | None = None,
        *,
        ruleset: RuleSet | None = None,
        intel: IntelStore | None = None,
        rules_dirs: list[str | Path] | None = None,
    ) -> None:
        self.config = config or Config()
        extra_rules = list(rules_dirs or [])
        if self.config.rules_source:
            extra_rules.append(self.config.rules_source)
        self.ruleset = ruleset or load_rules([Path(item) for item in extra_rules])
        extra_intel = [Path(self.config.intel_source)] if self.config.intel_source else []
        self.intel = intel or load_intel(extra_intel)
        self.selected_rules, self.rule_warnings = self.ruleset.select(
            self.config.enabled_rules, self.config.disabled_rules
        )
        self._exclusions = tuple(self.config.exclusions)
        self._history_lock = threading.Lock()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def scan_file(
        self,
        file_path: str | Path,
        *,
        use_cache: bool = False,
        save_history: bool | None = None,
    ) -> dict[str, Any]:
        """Scan one regular file and return the JSON-serialisable result dict."""
        path = Path(file_path).expanduser()
        if not path.exists():
            raise FileNotFoundError(f"File not found: {path}")
        if not path.is_file():
            raise ValueError(f"Not a regular file: {path}")
        try:
            size = path.stat().st_size
        except OSError as exc:
            return self._error_result(path, f"Could not read file metadata: {exc}")
        if size > self.config.limits.max_file_size:
            return self._oversized_result(path, size)
        started = time.monotonic()
        try:
            digest = sha256_file(path)
        except OSError as exc:
            return self._error_result(path, f"Could not read file: {exc}", size=size)
        if save_history is None:
            save_history = self.config.history_enabled
        cache_key: str | None = None
        if self.config.history_enabled or save_history:
            cache_key, cache_reason = self._compute_cache_state()
            if cache_key is None:
                logger.debug("History cache reuse disabled for this scan: %s", cache_reason)
        if use_cache and self.config.history_enabled and cache_key is not None:
            cached = self._lookup_cache(digest, path, cache_key)
            if cached is not None:
                return cached
        result = self._analyze(path, digest, size, started)
        if save_history:
            self._save_history(result, cache_key)
        return result

    def scan_targets(
        self,
        targets: list[str | Path],
        *,
        recursive: bool = False,
        jobs: int | None = None,
        use_cache: bool = False,
        save_history: bool | None = None,
        progress: Any = None,
    ) -> list[dict[str, Any]]:
        """Scan files and directories. Missing or unreadable targets become ERROR results."""
        # Keep a single ordered entry list so results follow the input order.
        entries: list[tuple[str, Any]] = []
        for target in targets:
            path = Path(target).expanduser()
            if not path.exists():
                entries.append(("result", self._error_result(path, "Path does not exist.")))
            elif path.is_file():
                entries.append(("file", path))
            elif path.is_dir():
                pattern = "**/*" if recursive else "*"
                try:
                    children = sorted(path.glob(pattern))
                except OSError as exc:
                    entries.append(
                        ("result", self._error_result(path, f"Could not list directory: {exc}"))
                    )
                    continue
                for child in children:
                    if child.is_file() and not self.is_excluded(child, base=path):
                        entries.append(("file", child))
            else:
                entries.append(
                    ("result", self._error_result(path, "Not a regular file or directory."))
                )
        files = [value for kind, value in entries if kind == "file"]
        worker_count = self._resolve_jobs(jobs)
        total = len(files)
        counter_lock = threading.Lock()
        done = 0

        def run_one(path: Path) -> dict[str, Any]:
            nonlocal done
            result = self._scan_target_file(path, use_cache, save_history)
            if progress is not None:
                with counter_lock:
                    done += 1
                    current = done
                try:
                    progress(current, total, result)
                except Exception:  # noqa: BLE001 - progress must never break a scan
                    pass
            return result

        if worker_count <= 1 or total <= 1:
            scanned = [run_one(path) for path in files]
        else:
            with ThreadPoolExecutor(max_workers=worker_count, thread_name_prefix="ratscan") as pool:
                scanned = list(pool.map(run_one, files))
        scanned_iter = iter(scanned)
        ordered: list[dict[str, Any]] = []
        for kind, value in entries:
            ordered.append(next(scanned_iter) if kind == "file" else value)
        return ordered

    def _scan_target_file(
        self, path: Path, use_cache: bool, save_history: bool | None
    ) -> dict[str, Any]:
        try:
            return self.scan_file(path, use_cache=use_cache, save_history=save_history)
        except (OSError, ValueError) as exc:
            return self._error_result(path, str(exc) or type(exc).__name__)

    def is_excluded(self, path: Path, base: Path | None = None) -> bool:
        name = path.name
        try:
            rel = path.relative_to(base).as_posix() if base is not None else path.as_posix()
        except ValueError:
            rel = path.as_posix()
        for raw_pattern in self._exclusions:
            pattern = raw_pattern.replace("\\", "/").strip()
            if not pattern:
                continue
            if pattern.endswith("/**"):
                prefix = pattern[:-3].lstrip("./")
                if rel == prefix or rel.startswith(prefix + "/") or f"/{prefix}/" in f"/{rel}/":
                    return True
                if name == prefix:
                    return True
                continue
            if "/" in pattern:
                if fnmatch.fnmatch(rel, pattern) or fnmatch.fnmatch(
                    rel, pattern.removeprefix("./")
                ):
                    return True
            elif fnmatch.fnmatch(name, pattern) or fnmatch.fnmatch(rel, pattern):
                return True
        return False

    def inspect_file(self, file_path: str | Path) -> dict[str, Any]:
        """Return format facts and metadata without writing history."""
        path = Path(file_path).expanduser()
        if not path.exists():
            raise FileNotFoundError(f"File not found: {path}")
        if not path.is_file():
            raise ValueError(f"Not a regular file: {path}")
        size = path.stat().st_size
        info: dict[str, Any] = {
            "name": path.name,
            "path": str(path.resolve()),
            "size_bytes": size,
            "sha256": "",
            "format": "unknown",
            "type": "Unknown",
            "metadata": {},
            "limitations": [],
            "analyzers_used": [],
        }
        if size > self.config.limits.max_file_size:
            info["limitations"].append(
                "File exceeds the configured maximum file size; it was not inspected."
            )
            return info
        try:
            info["sha256"] = sha256_file(path)
            with path.open("rb") as handle:
                header = handle.read(64)
        except OSError as exc:
            raise OSError(f"Could not read file: {exc}") from exc
        ftype = detect_file_type(header, path.name)
        info["format"] = ftype.code
        info["type"] = ftype.description
        ctx = AnalysisContext(
            target_label=path.name, limits=self.config.limits, intel=self.intel, config=self.config
        )
        try:
            self._dispatch_root(path, header, ftype, ctx)
        except ScanTimeout:
            ctx.add_limitation("Time limit reached during inspection.")
        except Exception as exc:  # noqa: BLE001 - info must never crash on malformed input
            logger.debug("Inspection error for %s: %s", path, exc)
            ctx.add_limitation(f"Inspection failed: {type(exc).__name__}: {exc}"[:240])
        info["metadata"] = _json_safe(ctx.metadata)
        info["limitations"] = list(ctx.limitations)
        info["analyzers_used"] = list(ctx.analyzers)
        return info

    # ------------------------------------------------------------------
    # Analysis pipeline
    # ------------------------------------------------------------------
    def _analyze(self, path: Path, digest: str, size: int, started: float) -> dict[str, Any]:
        config = self.config
        ctx = AnalysisContext(
            target_label=path.name, limits=config.limits, intel=self.intel, config=config
        )
        hash_note = self.intel.match_hash(digest)
        if hash_note:
            ctx.add_signal(
                "file.known_bad_hash",
                digest,
                entry=path.name,
                source="intel",
                detail=f"SHA-256 listed in local threat intelligence: {hash_note}",
            )
        ftype = FileType("unknown", "Unknown file", "binary")
        try:
            with path.open("rb") as handle:
                header = handle.read(64)
            ftype = detect_file_type(header, path.name)
            self._dispatch_root(path, header, ftype, ctx)
        except ScanTimeout:
            ctx.add_limitation(
                f"Time limit of {config.limits.timeout_seconds:g} seconds reached; analysis is incomplete."
            )
            ctx.mark_incomplete()
        except OSError:
            return self._error_result(path, "Could not read file.", size=size)
        except Exception as exc:  # noqa: BLE001 - never crash a directory scan
            logger.exception("Internal error while scanning %s", path)
            return self._error_result(
                path, f"Internal error during analysis: {type(exc).__name__}: {exc}", size=size
            )

        findings: list[Finding] = []
        for rule in self.selected_rules:
            try:
                finding = rule.to_finding(ctx.signals)
            except RuleExecutionError as exc:
                ctx.add_limitation(f"Rule {rule.rule_id} could not be evaluated: {exc}")
                continue
            if finding is not None:
                findings.append(finding)
        if "optional" in config.enabled_analyzers:
            try:
                engine_findings, engine_statuses = run_optional_engines(path, ctx, config)
            except Exception as exc:  # noqa: BLE001
                ctx.add_limitation(f"Optional engine error: {type(exc).__name__}")
                engine_findings, engine_statuses = [], []
            findings.extend(engine_findings)
        else:
            _, engine_statuses = run_optional_engines(None, ctx, config, allow_clamav=False)

        score, verdict, confidence, coverage = score_findings(findings, ctx.coverage)
        findings.sort(key=lambda item: (-item.severity.rank, -item.score, item.rule_id))
        if ctx.deep_analysis and STATIC_LIMITATION not in ctx.limitations:
            ctx.add_limitation(STATIC_LIMITATION)
        if ctx.signals.truncated:
            ctx.add_limitation(
                "Indicator storage limit reached; some indicators were not recorded."
            )
        actions = recommend_actions(findings, verdict)
        return {
            "schema_version": REPORT_SCHEMA_VERSION,
            "scan_id": uuid.uuid4().hex,
            "timestamp": utc_now_iso(),
            "scanner_version": __version__,
            "rules_version": self.ruleset.version,
            "config_fingerprint": config.fingerprint(),
            "name": path.name,
            "path": str(path.resolve()),
            "size_bytes": size,
            "sha256": digest,
            "format": ftype.code,
            "type": ftype.description,
            "verdict": verdict.value,
            "risk_score": score,
            "confidence": confidence.value,
            "coverage": coverage,
            "findings": [finding.to_dict() for finding in findings],
            "severity_breakdown": _severity_breakdown(findings),
            "analyzers_used": ctx.analyzers,
            "capabilities": ctx.capabilities,
            "engines": engine_statuses,
            "limitations": ctx.limitations,
            "recommended_actions": actions,
            "duration_ms": int((time.monotonic() - started) * 1000),
            "metadata": _json_safe(ctx.metadata),
            "error": None,
            "from_cache": False,
        }

    def _dispatch_root(
        self, path: Path, header: bytes, ftype: FileType, ctx: AnalysisContext
    ) -> None:
        enabled = set(self.config.enabled_analyzers)
        label = path.name
        size = path.stat().st_size

        if ftype.is_archive:
            if "archive" not in enabled:
                ctx.add_limitation("Archive analyzer is disabled by configuration.")
                return
            try:
                handle = path.open("rb")
            except OSError as exc:
                ctx.add_signal(
                    "archive.malformed",
                    label,
                    entry=label,
                    source="archive",
                    detail=f"Cannot open archive: {type(exc).__name__}",
                )
                ctx.add_limitation(f"Archive could not be opened ({type(exc).__name__}).")
                ctx.mark_incomplete()
            else:
                with handle:
                    archive, _ = open_bounded_zip(handle, label, ctx, 0)
                    if archive is not None:
                        with archive:
                            analyze_archive(
                                archive,
                                label,
                                ctx,
                                0,
                                lambda payload: self._handle_member(payload, ctx),
                                lambda payload: self._on_nested(payload, ctx),
                            )
            if "java" in enabled:
                java_analyzer.finalize(ctx)
            return

        if ftype.code == "java_class":
            if "java" not in enabled:
                ctx.add_limitation("Java analyzer is disabled by configuration.")
                return
            data = self._read_prefix(path, self.config.limits.max_class_size + 1)
            java_analyzer.ingest_class_bytes(data, label, label, ctx)
            java_analyzer.finalize(ctx)
            return

        if ftype.code == "pe":
            if "pe" not in enabled:
                ctx.add_limitation("PE analyzer is disabled by configuration.")
                if "text" in enabled:
                    self._basic_bytes(
                        path, label, ctx, note="PE analyzer disabled; basic string scan used."
                    )
                return
            data = self._read_prefix(path, MAX_PE_PARSE_BYTES + 1)
            analyze_pe(data, label, ctx)
            return

        if ftype.is_script:
            if "script" not in enabled:
                ctx.add_limitation("Script analyzer is disabled by configuration.")
                return
            data = self._read_prefix(path, self.config.limits.max_text_scan_bytes + 1)
            analyze_script(ftype.script_language, data, label, ctx)
            return

        if ftype.code in ("msi", "ole"):
            data = self._read_prefix(path, MAX_BASIC_STRING_BYTES + 1)
            self._analyze_ole(data, label, ctx, size)
            return

        if ftype.code == "gzip":
            if "archive" not in enabled:
                ctx.add_limitation("Archive analyzer is disabled by configuration.")
                return
            data = self._read_prefix(path, self.config.limits.max_entry_analysis_size + 1)
            self._handle_gzip(data, label, ctx, depth=1, archive_label=label)
            if "java" in enabled:
                java_analyzer.finalize(ctx)
            return

        if ftype.family == "archive_unsupported":
            data = self._read_prefix(path, min(MAX_BASIC_STRING_BYTES, size))
            self._basic_bytes(
                None,
                label,
                ctx,
                data=data,
                note=f"{ftype.description} is not structurally parsed; printable strings were inspected only.",
                incomplete=True,
            )
            return

        if ftype.code == "elf":
            data = self._read_prefix(path, MAX_BASIC_STRING_BYTES)
            self._basic_bytes(
                None,
                label,
                ctx,
                data=data,
                note="ELF structure is not parsed; printable strings were inspected only.",
                incomplete=True,
                extra_analyzer="elf-basic",
            )
            return

        if ftype.family == "text":
            if "text" not in enabled:
                ctx.add_limitation("Text analyzer is disabled by configuration.")
                return
            data = self._read_prefix(path, self.config.limits.max_text_scan_bytes + 1)
            self._analyze_text_blob(data, label, ctx)
            return

        if "text" not in enabled:
            ctx.add_limitation("No analyzer is enabled for this file type.")
            return
        data = self._read_prefix(path, min(MAX_BASIC_STRING_BYTES + 1, max(size, 1)))
        self._basic_bytes(
            None,
            label,
            ctx,
            data=data,
            note="Unknown file format; only basic string inspection was performed.",
        )

    # ------------------------------------------------------------------
    # Member and nested archive handling
    # ------------------------------------------------------------------
    def _on_nested(self, payload: MemberPayload, ctx: AnalysisContext) -> None:
        archive, _ = open_bounded_zip(
            io.BytesIO(payload.data), payload.label, ctx, payload.depth + 1
        )
        if archive is None:
            return
        with archive:
            analyze_archive(
                archive,
                payload.label,
                ctx,
                payload.depth + 1,
                lambda member: self._handle_member(member, ctx),
                lambda nested: self._on_nested(nested, ctx),
            )

    def _handle_member(self, payload: MemberPayload, ctx: AnalysisContext) -> None:
        enabled = set(self.config.enabled_analyzers)
        member_name = payload.name.replace("\\", "/")
        label = payload.label
        data = payload.data
        limits = self.config.limits

        if "java" in enabled and payload.complete:
            kind = metadata_kind_for(member_name)
            if kind:
                ctx.java.metadata_files.append(
                    MetadataFile(
                        archive_label=payload.archive_label,
                        path=normalize_archive_path(member_name),
                        kind=kind,
                        data=data,
                    )
                )

        if not payload.complete:
            self._basic_bytes(
                None,
                label,
                ctx,
                data=data,
                note="Archive member was truncated by limits; only a bounded string scan was performed.",
                emit_limitation=False,
            )
            return

        ftype = detect_file_type(data[:64], member_name)
        base_name = member_name.rsplit("/", 1)[-1]

        if ftype.code == "java_class":
            if "java" in enabled:
                java_analyzer.ingest_class_bytes(data, label, payload.archive_label, ctx)
                return
            ctx.add_limitation(
                "Java analyzer is disabled by configuration; class file not inspected."
            )
            return

        if ftype.code == "pe":
            if "pe" in enabled:
                analyze_pe(data, label, ctx)
                return
            ctx.add_limitation(
                "PE analyzer is disabled by configuration; embedded executable not deeply inspected."
            )
            self._basic_bytes(None, label, ctx, data=data, emit_limitation=False)
            return

        if ftype.is_script:
            if "script" in enabled:
                analyze_script(ftype.script_language, data, label, ctx)
            elif "text" in enabled:
                self._analyze_text_blob(data, label, ctx)
            return

        if ftype.code == "gzip":
            if "archive" in enabled:
                if payload.depth + 1 > limits.max_nesting_depth:
                    ctx.add_limitation(
                        f"Nesting depth limit reached for compressed member: {member_name[:120]}"
                    )
                    ctx.mark_incomplete()
                else:
                    self._handle_gzip(
                        data, label, ctx, payload.depth + 1, archive_label=payload.archive_label
                    )
                return

        if ftype.code in ("msi", "ole"):
            self._analyze_ole(data, label, ctx, payload.declared_size)
            return

        if ftype.family == "archive_unsupported":
            self._basic_bytes(
                None,
                label,
                ctx,
                data=data,
                note=f"{ftype.description} inside archive is not structurally parsed; only printable strings were inspected.",
                incomplete=True,
            )
            return

        if ftype.code == "elf" or (
            ftype.family == "binary" and base_name.lower().endswith(NATIVE_EXTENSIONS)
        ):
            self._basic_bytes(
                None,
                label,
                ctx,
                data=data,
                note="Native executable/library inside archive was inspected with basic string extraction only.",
                incomplete=True,
                extra_analyzer="native-basic",
            )
            return

        if ftype.family == "text":
            if "text" in enabled:
                self._analyze_text_blob(data, label, ctx)
            return

        if "text" in enabled:
            self._basic_bytes(
                None,
                label,
                ctx,
                data=data,
                note="Unrecognized binary resource was inspected with basic string extraction only.",
            )

    # ------------------------------------------------------------------
    # Content helpers
    # ------------------------------------------------------------------
    def _read_prefix(self, path: Path, limit: int) -> bytes:
        with path.open("rb") as handle:
            return handle.read(max(0, limit))

    def _analyze_text_blob(self, data: bytes, label: str, ctx: AnalysisContext) -> None:
        limits = self.config.limits
        if len(data) > limits.max_text_scan_bytes:
            ctx.add_limitation(
                f"Text content exceeds the {limits.max_text_scan_bytes}-byte scan limit; only the prefix was inspected."
            )
            ctx.mark_incomplete()
            data = data[: limits.max_text_scan_bytes]
        text, fallback = decode_script_text(data)
        if fallback:
            ctx.add_limitation(
                "Text content is not valid UTF-8; decoded as Latin-1 for indicator extraction."
            )
        ctx.add_analyzer("text")
        ctx.add_capability("Plain-text indicator extraction (URLs, tokens, encoded payloads)")
        scan_text_blob(text, label, ctx, "text")
        ctx.mark_analyzed()
        if not ctx.deep_analysis:
            ctx.add_limitation(
                "Text content is inspected for indicators only; no code-level analysis is performed."
            )

    def _basic_bytes(
        self,
        path: Path | None,
        label: str,
        ctx: AnalysisContext,
        *,
        data: bytes | None = None,
        note: str = "",
        incomplete: bool = False,
        extra_analyzer: str = "strings",
        emit_limitation: bool = True,
    ) -> None:
        if data is None and path is not None:
            data = self._read_prefix(path, MAX_BASIC_STRING_BYTES + 1)
        data = data or b""
        if len(data) > MAX_BASIC_STRING_BYTES:
            data = data[:MAX_BASIC_STRING_BYTES]
            ctx.add_limitation("Content was truncated before basic string extraction.")
            ctx.mark_incomplete()
        ctx.add_analyzer(extra_analyzer)
        ctx.add_capability("Printable-string extraction (basic inspection)")
        strings = extract_strings(data, limit=min(self.config.limits.max_strings, 20_000))
        for value in strings:
            ctx.check_deadline()
            classify_string_value(value, label, ctx, "strings")
        if note and emit_limitation:
            ctx.add_limitation(note)
        ctx.mark_analyzed()
        if incomplete:
            ctx.mark_incomplete()

    def _analyze_ole(self, data: bytes, label: str, ctx: AnalysisContext, size: int) -> None:
        if len(data) > MAX_BASIC_STRING_BYTES:
            data = data[:MAX_BASIC_STRING_BYTES]
            ctx.add_limitation("MSI/OLE content was truncated before basic string extraction.")
            ctx.mark_incomplete()
        ctx.add_analyzer("ole-basic")
        ctx.add_capability("Printable-string extraction for MSI/OLE compound files")
        strings = extract_strings(data, limit=min(self.config.limits.max_strings, 20_000))
        for value in strings:
            ctx.check_deadline()
            classify_string_value(value, label, ctx, "ole")
        ctx.add_limitation(
            "MSI/OLE structured analysis is not implemented; the file was inspected with printable-string extraction only."
        )
        ctx.mark_analyzed()
        ctx.mark_incomplete()
        ctx.metadata.setdefault("ole", {"size_bytes": size, "strings_extracted": len(strings)})

    def _handle_gzip(
        self, data: bytes, label: str, ctx: AnalysisContext, depth: int, archive_label: str
    ) -> None:
        ctx.add_analyzer("archive")
        ctx.add_capability("Bounded GZIP decompression (in memory)")
        inner_label = f"{label}!gunzip"
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as handle:
                decompressed = handle.read(MAX_GZIP_OUTPUT_BYTES + 1)
        except (OSError, EOFError, ValueError):
            ctx.add_signal(
                "archive.malformed",
                label,
                entry=label,
                source="archive",
                detail="GZIP stream could not be decompressed",
            )
            ctx.add_limitation(f"GZIP stream could not be decompressed: {label[:120]}")
            ctx.mark_incomplete()
            return
        truncated = len(decompressed) > MAX_GZIP_OUTPUT_BYTES
        if truncated:
            decompressed = decompressed[:MAX_GZIP_OUTPUT_BYTES]
            ctx.add_limitation(
                "GZIP content exceeded the decompression limit; only a prefix was inspected."
            )
            ctx.mark_incomplete()
        ctx.metadata.setdefault("gzip", []).append(
            {"member": label, "decompressed_bytes": len(decompressed), "truncated": truncated}
        )
        payload = MemberPayload(
            name="gunzip-content.bin",
            label=inner_label,
            archive_label=archive_label,
            depth=depth,
            data=decompressed,
            declared_size=len(decompressed),
            complete=not truncated,
        )
        if decompressed[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
            self._on_nested(payload, ctx)
        else:
            self._handle_member(payload, ctx)

    # ------------------------------------------------------------------
    # History helpers
    # ------------------------------------------------------------------
    def _lookup_cache(self, digest: str, path: Path, cache_key: str) -> dict[str, Any] | None:
        try:
            from ratscan import history
        except Exception:  # noqa: BLE001
            return None
        try:
            with self._history_lock:
                cached = history.find_valid_scan(
                    history.default_db_path(self.config),
                    digest,
                    scanner_version=__version__,
                    rules_version=self.ruleset.version,
                    config_fingerprint=self.config.fingerprint(),
                    cache_key=cache_key,
                )
        except Exception as exc:  # noqa: BLE001
            logger.debug("History cache lookup failed: %s", exc)
            return None
        if cached is None:
            return None
        cached = dict(cached)
        cached["from_cache"] = True
        cached["cached_scan_id"] = cached.get("scan_id", "")
        cached["path"] = str(path.resolve())
        cached["name"] = path.name
        return cached

    def _save_history(self, result: dict[str, Any], cache_key: str | None = None) -> None:
        try:
            from ratscan import history
        except Exception:  # noqa: BLE001
            return
        key = cache_key if cache_key is not None else self._unusable_cache_key()
        try:
            with self._history_lock:
                history.add_scan(history.default_db_path(self.config), result, cache_key=key)
        except Exception as exc:  # noqa: BLE001
            logger.debug("Could not save scan history: %s", exc)

    def _unusable_cache_key(self) -> str:
        return "unavailable:" + uuid.uuid4().hex

    def _compute_cache_state(self) -> tuple[str | None, str]:
        """Compute the current cache key and whether all inputs are fingerprinted.

        Returns ``(key, reason)``. When ``key`` is ``None`` the optional-engine
        inputs cannot be fingerprinted reliably, so cached results must not be
        looked up or reused for this scan.
        """
        rules_payload = [
            {
                "id": rule.rule_id,
                "name": rule.name,
                "category": rule.category,
                "description": rule.description,
                "severity": rule.severity.value,
                "confidence": rule.confidence.value,
                "conditions": rule.conditions,
                "evidence_required": list(rule.evidence_required),
                "remediation": rule.remediation,
                "tags": list(rule.tags),
                "max_evidence": rule.max_evidence,
                "origin": rule.origin,
            }
            for rule in sorted(self.selected_rules, key=lambda item: item.rule_id)
        ]
        yara_hash, yara_reliable = _yara_cache_state(self.config)
        clamav_hash, clamav_reliable = _clamav_cache_state(self.config)
        integration_payload = {
            "clamav_enabled": self.config.integrations.clamav_enabled,
            "clamav_configured_path": self.config.integrations.clamav_path,
            "clamav_database": self.config.integrations.clamav_database,
            "clamav_resolved": find_clamav(self.config) or "",
            "clamav_binary_and_database_hash": clamav_hash,
            "yara_enabled": self.config.integrations.yara_enabled,
            "yara_available": yara_available(),
            "yara_rules_dir": self.config.integrations.yara_rules_dir,
            "yara_rules_hash": yara_hash,
        }
        payload = {
            "config": self.config.fingerprint(),
            "rules_version": self.ruleset.version,
            "rules": rules_payload,
            "intel": self.intel.to_dict(),
            "integrations": integration_payload,
        }
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
        key = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        if not yara_reliable:
            return None, "YARA rule content fingerprint is unavailable"
        if not clamav_reliable:
            return None, "ClamAV binary or signature-database fingerprint is unavailable"
        return key, ""

    # ------------------------------------------------------------------
    # Results for edge cases
    # ------------------------------------------------------------------
    def _oversized_result(self, path: Path, size: int) -> dict[str, Any]:
        ctx = AnalysisContext(
            target_label=path.name, limits=self.config.limits, intel=self.intel, config=self.config
        )
        ctx.add_limitation(
            f"File size ({size} bytes) exceeds the configured maximum of "
            f"{self.config.limits.max_file_size} bytes; it was not analyzed."
        )
        ctx.mark_incomplete()
        return {
            "schema_version": REPORT_SCHEMA_VERSION,
            "scan_id": uuid.uuid4().hex,
            "timestamp": utc_now_iso(),
            "scanner_version": __version__,
            "rules_version": self.ruleset.version,
            "config_fingerprint": self.config.fingerprint(),
            "name": path.name,
            "path": str(path.resolve()),
            "size_bytes": size,
            "sha256": "",
            "format": "unknown",
            "type": "Unknown",
            "verdict": "INCONCLUSIVE",
            "risk_score": 0,
            "confidence": "LOW",
            "coverage": "none",
            "findings": [],
            "severity_breakdown": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
            "analyzers_used": [],
            "capabilities": [],
            "engines": [],
            "limitations": ctx.limitations,
            "recommended_actions": recommend_actions([], Verdict.INCONCLUSIVE),
            "duration_ms": 0,
            "metadata": {},
            "error": None,
            "from_cache": False,
        }

    def _error_result(self, path: Path, message: str, *, size: int = 0) -> dict[str, Any]:
        return {
            "schema_version": REPORT_SCHEMA_VERSION,
            "scan_id": uuid.uuid4().hex,
            "timestamp": utc_now_iso(),
            "scanner_version": __version__,
            "rules_version": self.ruleset.version,
            "config_fingerprint": self.config.fingerprint(),
            "name": path.name,
            "path": str(path),
            "size_bytes": size,
            "sha256": "",
            "format": "unknown",
            "type": "Unknown",
            "verdict": "ERROR",
            "risk_score": 0,
            "confidence": "LOW",
            "coverage": "none",
            "findings": [],
            "severity_breakdown": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
            "analyzers_used": [],
            "capabilities": [],
            "engines": [],
            "limitations": [message],
            "recommended_actions": recommend_actions([], Verdict.ERROR),
            "duration_ms": 0,
            "metadata": {},
            "error": message,
            "from_cache": False,
        }

    def _resolve_jobs(self, jobs: int | None) -> int:
        if jobs is None:
            jobs = self.config.jobs
        if jobs and jobs > 0:
            return max(1, min(32, jobs))
        return max(1, min(4, os.cpu_count() or 1))


def _severity_breakdown(findings: list[Finding]) -> dict[str, int]:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for finding in findings:
        counts[finding.severity.value] = counts.get(finding.severity.value, 0) + 1
    return counts


def _json_safe(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)
