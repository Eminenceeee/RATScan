"""Safety-first static inspection primitives.

This module never executes scanned files and never extracts archive members.
"""

from __future__ import annotations

import hashlib
import itertools
import os
import zipfile
from pathlib import Path
from typing import Any

from ratscan.archive import ArchivePreflightError, preflight_zip

MAX_ARCHIVE_ENTRIES = 5_000
MAX_MEMBER_UNCOMPRESSED = 100 * 1024 * 1024
MAX_TOTAL_UNCOMPRESSED = 500 * 1024 * 1024


def sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def identify_format(header: bytes, suffix: str) -> str:
    """Identify common formats using magic bytes where practical."""
    if header.startswith(b"PK\x03\x04") or header.startswith(b"PK\x05\x06"):
        return "ZIP archive (possibly JAR)"
    if header.startswith(b"MZ"):
        return "Windows PE/DOS executable"
    if header.startswith(b"\x7fELF"):
        return "ELF executable"
    if header.startswith(b"\xca\xfe\xba\xbe"):
        return "Java class file"
    if header.startswith(b"\x1f\x8b"):
        return "GZIP compressed data"
    if header.startswith(b"#!"):
        return "Script"
    if suffix.lower() in {".jar", ".zip", ".mcpack", ".mcaddon"}:
        return "Archive extension (unverified)"
    if suffix.lower() in {".exe", ".dll", ".sys"}:
        return "Windows executable extension (unverified)"
    return "Unknown"


def inspect_zip(path: Path) -> dict[str, Any]:
    """Inspect ZIP central-directory metadata without extracting members."""
    result: dict[str, Any] = {
        "is_zip": False,
        "entries": 0,
        "suspicious_paths": [],
        "resource_limit_exceeded": False,
        "warnings": [],
    }
    try:
        with path.open("rb") as handle:
            try:
                info = preflight_zip(handle, max_entries=MAX_ARCHIVE_ENTRIES)
            except ArchivePreflightError as exc:
                if exc.reason in ("entries", "central_directory"):
                    result["is_zip"] = True
                    result["entries"] = exc.entries
                    result["resource_limit_exceeded"] = True
                    result["warnings"].append(
                        "Archive central directory exceeds inspection limits; it was not opened."
                    )
                else:
                    result["warnings"].append(f"Could not inspect ZIP structure: {exc}")
                return result
            if info is not None:
                result["entries"] = info.entries
            handle.seek(0)
            with zipfile.ZipFile(handle) as archive:
                result["is_zip"] = True
                infos_all = archive.infolist()
                result["entries"] = len(infos_all)
                if len(infos_all) > MAX_ARCHIVE_ENTRIES:
                    result["resource_limit_exceeded"] = True
                    result["warnings"].append(
                        "Archive contains too many entries; inspection was limited."
                    )
                infos = list(itertools.islice(infos_all, MAX_ARCHIVE_ENTRIES))

                total_size = 0
                for info in infos:
                    name = info.filename.replace("\\", "/")
                    parts = name.split("/")
                    if name.startswith("/") or any(part == ".." for part in parts):
                        result["suspicious_paths"].append(name[:240])

                    if info.file_size > MAX_MEMBER_UNCOMPRESSED:
                        result["resource_limit_exceeded"] = True
                    total_size += info.file_size

                if total_size > MAX_TOTAL_UNCOMPRESSED:
                    result["resource_limit_exceeded"] = True
                if result["resource_limit_exceeded"]:
                    result["warnings"].append(
                        "Archive metadata exceeds configured resource limits; contents were not extracted."
                    )
    except (
        zipfile.BadZipFile,
        zipfile.LargeZipFile,
        OSError,
        RuntimeError,
        ValueError,
        NotImplementedError,
        EOFError,
        OverflowError,
    ) as exc:
        result["warnings"].append(f"Could not inspect ZIP structure: {type(exc).__name__}")
    return result


def scan_file(file_path: str | os.PathLike[str]) -> dict[str, Any]:
    """Return factual metadata for a file; no file content is executed."""
    path = Path(file_path).expanduser()
    if not path.exists():
        raise FileNotFoundError(path)
    if not path.is_file():
        raise ValueError(f"Not a regular file: {path}")

    stat = path.stat()
    with path.open("rb") as handle:
        header = handle.read(16)

    report: dict[str, Any] = {
        "path": str(path.resolve()),
        "name": path.name,
        "size_bytes": stat.st_size,
        "sha256": sha256_file(path),
        "format": identify_format(header, path.suffix),
        "verdict": "INCONCLUSIVE",
        "findings": [],
        "notes": [
            "Initial RATScan milestone: metadata and format identification only.",
            "No malware signatures or behavioral analysis have been run.",
            "A lack of findings is not evidence that this file is safe.",
        ],
    }

    if report["format"] == "ZIP archive (possibly JAR)":
        archive_result = inspect_zip(path)
        report["archive"] = archive_result
        if archive_result["suspicious_paths"]:
            report["findings"].append(
                {
                    "id": "ARCHIVE_PATH_TRAVERSAL",
                    "severity": "HIGH",
                    "description": "Archive contains member paths with absolute or parent-directory traversal components.",
                    "evidence": archive_result["suspicious_paths"][:20],
                }
            )
            report["verdict"] = "SUSPICIOUS"
        if archive_result["resource_limit_exceeded"]:
            report["findings"].append(
                {
                    "id": "ARCHIVE_RESOURCE_LIMIT",
                    "severity": "MEDIUM",
                    "description": "Archive metadata exceeds configured inspection limits.",
                    "evidence": archive_result["warnings"],
                }
            )
            if report["verdict"] == "INCONCLUSIVE":
                report["verdict"] = "SUSPICIOUS"

    return report
