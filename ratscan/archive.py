"""Bounds-checked ZIP/JAR inspection.

Archive members are read directly from the zip stream. Nothing is ever
extracted to disk and no member is executed. All member names, declared
sizes, compression types and bytes are treated as untrusted input.
"""

from __future__ import annotations

import zipfile
import zlib
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from ratscan.context import AnalysisContext, ScanTimeout, inspect_entry_name, is_symlink_info

ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
SUPPORTED_COMPRESSION = {
    zipfile.ZIP_STORED,
    zipfile.ZIP_DEFLATED,
    getattr(zipfile, "ZIP_BZIP2", 12),
    getattr(zipfile, "ZIP_LZMA", 14),
}
MIN_RATIO_CHECK_SIZE = 1024 * 1024  # ratio checks apply to entries larger than 1 MiB
READ_CHUNK = 1024 * 1024
MAX_NAME_EVIDENCE = 20


@dataclass
class MemberPayload:
    name: str
    label: str
    archive_label: str
    depth: int
    data: bytes
    declared_size: int
    complete: bool


MemberCallback = Callable[[MemberPayload], None]
NestedCallback = Callable[[MemberPayload], None]


def new_archive_stats(label: str, depth: int) -> dict[str, Any]:
    return {
        "label": label,
        "depth": depth,
        "entries": 0,
        "entries_analyzed": 0,
        "entries_skipped": 0,
        "uncompressed_bytes": 0,
        "nested_archives": 0,
        "truncated": False,
        "encrypted_entries": 0,
        "symlink_entries": 0,
        "suspicious_paths": [],
    }


class ArchiveInspector:
    """Walks one ZIP archive with shared cumulative limits from the context."""

    def __init__(
        self,
        ctx: AnalysisContext,
        on_member: MemberCallback,
        on_nested: NestedCallback,
    ) -> None:
        self.ctx = ctx
        self.on_member = on_member
        self.on_nested = on_nested
        self.limits = ctx.limits

    def run(self, archive: zipfile.ZipFile, label: str, depth: int) -> dict[str, Any]:
        ctx = self.ctx
        limits = self.limits
        stats = new_archive_stats(label, depth)
        ctx.add_analyzer("archive")
        if depth == 0:
            ctx.add_capability("Bounded ZIP/JAR archive inspection (no extraction to disk)")
            ctx.mark_analyzed()
        if depth > limits.max_nesting_depth:
            ctx.add_signal(
                "archive.nesting_limit",
                label,
                entry=label,
                source="archive",
                detail=f"Nested archive exceeds maximum depth {limits.max_nesting_depth}",
            )
            ctx.add_limitation(
                f"Nested archive depth limit ({limits.max_nesting_depth}) reached; {label} was not inspected."
            )
            ctx.mark_incomplete()
            stats["truncated"] = True
            return stats
        ctx.archive_max_depth_seen = max(ctx.archive_max_depth_seen, depth)
        try:
            infos = archive.infolist()
        except (zipfile.BadZipFile, OSError, RuntimeError, ValueError) as exc:
            ctx.add_signal(
                "archive.malformed",
                label,
                entry=label,
                source="archive",
                detail=f"Cannot read archive directory: {type(exc).__name__}",
            )
            ctx.add_limitation(f"Archive directory could not be read ({type(exc).__name__}).")
            ctx.mark_incomplete()
            return stats
        stats["entries"] = len(infos)
        max_entries = limits.max_archive_entries
        if len(infos) > max_entries:
            ctx.add_signal(
                "archive.too_many_entries",
                str(len(infos)),
                entry=label,
                source="archive",
                detail=f"Archive declares {len(infos)} entries; limit is {max_entries}",
            )
            ctx.add_limitation(
                f"Archive contains {len(infos)} entries; only the first {max_entries} were inspected."
            )
            ctx.mark_incomplete()
            stats["truncated"] = True
            infos = infos[:max_entries]

        archive_inventory = ctx.java.archive_entries.setdefault(label, set())
        for info in infos:
            if not info.is_dir():
                safe_inv, _ = inspect_entry_name(info.filename)
                if safe_inv:
                    archive_inventory.add(info.filename.replace("\\", "/"))
        seen_names: set[str] = set()
        for info in infos:
            ctx.check_deadline()
            raw_name = info.filename
            if info.is_dir():
                continue
            safe, reasons = inspect_entry_name(raw_name)
            if not safe:
                if len(stats["suspicious_paths"]) < MAX_NAME_EVIDENCE:
                    stats["suspicious_paths"].append(raw_name[:240])
                ctx.add_signal(
                    "archive.path_traversal",
                    raw_name[:240],
                    entry=label,
                    source="archive",
                    detail="Unsafe archive member path: " + ", ".join(reasons),
                )
                ctx.add_limitation(
                    f"Skipped unsafe archive member path ({', '.join(reasons)}): {raw_name[:120]}"
                )
                ctx.mark_incomplete()
                stats["entries_skipped"] += 1
                continue
            if is_symlink_info(info):
                ctx.add_signal(
                    "archive.symlink",
                    raw_name[:240],
                    entry=f"{label}!{raw_name}",
                    source="archive",
                    detail="Archive member is a symbolic link",
                )
                stats["symlink_entries"] += 1
                stats["entries_skipped"] += 1
                ctx.mark_incomplete()
                continue
            normalized = raw_name.replace("\\", "/")
            folded = normalized.casefold()
            if folded in seen_names:
                ctx.add_signal(
                    "archive.duplicate_entry",
                    raw_name[:240],
                    entry=f"{label}!{raw_name}",
                    source="archive",
                    detail="Archive contains duplicate member names",
                )
            seen_names.add(folded)

            if info.flag_bits & 0x1:
                ctx.add_signal(
                    "archive.encrypted",
                    raw_name[:240],
                    entry=f"{label}!{raw_name}",
                    source="archive",
                    detail="Archive member is encrypted and cannot be inspected",
                )
                ctx.add_limitation(
                    f"Encrypted archive member could not be inspected: {raw_name[:120]}"
                )
                ctx.mark_incomplete()
                stats["encrypted_entries"] += 1
                stats["entries_skipped"] += 1
                continue
            if info.compress_type not in SUPPORTED_COMPRESSION:
                ctx.add_limitation(
                    f"Unsupported compression method {info.compress_type} for member: {raw_name[:120]}"
                )
                ctx.add_signal(
                    "archive.unsupported_compression",
                    raw_name[:240],
                    entry=f"{label}!{raw_name}",
                    source="archive",
                    detail=f"Compression method {info.compress_type} is not supported",
                )
                ctx.mark_incomplete()
                stats["entries_skipped"] += 1
                continue

            declared = int(info.file_size)
            compressed = int(info.compress_size)
            if declared < 0 or declared > limits.max_member_uncompressed:
                ctx.add_signal(
                    "archive.resource_limit",
                    raw_name[:240],
                    entry=f"{label}!{raw_name}",
                    source="archive",
                    detail=(
                        f"Entry declares {declared} uncompressed bytes; limit is "
                        f"{limits.max_member_uncompressed}"
                    ),
                )
                ctx.add_limitation(
                    f"Archive member exceeds the uncompressed size limit and was not read: {raw_name[:120]}"
                )
                ctx.mark_incomplete()
                stats["entries_skipped"] += 1
                continue
            if declared > MIN_RATIO_CHECK_SIZE and compressed >= 0:
                ratio = declared / max(compressed, 1)
                if ratio > limits.max_compression_ratio:
                    ctx.add_signal(
                        "archive.compression_ratio",
                        raw_name[:240],
                        entry=f"{label}!{raw_name}",
                        source="archive",
                        detail=f"Declared compression ratio {ratio:.1f}:1 exceeds {limits.max_compression_ratio}:1",
                    )
                    ctx.add_signal(
                        "archive.resource_limit",
                        raw_name[:240],
                        entry=f"{label}!{raw_name}",
                        source="archive",
                        detail="Extreme compression ratio indicates a possible decompression bomb",
                    )
                    ctx.add_limitation(
                        f"Archive member skipped because its compression ratio looks like a decompression bomb: {raw_name[:120]}"
                    )
                    ctx.mark_incomplete()
                    stats["entries_skipped"] += 1
                    continue
            if ctx.archive_bytes_read + declared > limits.max_total_uncompressed:
                ctx.add_signal(
                    "archive.resource_limit",
                    raw_name[:240],
                    entry=f"{label}!{raw_name}",
                    source="archive",
                    detail="Cumulative uncompressed size budget reached",
                )
                ctx.add_limitation(
                    "Cumulative uncompressed size limit reached; remaining archive members were not inspected."
                )
                ctx.mark_incomplete()
                stats["truncated"] = True
                break

            cap = min(limits.max_entry_analysis_size, limits.max_member_uncompressed)
            read_limit = min(declared, cap)
            complete = True
            try:
                with archive.open(info) as handle:
                    chunks: list[bytes] = []
                    read_total = 0
                    while read_total <= read_limit:
                        want = min(READ_CHUNK, read_limit + 1 - read_total)
                        if want <= 0:
                            break
                        chunk = handle.read(want)
                        if not chunk:
                            break
                        chunks.append(chunk)
                        read_total += len(chunk)
                    data = b"".join(chunks)
            except (
                zipfile.BadZipFile,
                zlib.error,
                RuntimeError,
                NotImplementedError,
                ValueError,
                OSError,
                EOFError,
            ) as exc:
                ctx.add_signal(
                    "archive.malformed_entry",
                    raw_name[:240],
                    entry=f"{label}!{raw_name}",
                    source="archive",
                    detail=f"Cannot read archive member: {type(exc).__name__}",
                )
                ctx.add_limitation(
                    f"Archive member could not be read ({type(exc).__name__}): {raw_name[:120]}"
                )
                ctx.mark_incomplete()
                stats["entries_skipped"] += 1
                continue
            if len(data) > declared:
                ctx.add_signal(
                    "archive.malformed_entry",
                    raw_name[:240],
                    entry=f"{label}!{raw_name}",
                    source="archive",
                    detail="Decompressed data is larger than the declared size",
                )
                ctx.add_limitation(
                    f"Archive member data exceeds its declared size and was skipped: {raw_name[:120]}"
                )
                ctx.mark_incomplete()
                stats["entries_skipped"] += 1
                continue
            if len(data) > cap:
                data = data[:cap]
                complete = False
            if declared > cap or len(data) < declared:
                complete = False
                ctx.add_limitation(
                    f"Archive member exceeds the per-entry analysis limit; only a prefix was inspected: {raw_name[:120]}"
                )
                ctx.mark_incomplete()
                stats["truncated"] = True
            ctx.archive_bytes_read += len(data)
            stats["entries_analyzed"] += 1
            stats["uncompressed_bytes"] += len(data)

            payload = MemberPayload(
                name=raw_name,
                label=f"{label}!{normalized}",
                archive_label=label,
                depth=depth,
                data=data,
                declared_size=declared,
                complete=complete and len(data) == declared,
            )
            is_zip = data[:4] in ZIP_MAGICS
            if is_zip and payload.complete:
                if len(data) > limits.max_nested_archive_bytes:
                    ctx.add_limitation(
                        f"Nested archive exceeds the nested-archive size limit and was not inspected: {raw_name[:120]}"
                    )
                    ctx.mark_incomplete()
                else:
                    stats["nested_archives"] += 1
                    ctx.java.nested_archives.append(payload.label)
                    ctx.add_signal(
                        "archive.nested_archive",
                        payload.label,
                        entry=payload.label,
                        source="archive",
                        detail="Nested ZIP/JAR archive",
                    )
                    try:
                        self.on_nested(payload)
                    except ScanTimeout:
                        raise
                    except Exception as exc:  # noqa: BLE001 - defensive isolation per member
                        ctx.add_limitation(
                            f"Analyzer error while inspecting nested archive {payload.label}: {type(exc).__name__}"
                        )
                        ctx.mark_incomplete()
                continue
            try:
                self.on_member(payload)
            except ScanTimeout:
                raise
            except Exception as exc:  # noqa: BLE001 - one malformed member must not end the scan
                ctx.add_limitation(
                    f"Analyzer error while inspecting {payload.label}: {type(exc).__name__}"
                )
                ctx.mark_incomplete()
        return stats

    def record(self, stats: dict[str, Any]) -> None:
        self.ctx.metadata.setdefault("archives", []).append(stats)
        if stats["truncated"]:
            self.ctx.metadata["archives_truncated"] = True


def analyze_archive(
    archive: zipfile.ZipFile,
    label: str,
    ctx: AnalysisContext,
    depth: int,
    on_member: MemberCallback,
    on_nested: NestedCallback,
) -> dict[str, Any]:
    inspector = ArchiveInspector(ctx, on_member, on_nested)
    stats = inspector.run(archive, label, depth)
    inspector.record(stats)
    return stats
