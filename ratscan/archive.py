"""Bounds-checked ZIP/JAR inspection.

Archive members are read directly from the zip stream. Nothing is ever
extracted to disk and no member is executed. All member names, declared
sizes, compression types and bytes are treated as untrusted input.

Before ``zipfile.ZipFile`` is constructed, the end-of-central-directory
record is read with bounded seeks to check the declared entry count and
central-directory size. This prevents ``zipfile`` from parsing an enormous
central directory into memory before ``max_archive_entries`` can be applied.
"""

from __future__ import annotations

import itertools
import struct
import zipfile
import zlib
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from ratscan.context import AnalysisContext, ScanTimeout, inspect_entry_name, is_symlink_info

ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08", b"PK\x06\x06")
SUPPORTED_COMPRESSION = {
    zipfile.ZIP_STORED,
    zipfile.ZIP_DEFLATED,
    getattr(zipfile, "ZIP_BZIP2", 12),
    getattr(zipfile, "ZIP_LZMA", 14),
}
MIN_RATIO_CHECK_SIZE = 1024 * 1024  # ratio checks apply to entries larger than 1 MiB
READ_CHUNK = 1024 * 1024
MAX_NAME_EVIDENCE = 20

# Central-directory preflight bounds.
EOCD_SIGNATURE = b"PK\x05\x06"
ZIP64_LOCATOR_SIGNATURE = b"PK\x06\x07"
ZIP64_EOCD_SIGNATURE = b"PK\x06\x06"
EOCD_RECORD_SIZE = 22
EOCD_MAX_COMMENT = 0xFFFF
ZIP64_LOCATOR_SIZE = 20
ZIP64_EOCD_SIZE = 56
MAX_CENTRAL_DIR_BYTES_PER_ENTRY = 512
MIN_CENTRAL_DIR_ALLOWANCE = 64 * 1024
MAX_CENTRAL_DIR_HARD_BYTES = 64 * 1024 * 1024

ARCHIVE_OPEN_ERRORS = (
    zipfile.BadZipFile,
    zipfile.LargeZipFile,
    OSError,
    RuntimeError,
    ValueError,
    NotImplementedError,
    EOFError,
    OverflowError,
    struct.error,
)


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


@dataclass(frozen=True)
class ZipDirectoryInfo:
    """Declared central-directory facts read before opening the archive."""

    entries: int
    cd_size: int
    cd_offset: int
    zip64: bool = False


class ArchivePreflightError(ValueError):
    """Raised when the declared central directory exceeds safe bounds."""

    def __init__(self, reason: str, message: str, *, entries: int = 0) -> None:
        super().__init__(message)
        self.reason = reason
        self.entries = entries


def max_central_directory_bytes(max_entries: int) -> int:
    """Return the bounded central-directory size allowed for an entry limit."""
    entries = max(0, int(max_entries))
    allowance = entries * MAX_CENTRAL_DIR_BYTES_PER_ENTRY + MIN_CENTRAL_DIR_ALLOWANCE
    return min(MAX_CENTRAL_DIR_HARD_BYTES, allowance)


def _read_at(stream: Any, offset: int, size: int) -> bytes | None:
    if offset < 0 or size < 0:
        return None
    try:
        stream.seek(offset)
        data = stream.read(size)
    except (OSError, ValueError, OverflowError):
        return None
    if not isinstance(data, (bytes, bytearray)) or len(data) != size:
        return None
    return bytes(data)


def _select_eocd(stream: Any, file_size: int) -> tuple[tuple[int, ...], int] | None:
    """Select the EOCD record exactly as ``zipfile._EndRecData`` does.

    ``zipfile`` first accepts a comment-less EOCD in the last 22 bytes, and
    otherwise uses the last EOCD signature in the final ``64 KiB + 22`` bytes
    regardless of the declared comment length. Preflight must follow the same
    selection rules or a crafted file could show harmless metadata to preflight
    while ``zipfile`` parses a different, much larger central directory.
    """
    if file_size < EOCD_RECORD_SIZE:
        return None
    trailing = _read_at(stream, file_size - EOCD_RECORD_SIZE, EOCD_RECORD_SIZE)
    if trailing is not None and trailing[0:4] == EOCD_SIGNATURE and trailing[-2:] == b"\x00\x00":
        return struct.unpack("<IHHHHIIH", trailing), file_size - EOCD_RECORD_SIZE
    max_comment_start = max(file_size - (1 << 16) - EOCD_RECORD_SIZE, 0)
    tail = _read_at(stream, max_comment_start, file_size - max_comment_start)
    if tail is None:
        return None
    start = tail.rfind(EOCD_SIGNATURE)
    if start < 0:
        return None
    record = tail[start : start + EOCD_RECORD_SIZE]
    if len(record) != EOCD_RECORD_SIZE:
        return None
    return struct.unpack("<IHHHHIIH", record), max_comment_start + start


def preflight_zip(
    stream: Any,
    *,
    max_entries: int,
    max_central_directory_bytes_override: int | None = None,
) -> ZipDirectoryInfo | None:
    """Read EOCD/Zip64 records with bounded seeks and enforce directory bounds.

    Returns ``None`` when no end-of-central-directory record can be found;
    the caller may then let ``zipfile.ZipFile`` raise its usual error.
    Raises :class:`ArchivePreflightError` when bounds are exceeded or the
    directory metadata is corrupt/unsupported. EOCD and Zip64 selection
    mirrors ``zipfile._EndRecData``/``_EndRecData64`` so preflight always
    validates the same directory that ``zipfile`` would parse.
    """
    try:
        stream.seek(0, 2)
        file_size = stream.tell()
    except (OSError, ValueError, OverflowError):
        return None
    selected = _select_eocd(stream, file_size)
    if selected is None:
        return None
    fields, eocd_abs = selected
    _, disk_number, cd_disk, entries_disk, entries_total, cd_size, cd_offset, _ = fields
    zip64 = False
    record_location = eocd_abs
    locator_offset = eocd_abs - ZIP64_LOCATOR_SIZE
    if locator_offset >= 0:
        locator = _read_at(stream, locator_offset, ZIP64_LOCATOR_SIZE)
        if locator is None:
            raise ArchivePreflightError(
                "malformed", "Zip64 end-of-central-directory locator could not be read."
            )
        if locator.startswith(ZIP64_LOCATOR_SIGNATURE):
            zip64 = True
            _, loc_disk, rel_offset, total_disks = struct.unpack("<IIQI", locator)
            if loc_disk != 0 or total_disks > 1:
                raise ArchivePreflightError(
                    "multidisk", "Multi-disk ZIP archives are not supported."
                )
            fallback_offset = locator_offset - ZIP64_EOCD_SIZE
            if rel_offset > fallback_offset:
                raise ArchivePreflightError(
                    "malformed", "Zip64 end-of-central-directory locator offset is invalid."
                )
            record = _read_at(stream, rel_offset, ZIP64_EOCD_SIZE)
            if record is None:
                raise ArchivePreflightError(
                    "malformed", "Zip64 end-of-central-directory record could not be read."
                )
            extrasz = fallback_offset - rel_offset
            used_location = rel_offset
            if not record.startswith(ZIP64_EOCD_SIGNATURE) and rel_offset != fallback_offset:
                record = _read_at(stream, fallback_offset, ZIP64_EOCD_SIZE)
                if record is None:
                    raise ArchivePreflightError(
                        "malformed", "Zip64 end-of-central-directory record could not be read."
                    )
                extrasz = 0
                used_location = fallback_offset
            if not record.startswith(ZIP64_EOCD_SIGNATURE):
                raise ArchivePreflightError(
                    "malformed", "Zip64 end-of-central-directory record not found."
                )
            (
                _,
                record_size,
                _made_by,
                _needed,
                z_disk,
                z_cd_disk,
                z_entries_disk,
                z_entries_total,
                z_cd_size,
                z_cd_offset,
            ) = struct.unpack("<4sQHHIIQQQQ", record)
            if z_disk != 0 or z_cd_disk != 0 or z_entries_disk != z_entries_total:
                raise ArchivePreflightError(
                    "multidisk", "Multi-disk ZIP archives are not supported."
                )
            if z_cd_offset + z_cd_size != rel_offset or (
                record_size + 12 != ZIP64_EOCD_SIZE + extrasz
            ):
                raise ArchivePreflightError(
                    "malformed", "Corrupt Zip64 end-of-central-directory record."
                )
            entries_total = z_entries_total
            cd_size = z_cd_size
            cd_offset = z_cd_offset
            record_location = used_location
    if not zip64:
        if entries_total == 0xFFFF or cd_size == 0xFFFFFFFF or cd_offset == 0xFFFFFFFF:
            raise ArchivePreflightError(
                "malformed", "Zip64 end-of-central-directory locator is missing or invalid."
            )
        if disk_number != 0 or cd_disk != 0 or entries_disk != entries_total:
            raise ArchivePreflightError("multidisk", "Multi-disk ZIP archives are not supported.")

    max_cd = (
        max_central_directory_bytes_override
        if max_central_directory_bytes_override is not None
        else max_central_directory_bytes(max_entries)
    )
    if entries_total > max_entries:
        raise ArchivePreflightError(
            "entries",
            f"Central directory declares {entries_total} entries; limit is {max_entries}.",
            entries=entries_total,
        )
    if cd_size > max_cd:
        raise ArchivePreflightError(
            "central_directory",
            f"Central directory declares {cd_size} bytes; limit is {max_cd} bytes.",
            entries=entries_total,
        )
    if cd_size > record_location or cd_offset > record_location:
        raise ArchivePreflightError(
            "malformed",
            "Central directory offsets exceed the archive bounds.",
            entries=entries_total,
        )
    return ZipDirectoryInfo(
        entries=entries_total, cd_size=cd_size, cd_offset=cd_offset, zip64=zip64
    )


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


def _record_stats(ctx: AnalysisContext, stats: dict[str, Any]) -> None:
    ctx.metadata.setdefault("archives", []).append(stats)
    if stats["truncated"]:
        ctx.metadata["archives_truncated"] = True


def _mark_archive_root(ctx: AnalysisContext, depth: int) -> None:
    ctx.add_analyzer("archive")
    if depth == 0:
        ctx.add_capability("Bounded ZIP/JAR archive inspection (no extraction to disk)")
        ctx.mark_analyzed()


def _handle_preflight_error(
    ctx: AnalysisContext, label: str, stats: dict[str, Any], exc: ArchivePreflightError
) -> None:
    stats["entries"] = exc.entries
    limits = ctx.limits
    if exc.reason == "entries":
        ctx.add_signal(
            "archive.too_many_entries",
            str(exc.entries),
            entry=label,
            source="archive",
            detail=f"Archive declares {exc.entries} entries; limit is {limits.max_archive_entries}",
        )
        ctx.add_limitation(
            f"Archive declares {exc.entries} entries; limit is {limits.max_archive_entries}. "
            "The archive was not opened or inspected."
        )
        ctx.mark_incomplete()
        stats["truncated"] = True
    elif exc.reason == "central_directory":
        ctx.add_signal(
            "archive.resource_limit",
            "central_directory_size",
            entry=label,
            source="archive",
            detail=str(exc)[:240],
        )
        ctx.add_limitation(
            f"{exc} The central directory was not read and the archive was not inspected."
        )
        ctx.mark_incomplete()
        stats["truncated"] = True
    else:
        ctx.add_signal(
            "archive.malformed",
            label,
            entry=label,
            source="archive",
            detail=str(exc)[:240],
        )
        ctx.add_limitation(f"Archive directory is malformed: {exc}")
        ctx.mark_incomplete()


def open_bounded_zip(
    stream: Any, label: str, ctx: AnalysisContext, depth: int
) -> tuple[zipfile.ZipFile | None, dict[str, Any]]:
    """Preflight and open one ZIP source, recording failures in the context."""
    stats = new_archive_stats(label, depth)
    _mark_archive_root(ctx, depth)
    try:
        info = preflight_zip(stream, max_entries=ctx.limits.max_archive_entries)
    except ArchivePreflightError as exc:
        _handle_preflight_error(ctx, label, stats, exc)
        _record_stats(ctx, stats)
        return None, stats
    except ARCHIVE_OPEN_ERRORS as exc:
        ctx.add_signal(
            "archive.malformed",
            label,
            entry=label,
            source="archive",
            detail=f"Cannot read archive directory: {type(exc).__name__}",
        )
        ctx.add_limitation(f"Archive directory could not be read ({type(exc).__name__}).")
        ctx.mark_incomplete()
        _record_stats(ctx, stats)
        return None, stats
    if info is not None:
        stats["entries"] = info.entries
    try:
        stream.seek(0)
        archive = zipfile.ZipFile(stream)
    except ARCHIVE_OPEN_ERRORS as exc:
        ctx.add_signal(
            "archive.malformed",
            label,
            entry=label,
            source="archive",
            detail=f"Cannot open archive: {type(exc).__name__}",
        )
        ctx.add_limitation(f"Archive could not be opened ({type(exc).__name__}).")
        ctx.mark_incomplete()
        _record_stats(ctx, stats)
        return None, stats
    return archive, stats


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
        _mark_archive_root(ctx, depth)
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
            all_infos = archive.infolist()
        except ARCHIVE_OPEN_ERRORS as exc:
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
        total_entries = len(all_infos)
        max_entries = limits.max_archive_entries
        # Iterate lazily instead of slicing a potentially huge list copy.
        infos = list(itertools.islice(all_infos, max_entries))
        stats["entries"] = total_entries
        if total_entries > max_entries:
            ctx.add_signal(
                "archive.too_many_entries",
                str(total_entries),
                entry=label,
                source="archive",
                detail=f"Archive declares {total_entries} entries; limit is {max_entries}",
            )
            ctx.add_limitation(
                f"Archive contains {total_entries} entries; only the first {max_entries} were inspected."
            )
            ctx.mark_incomplete()
            stats["truncated"] = True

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
                zipfile.LargeZipFile,
                zlib.error,
                RuntimeError,
                NotImplementedError,
                ValueError,
                OSError,
                EOFError,
                OverflowError,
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
        _record_stats(self.ctx, stats)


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
