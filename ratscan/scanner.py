"""Safety-first static inspection primitives.

This module never executes scanned files and never extracts archive members.
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import re
import stat
import zipfile
from pathlib import Path
from typing import Any

REPORT_SCHEMA_VERSION = "1.0"

MAX_DIRECTORY_FILES = 1_000
MAX_ARCHIVE_ENTRIES = 5_000
MAX_MEMBER_UNCOMPRESSED = 100 * 1024 * 1024
MAX_TOTAL_UNCOMPRESSED = 500 * 1024 * 1024
_WINDOWS_DRIVE_PATH = re.compile(r"^[a-zA-Z]:")
_WINDOWS_RESERVED_NAME = re.compile(r"^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])$", re.IGNORECASE)


def _sha256_handle(handle: Any, chunk_size: int = 1024 * 1024) -> str:
    if not isinstance(chunk_size, int) or isinstance(chunk_size, bool) or chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer")

    digest = hashlib.sha256()
    for chunk in iter(lambda: handle.read(chunk_size), b""):
        digest.update(chunk)
    return digest.hexdigest()


def sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    with path.open("rb") as handle:
        return _sha256_handle(handle, chunk_size)


def identify_format(header: bytes, suffix: str) -> str:
    """Identify common formats using magic bytes where practical."""
    if header.startswith((b"PK\x03\x04", b"PK\x05\x06")):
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


def inspect_pe(data: bytes) -> dict[str, Any]:
    """Parse bounded DOS, PE, COFF, optional, and section headers without loading the image."""
    result: dict[str, Any] = {"valid_header": False, "warnings": []}
    if len(data) < 64 or data[:2] != b"MZ":
        result["warnings"].append("Invalid or truncated DOS header.")
        return result

    pe_offset = int.from_bytes(data[0x3C:0x40], "little")
    if pe_offset < 64 or pe_offset + 24 > len(data):
        result["warnings"].append("PE header offset is outside the bounded metadata buffer.")
        return result
    if data[pe_offset:pe_offset + 4] != b"PE\x00\x00":
        result["warnings"].append("PE signature was not found at the declared offset.")
        return result

    coff = pe_offset + 4
    machine = int.from_bytes(data[coff:coff + 2], "little")
    section_count = int.from_bytes(data[coff + 2:coff + 4], "little")
    timestamp = int.from_bytes(data[coff + 4:coff + 8], "little")
    optional_size = int.from_bytes(data[coff + 16:coff + 18], "little")
    characteristics = int.from_bytes(data[coff + 18:coff + 20], "little")
    optional = coff + 20
    if optional_size < 70 or optional + optional_size > len(data):
        result["warnings"].append("PE optional header is truncated or outside the bounded metadata buffer.")
        return result

    magic = int.from_bytes(data[optional:optional + 2], "little")
    if magic not in {0x10B, 0x20B}:
        result["warnings"].append("Unsupported PE optional-header magic.")
        return result
    subsystem = int.from_bytes(data[optional + 68:optional + 70], "little")
    directory_count_offset = 108 if magic == 0x20B else 92
    directory_table_offset = 112 if magic == 0x20B else 96
    directory_names = (
        "export", "import", "resource", "exception", "security", "base_relocation",
        "debug", "architecture", "global_ptr", "tls", "load_config", "bound_import",
        "iat", "delay_import", "clr", "reserved",
    )
    data_directories = []
    if optional_size >= directory_count_offset + 4:
        declared_directory_count = int.from_bytes(
            data[optional + directory_count_offset:optional + directory_count_offset + 4],
            "little",
        )
        available_directory_count = max(
            0, (optional_size - directory_table_offset) // 8
        )
        if declared_directory_count > available_directory_count:
            result["warnings"].append(
                "PE data-directory count exceeds entries available in the optional header."
            )
        for index in range(min(declared_directory_count, len(directory_names), available_directory_count)):
            entry = optional + directory_table_offset + index * 8
            address = int.from_bytes(data[entry:entry + 4], "little")
            size = int.from_bytes(data[entry + 4:entry + 8], "little")
            if address or size:
                data_directories.append({
                    "name": directory_names[index],
                    "address": address,
                    "size": size,
                    "address_type": "file_offset" if index == 4 else "rva",
                })
    section_table = optional + optional_size
    section_bytes = section_count * 40
    if section_count > 96 or section_table + section_bytes > len(data):
        result["warnings"].append("PE section table exceeds the bounded metadata buffer or section-count limit.")
        return result

    section_names = []
    sections = []
    section_flag_names = (
        (0x00000020, "contains_code"),
        (0x00000040, "contains_initialized_data"),
        (0x00000080, "contains_uninitialized_data"),
        (0x02000000, "discardable"),
        (0x20000000, "executable"),
        (0x40000000, "readable"),
        (0x80000000, "writable"),
    )
    for index in range(section_count):
        start = section_table + index * 40
        name = data[start:start + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        characteristics_value = int.from_bytes(data[start + 36:start + 40], "little")
        section_names.append(name)
        sections.append({
            "name": name,
            "virtual_size": int.from_bytes(data[start + 8:start + 12], "little"),
            "virtual_address": int.from_bytes(data[start + 12:start + 16], "little"),
            "raw_size": int.from_bytes(data[start + 16:start + 20], "little"),
            "raw_pointer": int.from_bytes(data[start + 20:start + 24], "little"),
            "characteristics": characteristics_value,
            "flags": [
                flag_name for flag_value, flag_name in section_flag_names
                if characteristics_value & flag_value
            ],
        })

    def rva_to_offset(rva: int, length: int = 1) -> int | None:
        if rva < 0 or length < 0:
            return None
        for section_info in sections:
            delta = rva - section_info['virtual_address']
            if 0 <= delta and delta + length <= section_info['raw_size']:
                offset = section_info['raw_pointer'] + delta
                if offset + length <= len(data):
                    return offset
        return None

    def read_ascii_z(offset: int, limit: int = 256) -> str | None:
        if offset < 0 or offset >= len(data):
            return None
        end = min(len(data), offset + limit)
        terminator = data.find(bytes([0]), offset, end)
        if terminator < 0:
            return None
        return data[offset:terminator].decode('ascii', errors='replace')

    imports = []
    import_directory = next((entry for entry in data_directories if entry['name'] == 'import'), None)
    if import_directory:
        directory_start = import_directory['address']
        directory_size = import_directory['size']
        if directory_size % 20:
            result['warnings'].append('PE import directory size is not a whole number of descriptors.')
        directory_offset = rva_to_offset(directory_start, 20)
        if directory_offset is None:
            result['warnings'].append('PE import directory is not backed by bounded section data.')
        else:
            thunk_width = 8 if magic == 0x20B else 4
            ordinal_mask = 1 << (thunk_width * 8 - 1)
            descriptor_terminated = False
            descriptor_truncated = False
            for descriptor_index in range(min(directory_size // 20, 128)):
                descriptor_offset = rva_to_offset(directory_start + descriptor_index * 20, 20)
                if descriptor_offset is None:
                    result['warnings'].append('PE import descriptor table is truncated.')
                    descriptor_truncated = True
                    break
                original_thunk = int.from_bytes(data[descriptor_offset:descriptor_offset + 4], 'little')
                name_rva = int.from_bytes(data[descriptor_offset + 12:descriptor_offset + 16], 'little')
                first_thunk = int.from_bytes(data[descriptor_offset + 16:descriptor_offset + 20], 'little')
                if not (original_thunk or name_rva or first_thunk):
                    descriptor_terminated = True
                    break
                name_offset = rva_to_offset(name_rva)
                dll_name = read_ascii_z(name_offset) if name_offset is not None else None
                if dll_name is None:
                    result['warnings'].append('PE import DLL name is invalid or truncated.')
                    continue
                lookup_rva = original_thunk or first_thunk
                symbols = []
                if rva_to_offset(lookup_rva, thunk_width) is None:
                    result['warnings'].append('PE import lookup table is outside bounded section data.')
                else:
                    for thunk_index in range(256):
                        thunk_offset = rva_to_offset(lookup_rva + thunk_index * thunk_width, thunk_width)
                        if thunk_offset is None:
                            result['warnings'].append('PE import lookup table is truncated.')
                            break
                        value = int.from_bytes(data[thunk_offset:thunk_offset + thunk_width], 'little')
                        if value == 0:
                            break
                        if value & ordinal_mask:
                            symbols.append({'ordinal': value & 0xFFFF})
                            continue
                        name_entry = rva_to_offset(value, 3)
                        symbol_name = read_ascii_z(name_entry + 2) if name_entry is not None else None
                        if symbol_name is None:
                            result['warnings'].append('PE imported symbol name is invalid or truncated.')
                            break
                        symbols.append({'name': symbol_name})
                    else:
                        result['warnings'].append('PE import symbol limit reached.')
                imports.append({'dll': dll_name, 'symbols': symbols})
            if directory_size // 20 > 128:
                result['warnings'].append('PE import descriptor limit reached.')
            elif directory_size and not descriptor_terminated and not descriptor_truncated:
                result['warnings'].append('PE import descriptor table has no null terminator within its declared size.')
    machine_names = {
        0x014C: "x86",
        0x8664: "x86-64",
        0x01C0: "ARM",
        0x01C4: "ARMv7",
        0xAA64: "ARM64",
    }
    result.update({
        "valid_header": True,
        "machine": machine,
        "machine_name": machine_names.get(machine, "unknown"),
        "timestamp": timestamp,
        "characteristics": characteristics,
        "optional_header_magic": magic,
        "pe32_plus": magic == 0x20B,
        "subsystem": subsystem,
        "section_count": section_count,
        "section_names": section_names,
        "sections": sections,
        "data_directories": data_directories,
        "imports": imports,
    })
    return result


def inspect_java_class(data: bytes) -> dict[str, Any]:
    """Parse bounded Java class-file structure without loading or executing bytecode."""
    result: dict[str, Any] = {"valid_header": False, "warnings": []}
    if len(data) < 10 or data[:4] != b"\xca\xfe\xba\xbe":
        result["warnings"].append("Invalid or truncated Java class-file header.")
        return result

    minor_version = int.from_bytes(data[4:6], "big")
    major_version = int.from_bytes(data[6:8], "big")
    constant_pool_count = int.from_bytes(data[8:10], "big")
    if constant_pool_count < 1 or constant_pool_count > 65535:
        result["warnings"].append("Invalid Java constant-pool count.")
        return result

    offset = 10
    pool: list[tuple[int, Any] | None] = [None] * constant_pool_count
    try:
        index = 1
        while index < constant_pool_count:
            tag = data[offset]
            offset += 1
            if tag == 1:
                length = int.from_bytes(data[offset:offset + 2], "big")
                offset += 2
                value = data[offset:offset + length].decode("utf-8", errors="replace")
                offset += length
                pool[index] = (tag, value)
            elif tag in {3, 4}:
                offset += 4
                pool[index] = (tag, None)
            elif tag in {5, 6}:
                if index + 1 >= constant_pool_count:
                    raise ValueError("long or double constant is missing its reserved constant-pool slot")
                offset += 8
                pool[index] = (tag, None)
                index += 1
            elif tag in {7, 8, 16, 19, 20}:
                value = int.from_bytes(data[offset:offset + 2], "big")
                offset += 2
                pool[index] = (tag, value)
            elif tag in {9, 10, 11, 12, 17, 18}:
                offset += 4
                pool[index] = (tag, None)
            elif tag == 15:
                offset += 3
                pool[index] = (tag, None)
            else:
                result["warnings"].append(f"Unsupported Java constant-pool tag: {tag}.")
                return result
            if offset > len(data):
                raise ValueError("truncated constant pool")
            index += 1

        if offset + 8 > len(data):
            raise ValueError("truncated class declaration")
        access_flags = int.from_bytes(data[offset:offset + 2], "big")
        this_index = int.from_bytes(data[offset + 2:offset + 4], "big")
        super_index = int.from_bytes(data[offset + 4:offset + 6], "big")
        offset += 6
        interfaces_count = int.from_bytes(data[offset:offset + 2], "big")
        offset += 2 + interfaces_count * 2
        if offset + 2 > len(data):
            raise ValueError("truncated fields count")
        fields_count = int.from_bytes(data[offset:offset + 2], "big")
        offset += 2

        def class_name(class_index: int) -> str | None:
            if class_index == 0 or class_index >= len(pool):
                return None
            entry = pool[class_index]
            if entry is None or entry[0] != 7:
                return None
            name_index = entry[1]
            if name_index >= len(pool):
                return None
            name_entry = pool[name_index]
            return name_entry[1] if name_entry and name_entry[0] == 1 else None

        result.update({
            "valid_header": True,
            "minor_version": minor_version,
            "major_version": major_version,
            "access_flags": access_flags,
            "class_name": class_name(this_index),
            "super_class": class_name(super_index),
            "interfaces_count": interfaces_count,
            "fields_count": fields_count,
        })
        return result
    except (IndexError, ValueError, UnicodeError):
        result["warnings"].append("Truncated or malformed Java class-file structure.")
        return result


def _is_unsafe_archive_path(name: str) -> bool:
    """Return whether a normalized ZIP member name is absolute or traverses upward."""
    normalized = name.replace("\\", "/")
    parts = normalized.split("/")
    return (
        normalized.startswith("/")
        or bool(_WINDOWS_DRIVE_PATH.match(normalized))
        or any(":" in part for part in parts)
        or any(
            _WINDOWS_RESERVED_NAME.fullmatch(part.split(".", 1)[0].rstrip(" ."))
            for part in parts
        )
        or any(part.endswith((" ", ".")) for part in parts if part)
        or any(part == ".." for part in parts)
    )


def inspect_zip(source: Path | Any) -> dict[str, Any]:
    """Inspect ZIP central-directory metadata without extracting members.

    ``source`` may be a path or an already-open, seekable binary file handle.
    The caller retains ownership of a supplied file handle.
    """
    result: dict[str, Any] = {
        "is_zip": False,
        "entries": 0,
        "suspicious_paths": [],
        "duplicate_paths": [],
        "symlink_entries": [],
        "encrypted_members": [],
        "high_compression_ratio_members": [],
        "resource_limit_exceeded": False,
        "warnings": [],
        "jar": {
            "is_jar": False,
            "manifest_present": False,
            "manifest_attributes": {},
            "class_count": 0,
            "class_paths": [],
            "class_inventory_truncated": False,
        },
    }
    try:
        if hasattr(source, "read") and hasattr(source, "seek"):
            source.seek(0)
            archive_context = zipfile.ZipFile(source)
        else:
            archive_context = zipfile.ZipFile(source)
        with archive_context as archive:
            result["is_zip"] = True
            infos = archive.infolist()
            manifest_info = next(
                (
                    info for info in infos
                    if info.filename.replace("\\", "/").casefold() == "meta-inf/manifest.mf"
                ),
                None,
            )
            if manifest_info is not None:
                result["jar"]["manifest_present"] = True
                class_infos = [
                    info for info in infos
                    if not info.is_dir()
                    and info.filename.replace("\\", "/").casefold().endswith(".class")
                ]
                result["jar"]["class_count"] = len(class_infos)
                result["jar"]["class_paths"] = [
                    info.filename.replace("\\", "/")[:240]
                    for info in class_infos[:50]
                ]
                result["jar"]["class_inventory_truncated"] = len(class_infos) > 50
                if manifest_info.file_size <= 64 * 1024 and not (manifest_info.flag_bits & 0x1):
                    try:
                        with archive.open(manifest_info) as manifest_handle:
                            manifest_bytes = manifest_handle.read(64 * 1024 + 1)
                        if len(manifest_bytes) <= 64 * 1024:
                            manifest_text = manifest_bytes.decode("utf-8", errors="replace")
                            unfolded: list[str] = []
                            for line in manifest_text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
                                if line.startswith(" ") and unfolded:
                                    unfolded[-1] += line[1:]
                                else:
                                    unfolded.append(line)
                            attributes: dict[str, str] = {}
                            for line in unfolded:
                                if not line:
                                    break
                                key, separator, value = line.partition(":")
                                if separator and key.strip():
                                    attributes[key.strip()] = value.lstrip(" ")
                            result["jar"]["manifest_attributes"] = attributes
                            result["jar"]["is_jar"] = True
                        else:
                            result["warnings"].append(
                                "JAR manifest exceeds the bounded metadata read limit."
                            )
                    except (OSError, RuntimeError, zipfile.BadZipFile, EOFError):
                        result["warnings"].append("Could not read JAR manifest metadata.")
                else:
                    result["warnings"].append(
                        "JAR manifest exceeds the bounded metadata read limit (64 KiB) or is encrypted."
                    )
            result["entries"] = len(infos)
            if len(infos) > MAX_ARCHIVE_ENTRIES:
                result["resource_limit_exceeded"] = True
                result["warnings"].append("Archive contains too many entries; inspection was limited.")
                infos = infos[:MAX_ARCHIVE_ENTRIES]

            total_size = 0
            seen_paths: set[str] = set()
            for info in infos:
                name = info.filename.replace("\\", "/")
                collision_key = "/".join(
                    part.rstrip(" .").casefold() for part in name.split("/")
                )
                if collision_key in seen_paths:
                    result["duplicate_paths"].append(name[:240])
                else:
                    seen_paths.add(collision_key)
                if _is_unsafe_archive_path(name):
                    result["suspicious_paths"].append(name[:240])
                unix_mode = info.external_attr >> 16
                if info.create_system == 3 and stat.S_ISLNK(unix_mode):
                    result["symlink_entries"].append(name[:240])
                if info.flag_bits & 0x1:
                    result["encrypted_members"].append(name[:240])
                if info.file_size >= 10 * 1024 * 1024 and info.file_size / max(info.compress_size, 1) >= 1000:
                    result["high_compression_ratio_members"].append(name[:240])

                if info.file_size > MAX_MEMBER_UNCOMPRESSED:
                    result["resource_limit_exceeded"] = True
                total_size += info.file_size

            if total_size > MAX_TOTAL_UNCOMPRESSED:
                result["resource_limit_exceeded"] = True
            if result["encrypted_members"]:
                result["warnings"].append(
                    "Archive contains encrypted members; their contents cannot be inspected without a password."
                )
            if result["resource_limit_exceeded"]:
                result["warnings"].append(
                    "Archive metadata exceeds configured resource limits; contents were not extracted."
                )
    except (zipfile.BadZipFile, OSError, RuntimeError, EOFError, ValueError, OverflowError) as exc:
        result["warnings"].append(f"Could not inspect ZIP structure: {type(exc).__name__}")
    return result


def scan_file(file_path: str | os.PathLike[str]) -> dict[str, Any]:
    """Return factual metadata for one stable file snapshot; no content is executed."""
    path = Path(file_path).expanduser()
    if path.is_symlink():
        raise ValueError(f"Not a regular file: {path}")
    if not path.exists():
        raise FileNotFoundError(path)
    if not path.is_file():
        raise ValueError(f"Not a regular file: {path}")

    def identity(info: os.stat_result) -> tuple[int, int, int, int, int, int]:
        return (
            info.st_dev, info.st_ino, info.st_mode, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns,
        )

    with path.open("rb") as handle:
        initial_stat = os.fstat(handle.fileno())
        if not stat.S_ISREG(initial_stat.st_mode):
            raise ValueError(f"Not a regular file: {path}")
        initial_identity = identity(initial_stat)

        def assert_unchanged() -> None:
            try:
                current_handle_stat = os.fstat(handle.fileno())
                current_path_stat = os.stat(path, follow_symlinks=False)
            except OSError as exc:
                raise OSError(f"File changed while it was being scanned: {path}") from exc
            if (
                identity(current_handle_stat) != initial_identity
                or identity(current_path_stat) != initial_identity
                or not stat.S_ISREG(current_path_stat.st_mode)
            ):
                raise OSError(f"File changed while it was being scanned: {path}")

        header = handle.read(16)
        handle.seek(0)
        digest = _sha256_handle(handle)
        assert_unchanged()

        report: dict[str, Any] = {
            "report_version": REPORT_SCHEMA_VERSION,
            "path": str(path.resolve()),
            "name": path.name,
            "size_bytes": initial_stat.st_size,
            "sha256": digest,
            "format": identify_format(header, path.suffix),
            "verdict": "INCONCLUSIVE",
            "findings": [],
            "notes": [
                "Initial RATScan milestone: metadata and format identification only.",
                "No malware signatures or behavioral analysis have been run.",
                "A lack of findings is not evidence that this file is safe.",
            ],
        }

        if report["format"] == "Windows PE/DOS executable":
            handle.seek(0)
            report["pe"] = inspect_pe(handle.read(1024 * 1024 + 1))
            assert_unchanged()

        if report["format"] == "Java class file":
            handle.seek(0)
            report["java_class"] = inspect_java_class(handle.read(1024 * 1024 + 1))
            assert_unchanged()

        if report["format"] == "ZIP archive (possibly JAR)":
            handle.seek(0)
            archive_result = inspect_zip(handle)
            assert_unchanged()
            report["archive"] = archive_result
            if archive_result["suspicious_paths"]:
                report["findings"].append({
                    "id": "ARCHIVE_PATH_TRAVERSAL",
                    "severity": "HIGH",
                    "description": "Archive contains member paths with absolute or parent-directory traversal components.",
                    "evidence": archive_result["suspicious_paths"][:20],
                })
                report["verdict"] = "SUSPICIOUS"
            if archive_result["duplicate_paths"]:
                report["findings"].append({
                    "id": "ARCHIVE_DUPLICATE_PATH",
                    "severity": "MEDIUM",
                    "description": "Archive contains duplicate member paths after separator normalization.",
                    "evidence": archive_result["duplicate_paths"][:20],
                })
                report["verdict"] = "SUSPICIOUS"
            if archive_result["symlink_entries"]:
                report["findings"].append({
                    "id": "ARCHIVE_SYMLINK_ENTRY",
                    "severity": "MEDIUM",
                    "description": "Archive contains symbolic-link entries that may be handled differently by extractors.",
                    "evidence": archive_result["symlink_entries"][:20],
                })
                report["verdict"] = "SUSPICIOUS"
            if archive_result["high_compression_ratio_members"]:
                report["findings"].append({
                    "id": "ARCHIVE_HIGH_COMPRESSION_RATIO",
                    "severity": "MEDIUM",
                    "description": "Archive contains members with an unusually high declared compression ratio.",
                    "evidence": archive_result["high_compression_ratio_members"][:20],
                })
                report["verdict"] = "SUSPICIOUS"
            if archive_result["resource_limit_exceeded"]:
                report["findings"].append({
                    "id": "ARCHIVE_RESOURCE_LIMIT",
                    "severity": "MEDIUM",
                    "description": "Archive metadata exceeds configured inspection limits.",
                    "evidence": archive_result["warnings"],
                })
                if report["verdict"] == "INCONCLUSIVE":
                    report["verdict"] = "SUSPICIOUS"

        assert_unchanged()
        return report


def scan_directory(
    directory: str | os.PathLike[str],
    recursive: bool = False,
    exclude_patterns: list[str] | None = None,
    max_files: int | None = None,
) -> list[dict[str, Any]]:
    """Scan regular files in a directory without following symbolic links."""
    if max_files is None:
        max_files = MAX_DIRECTORY_FILES
    if (
        not isinstance(max_files, int)
        or isinstance(max_files, bool)
        or not 1 <= max_files <= MAX_DIRECTORY_FILES
    ):
        raise ValueError(f"max_files must be between 1 and {MAX_DIRECTORY_FILES}")
    root = Path(directory).expanduser()
    if root.is_symlink():
        raise ValueError(f"Not a regular directory: {root}")
    if not root.exists():
        raise FileNotFoundError(root)
    if not root.is_dir():
        raise ValueError(f"Not a directory: {root}")

    patterns = exclude_patterns or []
    if any(not isinstance(pattern, str) or not pattern.strip() for pattern in patterns):
        raise ValueError("exclude patterns must be non-empty strings")

    files: list[Path] = []

    def add_regular_file(candidate: Path) -> None:
        if candidate.is_symlink() or not candidate.is_file():
            return
        relative = candidate.relative_to(root).as_posix()
        if any(
            fnmatch.fnmatchcase(relative, pattern) or fnmatch.fnmatchcase(candidate.name, pattern)
            for pattern in patterns
        ):
            return
        files.append(candidate)
        if len(files) > max_files:
            raise ValueError(
                f"Directory contains more than the configured limit of {max_files} files"
            )

    if recursive:
        for current, directories, filenames in os.walk(root, followlinks=False):
            current_path = Path(current)
            directories[:] = sorted(
                name for name in directories if not (current_path / name).is_symlink()
            )
            for name in filenames:
                add_regular_file(current_path / name)
    else:
        for candidate in root.iterdir():
            add_regular_file(candidate)

    files.sort(key=lambda candidate: (candidate.as_posix().casefold(), candidate.as_posix()))

    return [scan_file(file_path) for file_path in files]
