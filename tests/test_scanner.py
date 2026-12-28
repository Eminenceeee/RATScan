from __future__ import annotations

import json
import os
import zipfile

import pytest

from ratscan.cli import main
from ratscan.scanner import identify_format, scan_directory, scan_file


def test_identifies_pe_header() -> None:
    assert identify_format(b"MZ" + b"\x00" * 14, ".bin") == "Windows PE/DOS executable"


@pytest.mark.parametrize(
    ("header", "suffix", "expected"),
    [
        (b"PK\x03\x04" + b"\x00" * 12, ".bin", "ZIP archive (possibly JAR)"),
        (b"PK\x05\x06" + b"\x00" * 14, ".bin", "ZIP archive (possibly JAR)"),
        (b"\x7fELF" + b"\x00" * 12, ".bin", "ELF executable"),
        (b"\xca\xfe\xba\xbe" + b"\x00" * 12, ".bin", "Java class file"),
        (b"\x1f\x8b" + b"\x00" * 14, ".bin", "GZIP compressed data"),
    ],
)
def test_identifies_binary_magic_headers(header: bytes, suffix: str, expected: str) -> None:
    assert identify_format(header, suffix) == expected


def test_scans_regular_file(tmp_path) -> None:
    sample = tmp_path / "hello.txt"
    sample.write_text("hello RATScan", encoding="utf-8")

    report = scan_file(sample)

    assert report["size_bytes"] == len("hello RATScan")
    assert report["sha256"] == "dbec53eb07d3decfe30164365e4fd04c98a1957a2429054bc6f84dd9b2e28ac6"
    assert report["verdict"] == "INCONCLUSIVE"


def test_sha256_file_matches_empty_file_digest(tmp_path) -> None:
    import hashlib

    from ratscan.scanner import sha256_file

    sample = tmp_path / "empty.bin"
    sample.write_bytes(b"")

    assert sha256_file(sample) == hashlib.sha256(b"").hexdigest()


def test_sha256_file_supports_small_streaming_chunks(tmp_path) -> None:
    import hashlib

    from ratscan.scanner import sha256_file

    sample = tmp_path / "chunked.bin"
    payload = b"ratscan-streaming-test" * 100
    sample.write_bytes(payload)

    assert sha256_file(sample, chunk_size=7) == hashlib.sha256(payload).hexdigest()


@pytest.mark.parametrize("chunk_size", [0, -1, True, 1.5])
def test_sha256_file_rejects_invalid_chunk_sizes(tmp_path, chunk_size) -> None:
    from ratscan.scanner import sha256_file

    sample = tmp_path / "chunked.bin"
    sample.write_bytes(b"data")

    with pytest.raises(ValueError, match="positive integer"):
        sha256_file(sample, chunk_size=chunk_size)


def test_report_contains_stable_top_level_fields(tmp_path) -> None:
    sample = tmp_path / "report-check.txt"
    sample.write_text("report", encoding="utf-8")

    report = scan_file(sample)

    assert report["report_version"] == "1.0"
    assert {
        "report_version",
        "path",
        "name",
        "size_bytes",
        "sha256",
        "format",
        "verdict",
        "findings",
        "notes",
    }.issubset(report)
    assert isinstance(report["findings"], list)
    assert isinstance(report["notes"], list)


@pytest.mark.parametrize(
    "member_name",
    ["../outside.txt", r"folder\..\outside.txt", "/outside.txt", "C:/outside.txt", r"\\server\share\outside.txt", "folder/payload.txt:stream", "file.txt:Zone.Identifier", "CON", "folder/NUL.txt", "COM1.log", "trailing-dot.", "trailing-space ", "folder /payload.txt", "CON .txt", "folder/NUL .log", "CONIN$", "CONOUT$.txt", "COM¹.log", "LPT³"],
)
def test_flags_unsafe_archive_member_paths(tmp_path, member_name: str) -> None:
    sample = tmp_path / "sample.jar"
    with zipfile.ZipFile(sample, "w") as archive:
        archive.writestr(member_name, "not extracted")

    report = scan_file(sample)

    assert report["verdict"] == "SUSPICIOUS"
    assert report["findings"][0]["id"] == "ARCHIVE_PATH_TRAVERSAL"


def test_malformed_zip_returns_warning_instead_of_crashing(tmp_path) -> None:
    sample = tmp_path / "malformed.jar"
    sample.write_bytes(b"PK\x03\x04" + b"\x00" * 4)

    report = scan_file(sample)

    assert report["verdict"] == "INCONCLUSIVE"
    assert report["archive"]["is_zip"] is False
    assert report["archive"]["warnings"]


def test_archive_entry_limit_is_enforced(tmp_path, monkeypatch) -> None:
    from ratscan import scanner

    sample = tmp_path / "many-entries.jar"
    with zipfile.ZipFile(sample, "w") as archive:
        archive.writestr("one.txt", "1")
        archive.writestr("two.txt", "2")

    monkeypatch.setattr(scanner, "MAX_ARCHIVE_ENTRIES", 1)
    report = scan_file(sample)

    assert report["archive"]["entries"] == 2
    assert report["archive"]["resource_limit_exceeded"] is True
    assert "too many entries" in report["archive"]["warnings"][0].lower()
    assert report["verdict"] == "SUSPICIOUS"


def test_member_uncompressed_size_limit_is_enforced(tmp_path, monkeypatch) -> None:
    from ratscan import scanner

    sample = tmp_path / "large-member.jar"
    with zipfile.ZipFile(sample, "w") as archive:
        archive.writestr("large.txt", "0123456789")

    monkeypatch.setattr(scanner, "MAX_MEMBER_UNCOMPRESSED", 5)
    report = scan_file(sample)

    assert report["archive"]["resource_limit_exceeded"] is True
    assert report["verdict"] == "SUSPICIOUS"


def test_total_uncompressed_size_limit_is_enforced(tmp_path, monkeypatch) -> None:
    from ratscan import scanner

    sample = tmp_path / "large-total.jar"
    with zipfile.ZipFile(sample, "w") as archive:
        archive.writestr("one.txt", "1234")
        archive.writestr("two.txt", "5678")

    monkeypatch.setattr(scanner, "MAX_TOTAL_UNCOMPRESSED", 7)
    report = scan_file(sample)

    assert report["archive"]["resource_limit_exceeded"] is True
    assert report["verdict"] == "SUSPICIOUS"


def test_missing_file_is_reported(tmp_path) -> None:
    with pytest.raises(FileNotFoundError):
        scan_file(tmp_path / "missing.jar")


def test_directory_is_rejected(tmp_path) -> None:
    with pytest.raises(ValueError, match="Not a regular file"):
        scan_file(tmp_path)


def test_cli_writes_json_report(tmp_path, monkeypatch, capsys) -> None:
    sample = tmp_path / "sample.txt"
    sample.write_text("hello", encoding="utf-8")
    output = tmp_path / "report.json"
    monkeypatch.setattr("sys.argv", ["ratscan", "scan", str(sample), "--output", str(output)])

    assert main() == 0
    assert json.loads(output.read_text(encoding="utf-8"))["name"] == "sample.txt"
    assert output.read_bytes().endswith(b"\n")
    assert '"verdict": "INCONCLUSIVE"' in capsys.readouterr().out


def test_cli_can_fail_on_suspicious_archive(tmp_path, monkeypatch, capsys) -> None:
    sample = tmp_path / "unsafe.jar"
    with zipfile.ZipFile(sample, "w") as archive:
        archive.writestr("../outside.txt", "not extracted")

    monkeypatch.setattr(
        "sys.argv",
        ["ratscan", "scan", str(sample), "--fail-on-suspicious"],
    )

    assert main() == 1
    assert '"verdict": "SUSPICIOUS"' in capsys.readouterr().out


def test_cli_version_flag_prints_package_version(monkeypatch, capsys) -> None:
    monkeypatch.setattr("sys.argv", ["ratscan", "--version"])

    with pytest.raises(SystemExit) as exc_info:
        main()

    assert exc_info.value.code == 0
    assert capsys.readouterr().out.strip() == "ratscan 0.1.0"


def test_cli_default_exit_status_remains_zero_for_inconclusive(tmp_path, monkeypatch) -> None:
    sample = tmp_path / "unknown.txt"
    sample.write_text("unknown", encoding="utf-8")
    monkeypatch.setattr("sys.argv", ["ratscan", "scan", str(sample)])

    assert main() == 0


def test_cli_returns_error_for_unwritable_output(tmp_path, monkeypatch, capsys) -> None:
    sample = tmp_path / "sample.txt"
    sample.write_text("hello", encoding="utf-8")
    output = tmp_path / "missing-directory" / "report.json"
    monkeypatch.setattr("sys.argv", ["ratscan", "scan", str(sample), "--output", str(output)])

    assert main() == 2
    assert "could not write report" in capsys.readouterr().err


def test_flags_duplicate_archive_paths_after_separator_normalization(tmp_path) -> None:
    sample = tmp_path / "duplicate-paths.jar"
    with zipfile.ZipFile(sample, "w") as archive:
        archive.writestr(r"folder\payload.txt", "first")
        archive.writestr("folder/payload.txt", "second")

    report = scan_file(sample)

    assert report["verdict"] == "SUSPICIOUS"
    finding = next(item for item in report["findings"] if item["id"] == "ARCHIVE_DUPLICATE_PATH")
    assert finding["evidence"] == ["folder/payload.txt"]
    assert report["archive"]["duplicate_paths"] == ["folder/payload.txt"]


def test_flags_case_insensitive_archive_path_collisions(tmp_path) -> None:
    sample = tmp_path / "case-collision.jar"
    with zipfile.ZipFile(sample, "w") as archive:
        archive.writestr("Config/Settings.json", "first")
        archive.writestr("config/settings.JSON", "second")

    report = scan_file(sample)

    assert report["verdict"] == "SUSPICIOUS"
    assert report["archive"]["duplicate_paths"] == ["config/settings.JSON"]
    finding = next(item for item in report["findings"] if item["id"] == "ARCHIVE_DUPLICATE_PATH")
    assert finding["evidence"] == ["config/settings.JSON"]


def test_flags_archive_paths_that_only_differ_by_windows_trailing_dots(tmp_path) -> None:
    sample = tmp_path / "trailing-dot-collision.jar"
    with zipfile.ZipFile(sample, "w") as archive:
        archive.writestr("payload/data.txt", "first")
        archive.writestr("payload/data.txt.", "second")

    report = scan_file(sample)

    assert report["verdict"] == "SUSPICIOUS"
    assert report["archive"]["duplicate_paths"] == ["payload/data.txt."]


def test_flags_symbolic_link_archive_entries(tmp_path) -> None:
    import stat

    sample = tmp_path / "symlink-entry.jar"
    link = zipfile.ZipInfo("linked-file")
    link.create_system = 3
    link.external_attr = (stat.S_IFLNK | 0o777) << 16
    with zipfile.ZipFile(sample, "w") as archive:
        archive.writestr(link, "target.txt")

    report = scan_file(sample)

    assert report["verdict"] == "SUSPICIOUS"
    finding = next(item for item in report["findings"] if item["id"] == "ARCHIVE_SYMLINK_ENTRY")
    assert finding["evidence"] == ["linked-file"]
    assert report["archive"]["symlink_entries"] == ["linked-file"]


def test_reports_encrypted_archive_members_as_a_limitation(tmp_path, monkeypatch) -> None:
    sample = tmp_path / "encrypted-member.jar"
    with zipfile.ZipFile(sample, "w") as archive:
        archive.writestr("protected.txt", "placeholder")

    original_infolist = zipfile.ZipFile.infolist

    def encrypted_infolist(archive):
        infos = original_infolist(archive)
        infos[0].flag_bits |= 0x1
        return infos

    monkeypatch.setattr(zipfile.ZipFile, "infolist", encrypted_infolist)
    report = scan_file(sample)

    assert report["verdict"] == "INCONCLUSIVE"
    assert report["archive"]["encrypted_members"] == ["protected.txt"]
    assert any("encrypted members" in warning for warning in report["archive"]["warnings"])


def test_scan_directory_scans_only_top_level_files_by_default(tmp_path) -> None:
    (tmp_path / "one.txt").write_text("one", encoding="utf-8")
    nested = tmp_path / "nested"
    nested.mkdir()
    (nested / "two.txt").write_text("two", encoding="utf-8")

    reports = scan_directory(tmp_path)

    assert [report["name"] for report in reports] == ["one.txt"]


def test_scan_directory_can_scan_recursively_in_stable_order(tmp_path) -> None:
    nested = tmp_path / "nested"
    nested.mkdir()
    (nested / "b.txt").write_text("b", encoding="utf-8")
    (tmp_path / "a.txt").write_text("a", encoding="utf-8")

    reports = scan_directory(tmp_path, recursive=True)

    assert [report["name"] for report in reports] == ["a.txt", "b.txt"]


def test_scan_directory_enforces_file_count_limit(tmp_path, monkeypatch) -> None:
    from ratscan import scanner

    (tmp_path / "one.txt").write_text("one", encoding="utf-8")
    (tmp_path / "two.txt").write_text("two", encoding="utf-8")
    monkeypatch.setattr(scanner, "MAX_DIRECTORY_FILES", 1)
    monkeypatch.setattr(
        scanner,
        "scan_file",
        lambda _path: pytest.fail("files must not be scanned after the directory limit is exceeded"),
    )

    with pytest.raises(ValueError, match="configured limit"):
        scan_directory(tmp_path)


def test_scan_directory_rejects_missing_and_non_directory_paths(tmp_path) -> None:
    with pytest.raises(FileNotFoundError):
        scan_directory(tmp_path / "missing")
    sample = tmp_path / "file.txt"
    sample.write_text("content", encoding="utf-8")
    with pytest.raises(ValueError, match="Not a directory"):
        scan_directory(sample)


def test_cli_scans_directory_and_emits_report_array(tmp_path, monkeypatch, capsys) -> None:
    nested = tmp_path / "mods"
    nested.mkdir()
    (nested / "example.jar").write_bytes(b"not a real archive")
    monkeypatch.setattr("sys.argv", ["ratscan", "scan", str(tmp_path), "--recursive"])

    assert main() == 0
    reports = json.loads(capsys.readouterr().out)
    assert isinstance(reports, list)
    assert [report["name"] for report in reports] == ["example.jar"]


def test_scan_directory_does_not_follow_file_symlinks(tmp_path) -> None:
    original = tmp_path / "original.txt"
    original.write_text("content", encoding="utf-8")
    linked = tmp_path / "linked.txt"
    try:
        linked.symlink_to(original)
    except OSError:
        pytest.skip("symbolic links are unavailable on this platform")

    reports = scan_directory(tmp_path)

    assert [report["name"] for report in reports] == ["original.txt"]


def test_scan_directory_rejects_symlink_root(tmp_path) -> None:
    real_directory = tmp_path / "real"
    real_directory.mkdir()
    linked_directory = tmp_path / "linked"
    try:
        linked_directory.symlink_to(real_directory, target_is_directory=True)
    except OSError:
        pytest.skip("directory symbolic links are unavailable on this platform")

    with pytest.raises(ValueError, match="Not a regular directory"):
        scan_directory(linked_directory)


def test_scan_directory_does_not_recurse_into_symlinked_directories(tmp_path) -> None:
    real_directory = tmp_path.parent / f"{tmp_path.name}-outside"
    real_directory.mkdir()
    (real_directory / "secret.txt").write_text("content", encoding="utf-8")
    linked_directory = tmp_path / "linked"
    try:
        linked_directory.symlink_to(real_directory, target_is_directory=True)
    except OSError:
        pytest.skip("directory symbolic links are unavailable on this platform")

    reports = scan_directory(tmp_path, recursive=True)

    assert reports == []


def test_normal_archive_paths_remain_inconclusive(tmp_path) -> None:
    sample = tmp_path / "normal.jar"
    with zipfile.ZipFile(sample, "w") as archive:
        archive.writestr("assets/textures/stone.png", b"image-placeholder")
        archive.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0")

    report = scan_file(sample)

    assert report["verdict"] == "INCONCLUSIVE"
    assert report["findings"] == []
    assert report["archive"]["suspicious_paths"] == []
    assert report["archive"]["duplicate_paths"] == []
    assert report["archive"]["symlink_entries"] == []


def test_scan_directory_breaks_casefold_sort_ties_deterministically(tmp_path) -> None:
    (tmp_path / "a.txt").write_text("lower", encoding="utf-8")
    (tmp_path / "A.txt").write_text("upper", encoding="utf-8")

    reports = scan_directory(tmp_path)

    assert [report["name"] for report in reports] == ["A.txt", "a.txt"]


def test_cli_rejects_recursive_flag_for_regular_file(tmp_path, monkeypatch, capsys) -> None:
    sample = tmp_path / "single.txt"
    sample.write_text("content", encoding="utf-8")
    monkeypatch.setattr("sys.argv", ["ratscan", "scan", str(sample), "--recursive"])

    assert main() == 2
    assert "--recursive requires a directory" in capsys.readouterr().err


def test_cli_directory_output_and_fail_on_suspicious(tmp_path, monkeypatch) -> None:
    mods = tmp_path / "mods"
    mods.mkdir()
    unsafe = mods / "unsafe.jar"
    with zipfile.ZipFile(unsafe, "w") as archive:
        archive.writestr("../outside.txt", "not extracted")
    output = tmp_path / "directory-report.json"
    monkeypatch.setattr(
        "sys.argv",
        ["ratscan", "scan", str(mods), "--recursive", "--fail-on-suspicious", "--output", str(output)],
    )

    assert main() == 1
    reports = json.loads(output.read_text(encoding="utf-8"))
    assert len(reports) == 1
    assert reports[0]["verdict"] == "SUSPICIOUS"


def test_scan_file_rejects_symbolic_link_input(tmp_path) -> None:
    original = tmp_path / "original.txt"
    original.write_text("content", encoding="utf-8")
    linked = tmp_path / "linked.txt"
    try:
        linked.symlink_to(original)
    except OSError:
        pytest.skip("symbolic links are unavailable on this platform")

    with pytest.raises(ValueError, match="Not a regular file"):
        scan_file(linked)


def test_flags_archive_path_collisions_with_uppercase_basename(tmp_path) -> None:
    sample = tmp_path / "case-collision.jar"
    with zipfile.ZipFile(sample, "w") as archive:
        archive.writestr("Config/settings.json", "first")
        archive.writestr("config/SETTINGS.JSON", "second")

    report = scan_file(sample)

    assert report["verdict"] == "SUSPICIOUS"
    assert report["archive"]["duplicate_paths"] == ["config/SETTINGS.JSON"]


def test_flags_extreme_archive_compression_ratio(tmp_path) -> None:
    sample = tmp_path / "high-ratio.jar"
    with zipfile.ZipFile(sample, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("assets/repetitive.txt", "A" * (10 * 1024 * 1024))

    report = scan_file(sample)

    assert report["verdict"] == "SUSPICIOUS"
    assert report["archive"]["high_compression_ratio_members"] == ["assets/repetitive.txt"]
    finding = next(item for item in report["findings"] if item["id"] == "ARCHIVE_HIGH_COMPRESSION_RATIO")
    assert finding["severity"] == "MEDIUM"


def test_scan_file_rejects_file_changed_during_hashing(tmp_path, monkeypatch) -> None:
    from types import SimpleNamespace

    from ratscan import scanner

    sample = tmp_path / "changing.txt"
    sample.write_text("original", encoding="utf-8")
    original_fstat = scanner.os.fstat
    calls = 0

    def changing_fstat(fd):
        nonlocal calls
        calls += 1
        result = original_fstat(fd)
        if calls == 1:
            return result
        return SimpleNamespace(
            st_dev=result.st_dev,
            st_ino=result.st_ino,
            st_mode=result.st_mode,
            st_size=result.st_size + 1,
            st_mtime_ns=result.st_mtime_ns,
            st_ctime_ns=result.st_ctime_ns,
        )

    monkeypatch.setattr(scanner.os, "fstat", changing_fstat)

    with pytest.raises(OSError, match="File changed while it was being scanned"):
        scan_file(sample)


def test_cli_refuses_report_output_that_overwrites_input(tmp_path, monkeypatch, capsys) -> None:
    sample = tmp_path / "sample.txt"
    sample.write_text("keep this content", encoding="utf-8")
    monkeypatch.setattr("sys.argv", ["ratscan", "scan", str(sample), "--output", str(sample)])

    assert main() == 2
    assert "must not overwrite a scanned input file" in capsys.readouterr().err
    assert sample.read_text(encoding="utf-8") == "keep this content"


def test_cli_refuses_symbolic_link_report_output(tmp_path, monkeypatch, capsys) -> None:
    target = tmp_path / "target.txt"
    target.write_text("keep this content", encoding="utf-8")
    linked_output = tmp_path / "report.json"
    try:
        linked_output.symlink_to(target)
    except OSError:
        pytest.skip("symbolic links are unavailable on this platform")
    sample = tmp_path / "sample.txt"
    sample.write_text("scan me", encoding="utf-8")
    monkeypatch.setattr("sys.argv", ["ratscan", "scan", str(sample), "--output", str(linked_output)])

    assert main() == 2
    assert "must not be a symbolic link" in capsys.readouterr().err
    assert target.read_text(encoding="utf-8") == "keep this content"


def test_cli_refuses_hard_link_report_output_alias(tmp_path, monkeypatch, capsys) -> None:
    sample = tmp_path / "sample.txt"
    sample.write_text("keep this content", encoding="utf-8")
    linked_output = tmp_path / "report.json"
    try:
        os.link(sample, linked_output)
    except OSError:
        pytest.skip("hard links are unavailable on this platform")
    monkeypatch.setattr("sys.argv", ["ratscan", "scan", str(sample), "--output", str(linked_output)])

    assert main() == 2
    assert "must not overwrite a scanned input file" in capsys.readouterr().err
    assert sample.read_text(encoding="utf-8") == "keep this content"


def test_scan_directory_excludes_matching_paths_and_basenames(tmp_path) -> None:
    (tmp_path / "keep.jar").write_bytes(b"keep")
    (tmp_path / "skip.jar").write_bytes(b"skip")
    assets = tmp_path / "assets"
    assets.mkdir()
    (assets / "texture.png").write_bytes(b"image")

    reports = scan_directory(tmp_path, recursive=True, exclude_patterns=["skip.jar", "assets/*"])

    assert [report["name"] for report in reports] == ["keep.jar"]


def test_scan_directory_rejects_empty_exclusion_patterns(tmp_path) -> None:
    with pytest.raises(ValueError, match="exclude patterns must be non-empty"):
        scan_directory(tmp_path, exclude_patterns=[" "])


def test_cli_accepts_repeated_exclusion_patterns(tmp_path, monkeypatch, capsys) -> None:
    (tmp_path / "keep.jar").write_bytes(b"keep")
    (tmp_path / "skip.jar").write_bytes(b"skip")
    monkeypatch.setattr(
        "sys.argv",
        ["ratscan", "scan", str(tmp_path), "--exclude", "*.jar", "--exclude", "keep.jar"],
    )

    assert main() == 0
    assert json.loads(capsys.readouterr().out) == []


def test_scan_directory_supports_a_lower_caller_file_limit(tmp_path) -> None:
    (tmp_path / "one.txt").write_text("one", encoding="utf-8")
    (tmp_path / "two.txt").write_text("two", encoding="utf-8")

    with pytest.raises(ValueError, match="configured limit of 1"):
        scan_directory(tmp_path, max_files=1)


@pytest.mark.parametrize("limit", [0, -1, 1001, True, 1.5])
def test_scan_directory_rejects_invalid_file_limits(tmp_path, limit) -> None:
    with pytest.raises(ValueError, match="max_files must be between"):
        scan_directory(tmp_path, max_files=limit)


def test_cli_quiet_mode_writes_report_without_stdout(tmp_path, monkeypatch, capsys) -> None:
    sample = tmp_path / "sample.txt"
    sample.write_text("quiet scan", encoding="utf-8")
    output = tmp_path / "report.json"
    monkeypatch.setattr(
        "sys.argv",
        ["ratscan", "scan", str(sample), "--output", str(output), "--quiet"],
    )

    assert main() == 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert json.loads(output.read_text(encoding="utf-8"))["name"] == "sample.txt"


def test_cli_quiet_mode_requires_output_file(monkeypatch, capsys) -> None:
    monkeypatch.setattr("sys.argv", ["ratscan", "scan", "sample.txt", "--quiet"])

    assert main() == 2
    assert "--quiet requires --output" in capsys.readouterr().err


def test_cli_fail_on_inconclusive_returns_one(tmp_path, monkeypatch, capsys) -> None:
    sample = tmp_path / "unknown.bin"
    sample.write_bytes(b"plain data")
    monkeypatch.setattr(
        "sys.argv",
        ["ratscan", "scan", str(sample), "--fail-on-inconclusive"],
    )

    assert main() == 1
    assert json.loads(capsys.readouterr().out)["verdict"] == "INCONCLUSIVE"


def test_cli_fail_on_inconclusive_treats_empty_directory_as_failure(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(
        "sys.argv",
        ["ratscan", "scan", str(tmp_path), "--fail-on-inconclusive"],
    )

    assert main() == 1


def test_small_high_ratio_archive_member_is_not_flagged_by_size_threshold(tmp_path) -> None:
    sample = tmp_path / "small-high-ratio.jar"
    with zipfile.ZipFile(sample, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("assets/small.txt", "A" * (1024 * 1024))

    report = scan_file(sample)

    assert report["verdict"] == "INCONCLUSIVE"
    assert report["archive"]["high_compression_ratio_members"] == []


def test_extracts_bounded_jar_manifest_metadata_without_changing_verdict(tmp_path) -> None:
    sample = tmp_path / "metadata.jar"
    with zipfile.ZipFile(sample, "w") as archive:
        archive.writestr(
            "META-INF/MANIFEST.MF",
            "Manifest-Version: 1.0\r\nMain-Class: example.Main\r\nMulti-Release: true\r\n\r\n",
        )
        archive.writestr("example/Main.class", b"not executed")

    report = scan_file(sample)

    assert report["verdict"] == "INCONCLUSIVE"
    assert report["archive"]["jar"]["is_jar"] is True
    assert report["archive"]["jar"]["manifest_present"] is True
    assert report["archive"]["jar"]["manifest_attributes"] == {
        "Manifest-Version": "1.0",
        "Main-Class": "example.Main",
        "Multi-Release": "true",
    }


def test_unfolds_continuation_lines_in_jar_manifest(tmp_path) -> None:
    sample = tmp_path / "continued.jar"
    with zipfile.ZipFile(sample, "w") as archive:
        archive.writestr(
            "META-INF/MANIFEST.MF",
            "Manifest-Version: 1.0\r\nClass-Path: libs/first.jar\r\n libs/second.jar\r\n\r\n",
        )

    report = scan_file(sample)

    assert report["archive"]["jar"]["manifest_attributes"]["Class-Path"] == (
        "libs/first.jarlibs/second.jar"
    )


def test_does_not_read_oversized_jar_manifest(tmp_path) -> None:
    sample = tmp_path / "oversized-manifest.jar"
    with zipfile.ZipFile(sample, "w") as archive:
        archive.writestr("META-INF/MANIFEST.MF", "A" * (64 * 1024 + 1))

    report = scan_file(sample)

    assert report["archive"]["jar"]["manifest_present"] is True
    assert report["archive"]["jar"]["is_jar"] is False
    assert report["archive"]["jar"]["manifest_attributes"] == {}
    assert any("bounded metadata read limit" in warning for warning in report["archive"]["warnings"])


def test_jar_class_inventory_is_metadata_only_and_bounded(tmp_path) -> None:
    sample = tmp_path / "classes.jar"
    with zipfile.ZipFile(sample, "w") as archive:
        archive.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\\r\\n\\r\\n")
        archive.writestr("com/example/Plugin.class", b"not executed")
        archive.writestr("com/example/Helper.CLASS", b"not executed")
        archive.writestr("assets/config.json", b"{}")

    report = scan_file(sample)
    jar = report["archive"]["jar"]

    assert jar["class_count"] == 2
    assert jar["class_paths"] == [
        "com/example/Plugin.class",
        "com/example/Helper.CLASS",
    ]
    assert jar["class_inventory_truncated"] is False
    assert report["verdict"] == "INCONCLUSIVE"


def test_jar_class_inventory_caps_returned_paths(tmp_path) -> None:
    sample = tmp_path / "many-classes.jar"
    with zipfile.ZipFile(sample, "w") as archive:
        archive.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\\r\\n\\r\\n")
        for index in range(55):
            archive.writestr(f"example/Class{index}.class", b"")

    jar = scan_file(sample)["archive"]["jar"]

    assert jar["class_count"] == 55
    assert len(jar["class_paths"]) == 50
    assert jar["class_inventory_truncated"] is True


def _minimal_java_class_bytes() -> bytes:
    import struct

    entries = [
        b"\x01" + struct.pack(">H", len("java/lang/Object")) + b"java/lang/Object",
        b"\x07" + struct.pack(">H", 1),
        b"\x01" + struct.pack(">H", len("example/Test")) + b"example/Test",
        b"\x07" + struct.pack(">H", 3),
    ]
    return (
        b"\xca\xfe\xba\xbe"
        + struct.pack(">HHH", 0, 61, 5)
        + b"".join(entries)
        + struct.pack(">HHHHHHH", 0x0021, 4, 2, 0, 0, 0, 0)
    )


def test_scans_java_class_header_without_executing_bytecode(tmp_path) -> None:
    sample = tmp_path / "Test.class"
    sample.write_bytes(_minimal_java_class_bytes())

    report = scan_file(sample)

    assert report["format"] == "Java class file"
    assert report["java_class"]["valid_header"] is True
    assert report["java_class"]["major_version"] == 61
    assert report["java_class"]["class_name"] == "example/Test"
    assert report["java_class"]["super_class"] == "java/lang/Object"
    assert report["java_class"]["fields_count"] == 0
    assert report["verdict"] == "INCONCLUSIVE"


def test_java_class_parser_handles_truncated_constant_pool() -> None:
    from ratscan.scanner import inspect_java_class

    result = inspect_java_class(b"\xca\xfe\xba\xbe\x00\x00\x00\x3d\x00\x02")

    assert result["valid_header"] is False
    assert result["warnings"]


def test_java_class_parser_rejects_long_constant_without_reserved_slot() -> None:
    import struct

    from ratscan.scanner import inspect_java_class

    malformed = (
        bytes.fromhex("cafebabe")
        + struct.pack(">HHH", 0, 61, 2)
        + bytes([5])
        + bytes(8)
        + struct.pack(">HHHH", 0x0021, 0, 0, 0)
    )

    result = inspect_java_class(malformed)

    assert result["valid_header"] is False
    assert any("malformed Java class-file structure" in warning for warning in result["warnings"])


def test_java_class_parser_rejects_unknown_constant_pool_tags() -> None:
    from ratscan.scanner import inspect_java_class

    result = inspect_java_class(
        b"\xca\xfe\xba\xbe\x00\x00\x00\x3d\x00\x02\xff"
    )

    assert result["valid_header"] is False
    assert any("Unsupported" in warning for warning in result["warnings"])


def _minimal_pe_bytes() -> bytes:
    import struct

    data = bytearray(0x800)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\x00\x00"
    coff = 0x84
    struct.pack_into("<HHIIIHH", data, coff, 0x8664, 1, 123456, 0, 0, 240, 0x0022)
    optional = coff + 20
    struct.pack_into("<H", data, optional, 0x20B)
    struct.pack_into("<H", data, optional + 68, 3)
    struct.pack_into("<I", data, optional + 108, 16)
    struct.pack_into("<II", data, optional + 112 + 8, 0x1100, 0x28)
    section = optional + 240
    data[section:section + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", data, section + 8, 0x1000, 0x1000, 0x400, 0x400)
    struct.pack_into("<I", data, section + 36, 0x60000020)
    struct.pack_into("<IIIII", data, 0x500, 0x1160, 0, 0, 0x1140, 0x1170)
    data[0x540:0x54D] = b"KERNEL32.dll\x00"
    struct.pack_into("<QQ", data, 0x560, 0x1180, 0)
    struct.pack_into("<H", data, 0x580, 0)
    data[0x582:0x58E] = b"CreateFileA\x00"
    return bytes(data)


def test_inspects_bounded_pe_headers_without_loading_image(tmp_path) -> None:
    sample = tmp_path / "sample.exe"
    sample.write_bytes(_minimal_pe_bytes())

    report = scan_file(sample)

    assert report["format"] == "Windows PE/DOS executable"
    assert report["pe"]["valid_header"] is True
    assert report["pe"]["machine_name"] == "x86-64"
    assert report["pe"]["pe32_plus"] is True
    assert report["pe"]["subsystem"] == 3
    assert report["pe"]["section_names"] == [".text"]
    assert report["pe"]["data_directories"] == [{
        "name": "import",
        "address": 0x1100,
        "size": 0x28,
        "address_type": "rva",
    }]
    assert report["pe"]["sections"] == [{
        "name": ".text",
        "virtual_size": 0x1000,
        "virtual_address": 0x1000,
        "raw_size": 0x400,
        "raw_pointer": 0x400,
        "characteristics": 0x60000020,
        "flags": ["contains_code", "executable", "readable"],
    }]
    assert report["verdict"] == "INCONCLUSIVE"


def test_pe_parser_rejects_out_of_bounds_pe_offset() -> None:
    from ratscan.scanner import inspect_pe

    data = bytearray(64)
    data[:2] = b"MZ"
    data[0x3C:0x40] = (0xFFFFFFF0).to_bytes(4, "little")
    result = inspect_pe(bytes(data))

    assert result["valid_header"] is False
    assert result["warnings"]


def test_pe_parser_rejects_truncated_section_table() -> None:
    from ratscan.scanner import inspect_pe

    result = inspect_pe(_minimal_pe_bytes()[:412])

    assert result["valid_header"] is False
    assert any("section table" in warning for warning in result["warnings"])


def test_pe_parser_extracts_imported_dll_and_function_names() -> None:
    from ratscan.scanner import inspect_pe

    result = inspect_pe(_minimal_pe_bytes())

    assert result['valid_header'] is True
    assert result['imports'] == [{
        'dll': 'KERNEL32.dll',
        'symbols': [{'name': 'CreateFileA'}],
    }]

def test_pe_import_parser_reports_ordinal_imports() -> None:
    import struct

    from ratscan.scanner import inspect_pe

    data = bytearray(_minimal_pe_bytes())
    struct.pack_into("<Q", data, 0x560, 0x8000000000000007)

    result = inspect_pe(bytes(data))

    assert result["imports"] == [{
        "dll": "KERNEL32.dll",
        "symbols": [{"ordinal": 7}],
    }]


def test_pe_import_parser_warns_for_unmapped_dll_name() -> None:
    import struct

    from ratscan.scanner import inspect_pe

    data = bytearray(_minimal_pe_bytes())
    struct.pack_into("<I", data, 0x50C, 0x900000)

    result = inspect_pe(bytes(data))

    assert result["valid_header"] is True
    assert result["imports"] == []
    assert any("DLL name is invalid or truncated" in warning for warning in result["warnings"])


def test_pe_import_parser_warns_for_unmapped_import_name() -> None:
    import struct

    from ratscan.scanner import inspect_pe

    data = bytearray(_minimal_pe_bytes())
    struct.pack_into("<Q", data, 0x560, 0x13FF)

    result = inspect_pe(bytes(data))

    assert result["valid_header"] is True
    assert result["imports"] == [{
        "dll": "KERNEL32.dll",
        "symbols": [],
    }]
    assert any("symbol name is invalid or truncated" in warning for warning in result["warnings"])


def test_pe32_import_parser_uses_32_bit_thunks() -> None:
    import struct

    from ratscan.scanner import inspect_pe

    data = bytearray(_minimal_pe_bytes())
    optional = 0x98
    struct.pack_into("<H", data, optional, 0x10B)
    struct.pack_into("<I", data, optional + 92, 16)
    struct.pack_into("<II", data, optional + 96 + 8, 0x1100, 0x28)
    struct.pack_into("<I", data, 0x560, 0x1180)
    struct.pack_into("<I", data, 0x564, 0)

    result = inspect_pe(bytes(data))

    assert result["valid_header"] is True
    assert result["pe32_plus"] is False
    assert result["imports"] == [{
        "dll": "KERNEL32.dll",
        "symbols": [{"name": "CreateFileA"}],
    }]


def test_pe_import_parser_warns_when_descriptor_table_has_no_terminator() -> None:
    import struct

    from ratscan.scanner import inspect_pe

    data = bytearray(_minimal_pe_bytes())
    struct.pack_into("<I", data, 0x98 + 112 + 8 + 4, 20)

    result = inspect_pe(bytes(data))

    assert result["valid_header"] is True
    assert result["imports"] == [{
        "dll": "KERNEL32.dll",
        "symbols": [{"name": "CreateFileA"}],
    }]
    assert any("no null terminator" in warning for warning in result["warnings"])


def test_pe_import_parser_warns_for_partial_descriptor_bytes() -> None:
    import struct

    from ratscan.scanner import inspect_pe

    data = bytearray(_minimal_pe_bytes())
    struct.pack_into("<I", data, 0x98 + 112 + 8 + 4, 21)

    result = inspect_pe(bytes(data))

    assert result["valid_header"] is True
    assert any("not a whole number of descriptors" in warning for warning in result["warnings"])


def test_pe_parser_warns_when_declared_data_directories_exceed_optional_header() -> None:
    import struct

    from ratscan.scanner import inspect_pe

    data = bytearray(_minimal_pe_bytes())
    struct.pack_into("<I", data, 0x98 + 108, 17)

    result = inspect_pe(bytes(data))

    assert result["valid_header"] is True
    assert any("data-directory count exceeds" in warning for warning in result["warnings"])


def test_pe_security_directory_is_reported_as_file_offset() -> None:
    import struct

    from ratscan.scanner import inspect_pe

    data = bytearray(_minimal_pe_bytes())
    security_entry = 0x98 + 112 + (4 * 8)
    struct.pack_into("<II", data, security_entry, 0x700, 16)

    result = inspect_pe(bytes(data))

    security = next(
        entry for entry in result["data_directories"]
        if entry["name"] == "security"
    )
    assert security == {
        "name": "security",
        "address": 0x700,
        "size": 16,
        "address_type": "file_offset",
    }



def test_scan_file_rejects_path_replacement_after_hashing(tmp_path, monkeypatch) -> None:
    from ratscan import scanner

    sample = tmp_path / "sample.exe"
    sample.write_bytes(_minimal_pe_bytes())
    replacement = tmp_path / "replacement.exe"
    replacement.write_bytes(b"MZ" + b"replacement")
    original_hash = scanner._sha256_handle

    def replace_after_hash(handle, chunk_size=1024 * 1024):
        digest = original_hash(handle, chunk_size)
        os.replace(replacement, sample)
        return digest

    monkeypatch.setattr(scanner, "_sha256_handle", replace_after_hash)

    with pytest.raises(OSError, match="File changed while it was being scanned"):
        scan_file(sample)


def test_scan_file_rejects_in_place_modification_after_hashing(tmp_path, monkeypatch) -> None:
    from ratscan import scanner

    sample = tmp_path / "sample.exe"
    sample.write_bytes(_minimal_pe_bytes())
    original_hash = scanner._sha256_handle

    def modify_after_hash(handle, chunk_size=1024 * 1024):
        digest = original_hash(handle, chunk_size)
        sample.write_bytes(b"MZ" + b"modified in place")
        return digest

    monkeypatch.setattr(scanner, "_sha256_handle", modify_after_hash)

    with pytest.raises(OSError, match="File changed while it was being scanned"):
        scan_file(sample)
