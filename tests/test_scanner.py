from __future__ import annotations

import json
import zipfile

import pytest

from ratscan.cli import main
from ratscan.scanner import identify_format, scan_file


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
    assert len(report["sha256"]) == 64
    assert report["verdict"] == "INCONCLUSIVE"


@pytest.mark.parametrize(
    "member_name",
    ["../outside.txt", r"folder\..\outside.txt", "/outside.txt", "C:/outside.txt", r"\\server\share\outside.txt"],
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
    assert '"verdict": "INCONCLUSIVE"' in capsys.readouterr().out


def test_cli_returns_error_for_unwritable_output(tmp_path, monkeypatch, capsys) -> None:
    sample = tmp_path / "sample.txt"
    sample.write_text("hello", encoding="utf-8")
    output = tmp_path / "missing-directory" / "report.json"
    monkeypatch.setattr("sys.argv", ["ratscan", "scan", str(sample), "--output", str(output)])

    assert main() == 2
    assert "could not write report" in capsys.readouterr().err
