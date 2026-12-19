from __future__ import annotations

import json
import zipfile

import pytest

from ratscan.cli import main
from ratscan.scanner import identify_format, scan_file


def test_identifies_pe_header() -> None:
    assert identify_format(b"MZ" + b"\\x00" * 14, ".bin") == "Windows PE/DOS executable"


def test_scans_regular_file(tmp_path) -> None:
    sample = tmp_path / "hello.txt"
    sample.write_text("hello RATScan", encoding="utf-8")

    report = scan_file(sample)

    assert report["size_bytes"] == len("hello RATScan")
    assert len(report["sha256"]) == 64
    assert report["verdict"] == "INCONCLUSIVE"


def test_flags_archive_parent_path(tmp_path) -> None:
    sample = tmp_path / "sample.jar"
    with zipfile.ZipFile(sample, "w") as archive:
        archive.writestr("../outside.txt", "not extracted")

    report = scan_file(sample)

    assert report["verdict"] == "SUSPICIOUS"
    assert report["findings"][0]["id"] == "ARCHIVE_PATH_TRAVERSAL"


def test_flags_windows_style_archive_traversal(tmp_path) -> None:
    sample = tmp_path / "windows-path.jar"
    with zipfile.ZipFile(sample, "w") as archive:
        archive.writestr(r"folder\\..\\outside.txt", "not extracted")

    report = scan_file(sample)

    assert report["verdict"] == "SUSPICIOUS"
    assert "../outside.txt" not in report["archive"]["suspicious_paths"][0]


def test_flags_absolute_archive_member(tmp_path) -> None:
    sample = tmp_path / "absolute.jar"
    with zipfile.ZipFile(sample, "w") as archive:
        archive.writestr("/outside.txt", "not extracted")

    report = scan_file(sample)

    assert report["verdict"] == "SUSPICIOUS"
    assert report["findings"][0]["id"] == "ARCHIVE_PATH_TRAVERSAL"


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
