from __future__ import annotations

import zipfile

from ratscan.scanner import identify_format, scan_file


def test_identifies_pe_header() -> None:
    assert identify_format(b"MZ" + b"\x00" * 14, ".bin") == "Windows PE/DOS executable"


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
