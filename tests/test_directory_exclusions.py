from __future__ import annotations

from ratscan.scanner import scan_directory


def test_directory_exclusions_match_relative_paths_recursively(tmp_path) -> None:
    (tmp_path / "keep.txt").write_text("keep", encoding="utf-8")
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / "cached.txt").write_text("skip", encoding="utf-8")
    nested = tmp_path / "mods"
    nested.mkdir()
    (nested / "keep.jar").write_text("keep", encoding="utf-8")

    reports = scan_directory(
        tmp_path,
        recursive=True,
        exclude_patterns=["cache/*"],
    )

    assert [report["name"] for report in reports] == ["keep.txt", "keep.jar"]


def test_directory_exclusions_match_basenames_at_any_depth(tmp_path) -> None:
    nested = tmp_path / "mods"
    nested.mkdir()
    (tmp_path / "keep.txt").write_text("keep", encoding="utf-8")
    (nested / "backup.bak").write_text("skip", encoding="utf-8")
    (nested / "client.jar").write_text("keep", encoding="utf-8")

    reports = scan_directory(
        tmp_path,
        recursive=True,
        exclude_patterns=["*.bak"],
    )

    assert [report["name"] for report in reports] == ["keep.txt", "client.jar"]


def test_excluded_files_do_not_consume_directory_scan_limit(tmp_path) -> None:
    (tmp_path / "ignored-one.bak").write_text("skip", encoding="utf-8")
    (tmp_path / "ignored-two.bak").write_text("skip", encoding="utf-8")
    (tmp_path / "included.txt").write_text("keep", encoding="utf-8")

    reports = scan_directory(
        tmp_path,
        exclude_patterns=["*.bak"],
        max_files=1,
    )

    assert [report["name"] for report in reports] == ["included.txt"]
