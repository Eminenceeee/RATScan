from __future__ import annotations

import io
import stat
import struct
import zipfile
from dataclasses import replace

import pytest

from ratscan.archive import ArchivePreflightError, preflight_zip
from ratscan.config import Config, IntegrationConfig, Limits
from ratscan.engine import ScanEngine
from tests.helpers import build_class_file, make_clean_fabric_jar, write_jar


def config_with(**limit_changes) -> Config:
    return Config(
        history_enabled=False,
        integrations=IntegrationConfig(clamav_enabled=False, yara_enabled=False),
        limits=replace(Limits(), **limit_changes),
    )


def zip_bytes(files: dict[str, bytes | str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in files.items():
            if isinstance(data, str):
                data = data.encode("utf-8")
            archive.writestr(name, data)
    return buffer.getvalue()


def finding_ids(result: dict) -> set[str]:
    return {finding["id"] for finding in result["findings"]}


def test_clean_zip_directory_tree_is_clean(engine, tmp_path):
    jar = make_clean_fabric_jar(tmp_path / "example.jar")
    result = engine.scan_file(jar)
    assert result["verdict"] == "CLEAN"
    stats = result["metadata"]["archives"][0]
    assert stats["label"] == "example.jar"
    assert stats["entries_skipped"] == 0
    assert stats["truncated"] is False
    assert stats["suspicious_paths"] == []


@pytest.mark.parametrize(
    "bad_name",
    [
        "../outside.txt",
        "a/../../outside.txt",
        "/absolute/evil.txt",
        "C:\\Windows\\evil.txt",
        "..\\..\\evil.txt",
        "C:/Windows/evil.txt",
    ],
)
def test_dangerous_archive_paths_are_skipped_and_reported(engine, tmp_path, bad_name):
    path = write_jar(
        tmp_path / "travel.zip",
        {"good.txt": "ok", bad_name: "secret payload", "nested/ok.txt": "fine"},
    )
    result = engine.scan_file(path)
    assert "ARCHIVE_PATH_TRAVERSAL" in finding_ids(result)
    assert result["verdict"] == "SUSPICIOUS"
    stats = result["metadata"]["archives"][0]
    assert bad_name in stats["suspicious_paths"]
    assert stats["entries_skipped"] >= 1
    finding = [f for f in result["findings"] if f["id"] == "ARCHIVE_PATH_TRAVERSAL"][0]
    assert finding["severity"] == "HIGH"
    assert any(
        "parent_traversal" in item["detail"]
        or "absolute" in item["detail"]
        or "drive" in item["detail"]
        or "escap" in item["detail"].lower()
        for item in finding["evidence"]
    )
    assert any(
        "Skipped unsafe archive member" in limitation for limitation in result["limitations"]
    )
    # Good entries are still analyzed.
    assert stats["entries_analyzed"] >= 2


def test_path_traversal_payload_is_not_analyzed(engine, tmp_path):
    path = write_jar(
        tmp_path / "travel2.zip",
        {
            "../webhook.txt": "https://discord.com/api/webhooks/123456789012345678/aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789abcdefghijklmnopqrstuvwxyz"
        },
    )
    result = engine.scan_file(path)
    assert finding_ids(result) == {"ARCHIVE_PATH_TRAVERSAL"}
    assert result["verdict"] == "SUSPICIOUS"


def test_zip_bomb_compression_ratio_is_bounded(tmp_path):
    bomb = tmp_path / "bomb.zip"
    with zipfile.ZipFile(bomb, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("zeros.bin", b"\x00" * (4 * 1024 * 1024))
    config = config_with(
        max_compression_ratio=20.0,
        max_member_uncompressed=1024 * 1024,
        max_total_uncompressed=2 * 1024 * 1024,
    )
    result = ScanEngine(config).scan_file(bomb)
    assert "ARCHIVE_RESOURCE_LIMIT" in finding_ids(result)
    stats = result["metadata"]["archives"][0]
    assert stats["entries_skipped"] >= 1
    assert stats["uncompressed_bytes"] <= 2 * 1024 * 1024
    assert result["verdict"] in ("SUSPICIOUS", "INCONCLUSIVE")
    assert any("limit" in limitation.lower() for limitation in result["limitations"])


def test_max_total_uncompressed_limits_are_enforced(tmp_path):
    path = tmp_path / "many.zip"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as archive:
        for index in range(10):
            archive.writestr(f"file{index}.txt", b"A" * 2000)
    config = config_with(max_total_uncompressed=5000, max_compression_ratio=10_000.0)
    result = ScanEngine(config).scan_file(path)
    assert "ARCHIVE_RESOURCE_LIMIT" in finding_ids(result)
    stats = result["metadata"]["archives"][0]
    assert stats["uncompressed_bytes"] <= 5000
    assert stats["truncated"] is True
    assert stats["entries_analyzed"] == 2
    assert any(
        "Cumulative uncompressed size limit" in limitation for limitation in result["limitations"]
    )


def test_max_member_uncompressed_limits_are_enforced(tmp_path):
    path = tmp_path / "member.zip"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("ok.txt", b"hello")
        archive.writestr("big.txt", b"B" * 1500)
    config = config_with(
        max_member_uncompressed=1000, max_total_uncompressed=100_000, max_compression_ratio=10_000.0
    )
    result = ScanEngine(config).scan_file(path)
    assert "ARCHIVE_RESOURCE_LIMIT" in finding_ids(result)
    stats = result["metadata"]["archives"][0]
    assert stats["entries_skipped"] == 1
    assert stats["uncompressed_bytes"] <= 1000


def test_entry_count_limit_stops_early(tmp_path):
    path = tmp_path / "entries.zip"
    with zipfile.ZipFile(path, "w") as archive:
        for index in range(30):
            archive.writestr(f"f{index}.txt", "x")
    config = config_with(max_archive_entries=5)
    result = ScanEngine(config).scan_file(path)
    assert "ARCHIVE_RESOURCE_LIMIT" in finding_ids(result)
    stats = result["metadata"]["archives"][0]
    assert stats["truncated"] is True
    assert stats["entries_analyzed"] + stats["entries_skipped"] <= 5
    assert any("entries" in limitation.lower() for limitation in result["limitations"])


def test_nested_archive_is_inspected(tmp_path):
    inner = zip_bytes({"inside.txt": "hello from nested"})
    path = write_jar(tmp_path / "outer.zip", {"inner.zip": inner, "readme.txt": "top"})
    engine = ScanEngine(config_with())
    result = engine.scan_file(path)
    stats = result["metadata"]["archives"]
    assert any(item["label"].endswith("!inner.zip") for item in stats)
    assert result["verdict"] in ("CLEAN", "INCONCLUSIVE")


def test_nesting_depth_limit_is_enforced(tmp_path):
    level2 = zip_bytes({"leaf.txt": "deep"})
    level1 = zip_bytes({"level2.zip": level2})
    path = write_jar(tmp_path / "outer.zip", {"level1.zip": level1})
    config = config_with(max_nesting_depth=1)
    result = ScanEngine(config).scan_file(path)
    assert "ARCHIVE_RESOURCE_LIMIT" in finding_ids(result)
    assert any(
        "depth" in limitation.lower() or "nested" in limitation.lower()
        for limitation in result["limitations"]
    )
    archives = result["metadata"]["archives"]
    root_stats = next(item for item in archives if item["label"] == "outer.zip")
    assert root_stats["nested_archives"] == 1
    assert any(item["truncated"] for item in archives)


def test_malformed_archive_does_not_crash(engine, tmp_path):
    path = tmp_path / "broken.zip"
    path.write_bytes(b"PK\x03\x04" + b"\x00" * 100)
    result = engine.scan_file(path)
    assert "ARCHIVE_MALFORMED" in finding_ids(result)
    assert result["verdict"] in ("INCONCLUSIVE", "SUSPICIOUS")
    assert any(
        "ZIP" in limitation or "archive" in limitation.lower()
        for limitation in result["limitations"]
    )


def test_encrypted_archive_entry_is_flagged_and_skipped(engine, tmp_path):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("secret.txt", "hidden content")
    data = bytearray(buffer.getvalue())
    local = data.find(b"PK\x03\x04")
    central = data.find(b"PK\x01\x02")
    assert local != -1 and central != -1
    data[local + 6] |= 1
    data[central + 8] |= 1
    path = tmp_path / "encrypted.zip"
    path.write_bytes(bytes(data))
    result = engine.scan_file(path)
    assert "ARCHIVE_ENCRYPTED" in finding_ids(result)
    stats = result["metadata"]["archives"][0]
    assert stats["encrypted_entries"] == 1
    assert stats["entries_skipped"] == 1
    assert result["verdict"] in ("CLEAN", "INCONCLUSIVE")


def test_duplicate_entry_names_are_flagged(engine, tmp_path):
    path = tmp_path / "dup.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("same.txt", "first")
        archive.writestr("same.txt", "second")
    result = engine.scan_file(path)
    assert "ARCHIVE_DUPLICATE_ENTRY" in finding_ids(result)


def test_symlink_entry_is_flagged_and_not_followed(engine, tmp_path):
    path = tmp_path / "link.zip"
    with zipfile.ZipFile(path, "w") as archive:
        info = zipfile.ZipInfo("link")
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(info, "../../etc/passwd")
        archive.writestr("normal.txt", "hello")
    result = engine.scan_file(path)
    assert "ARCHIVE_SYMLINK" in finding_ids(result)
    stats = result["metadata"]["archives"][0]
    assert stats["symlink_entries"] == 1
    assert stats["entries_skipped"] == 1


def test_max_file_size_prevents_scanning(tmp_path):
    path = tmp_path / "big.bin"
    path.write_bytes(b"A" * 5000)
    config = config_with(max_file_size=1000)
    result = ScanEngine(config).scan_file(path)
    assert result["verdict"] == "INCONCLUSIVE"
    assert result["coverage"] == "none"
    assert result["findings"] == []
    assert any(
        "exceeds the configured maximum" in limitation for limitation in result["limitations"]
    )


def test_archive_entry_analysis_size_limit(engine, tmp_path):
    path = tmp_path / "large-entry.zip"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("large.txt", b"hello " * 500)
    config = config_with(
        max_entry_analysis_size=1024,
        max_member_uncompressed=1024 * 1024,
        max_total_uncompressed=10 * 1024 * 1024,
        max_compression_ratio=10_000.0,
        max_text_scan_bytes=512,
    )
    result = ScanEngine(config).scan_file(path)
    assert result["metadata"]["archives"][0]["entries_analyzed"] >= 1
    assert any(
        "truncated" in limitation.lower() or "partial" in limitation.lower()
        for limitation in result["limitations"]
    ) or "ARCHIVE_RESOURCE_LIMIT" not in finding_ids(result)


def test_unreadable_zip_entry_does_not_crash(tmp_path):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("a.txt", "hello world")
    data = bytearray(buffer.getvalue())
    # Corrupt the compressed payload bytes of the stored entry (after local header).
    local = data.find(b"PK\x03\x04")
    name_len = int.from_bytes(data[local + 26 : local + 28], "little")
    extra_len = int.from_bytes(data[local + 28 : local + 30], "little")
    payload_start = local + 30 + name_len + extra_len
    data[payload_start : payload_start + 5] = b"\x00" * 5
    # Corrupt CRC in local header so zipfile raises BadZipFile on read.
    data[local + 14 : local + 18] = b"\xde\xad\xbe\xef"
    path = tmp_path / "corrupt-entry.zip"
    path.write_bytes(bytes(data))
    result = ScanEngine(config_with()).scan_file(path)
    assert result["verdict"] in ("INCONCLUSIVE", "SUSPICIOUS", "CLEAN", "ERROR")
    assert any(
        "could not be read" in limitation.lower()
        or "malformed" in limitation.lower()
        or "ZIP" in limitation
        for limitation in result["limitations"]
    ) or "ARCHIVE_MALFORMED" in finding_ids(result)


def test_zip_with_huge_declared_size_but_small_data(tmp_path):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("file.txt", "tiny")
    data = bytearray(buffer.getvalue())
    central = data.find(b"PK\x01\x02")
    # Claim 4 GiB uncompressed size in the central directory.
    data[central + 24 : central + 28] = (0xFFFFFFFF).to_bytes(4, "little")
    path = tmp_path / "lying.zip"
    path.write_bytes(bytes(data))
    config = config_with(
        max_member_uncompressed=1024 * 1024,
        max_total_uncompressed=2 * 1024 * 1024,
        max_compression_ratio=1000.0,
    )
    result = ScanEngine(config).scan_file(path)
    assert result["verdict"] in ("INCONCLUSIVE", "SUSPICIOUS", "CLEAN")
    assert result["metadata"]["archives"][0]["entries"] == 1


def test_nested_archive_not_recursed_into_itself_excessively(tmp_path):
    level = zip_bytes({"leaf.txt": "deep payload"})
    for _ in range(6):
        level = zip_bytes({"next.zip": level})
    path = write_jar(tmp_path / "deep.zip", {"l1.zip": level})
    result = ScanEngine(config_with(max_nesting_depth=2)).scan_file(path)
    assert any(item["truncated"] for item in result["metadata"]["archives"])
    assert "ARCHIVE_RESOURCE_LIMIT" in finding_ids(result)


def test_archive_inside_jar_uses_bang_paths(engine, tmp_path):
    inner = zip_bytes({"com/example/Inner.class": build_class_file("com/example/Inner")})
    jar = tmp_path / "outer.jar"
    write_jar(
        jar,
        {
            "fabric.mod.json": '{"schemaVersion": 1, "id": "outer", "version": "1.0.0", "entrypoints": {"main": ["com/example/Outer"]}}',
            "com/example/Outer.class": build_class_file("com/example/Outer"),
            "libs/inner.zip": inner,
        },
    )
    result = engine.scan_file(jar)
    labels = [item["label"] for item in result["metadata"]["archives"]]
    assert "outer.jar" in labels
    assert "outer.jar!libs/inner.zip" in labels
    assert result["verdict"] == "CLEAN"


def test_empty_archive_is_inconclusive_not_clean(engine, tmp_path):
    path = tmp_path / "empty.zip"
    with zipfile.ZipFile(path, "w"):
        pass
    result = engine.scan_file(path)
    assert result["metadata"]["archives"][0]["entries"] == 0
    assert result["verdict"] in ("INCONCLUSIVE", "CLEAN")
    assert result["verdict"] != "ERROR"


def test_missing_file_returns_error_result(tmp_path):
    missing = tmp_path / "does-not-exist.zip"
    engine = ScanEngine(config_with())
    with pytest.raises(FileNotFoundError):
        engine.scan_file(missing)
    results = engine.scan_targets([missing])
    assert len(results) == 1
    result = results[0]
    assert result["verdict"] == "ERROR"
    assert result["risk_score"] == 0
    assert result["error"]
    assert result["findings"] == []


# ---------------------------------------------------------------------------
# Central-directory preflight and malformed archive regression tests
# ---------------------------------------------------------------------------


def _find_eocd_offset(data: bytes) -> int:
    position = data.rfind(b"PK\x05\x06")
    assert position != -1
    return position


def _make_zip64_eocd_only_archive(
    entries: int, cd_size: int = 0, cd_offset: int = 0, prefix: bytes = b""
) -> bytes:
    record_offset = len(prefix)
    if cd_offset > record_offset:
        cd_offset = 0
    cd_size = record_offset - cd_offset
    record = struct.pack(
        "<4sQHHIIQQQQ",
        b"PK\x06\x06",
        44,
        45,
        45,
        0,
        0,
        entries,
        entries,
        cd_size,
        cd_offset,
    )
    locator = struct.pack("<IIQI", 0x07064B50, 0, record_offset, 1)
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0)
    return prefix + record + locator + eocd


def _set_eocd_entries(data: bytes, entries: int) -> bytes:
    buffer = bytearray(data)
    position = _find_eocd_offset(bytes(buffer))
    struct.pack_into("<HH", buffer, position + 8, entries, entries)
    return bytes(buffer)


def _set_eocd_cd_size(data: bytes, cd_size: int) -> bytes:
    buffer = bytearray(data)
    position = _find_eocd_offset(bytes(buffer))
    struct.pack_into("<I", buffer, position + 12, cd_size)
    return bytes(buffer)


def _forbid_zipfile_open(monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("zipfile.ZipFile must not be constructed")

    monkeypatch.setattr(zipfile, "ZipFile", fail)


def test_preflight_zip_rejects_declared_entry_count():
    data = _make_zip64_eocd_only_archive(
        4_000_000_000, cd_size=1024, prefix=b"PK\x03\x04" + b"\x00" * 8
    )
    with pytest.raises(ArchivePreflightError) as excinfo:
        preflight_zip(io.BytesIO(data), max_entries=5000)
    assert excinfo.value.reason == "entries"
    assert excinfo.value.entries == 4_000_000_000


def test_entry_limit_is_enforced_before_zipfile_is_opened(tmp_path, monkeypatch):
    path = tmp_path / "entries.zip"
    with zipfile.ZipFile(path, "w") as archive:
        for index in range(30):
            archive.writestr(f"f{index}.txt", "x")
    _forbid_zipfile_open(monkeypatch)
    result = ScanEngine(config_with(max_archive_entries=5)).scan_file(path)
    assert result["verdict"] != "ERROR"
    assert "ARCHIVE_RESOURCE_LIMIT" in finding_ids(result)
    stats = result["metadata"]["archives"][0]
    assert stats["entries"] == 30
    assert stats["truncated"] is True
    assert stats["entries_analyzed"] == 0
    assert any("not opened" in limitation for limitation in result["limitations"])
    assert any("30 entries" in limitation for limitation in result["limitations"])


def test_extreme_zip64_entry_count_is_rejected_without_central_directory_read(
    tmp_path, monkeypatch
):
    data = _make_zip64_eocd_only_archive(
        4_000_000_000, cd_size=2_000_000_000, prefix=b"PK\x03\x04" + b"\x00" * 16
    )
    path = tmp_path / "billion-entries.zip"
    path.write_bytes(data)
    _forbid_zipfile_open(monkeypatch)
    result = ScanEngine(config_with()).scan_file(path)
    assert result["verdict"] != "ERROR"
    assert "ARCHIVE_RESOURCE_LIMIT" in finding_ids(result)
    stats = result["metadata"]["archives"][0]
    assert stats["entries"] == 4_000_000_000
    assert stats["truncated"] is True
    assert any("4000000000 entries" in limitation for limitation in result["limitations"])


def test_oversized_central_directory_size_is_rejected_before_open(tmp_path, monkeypatch):
    path = tmp_path / "oversized-cd.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("a.txt", "hello")
    path.write_bytes(_set_eocd_cd_size(path.read_bytes(), 16 * 1024 * 1024))
    _forbid_zipfile_open(monkeypatch)
    result = ScanEngine(config_with()).scan_file(path)
    assert result["verdict"] != "ERROR"
    assert "ARCHIVE_RESOURCE_LIMIT" in finding_ids(result)
    stats = result["metadata"]["archives"][0]
    assert stats["truncated"] is True
    assert any("Central directory" in limitation for limitation in result["limitations"])


def test_central_directory_beyond_archive_bounds_is_malformed(tmp_path, monkeypatch):
    path = tmp_path / "bad-bounds.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("a.txt", "hello")
    original = path.read_bytes()
    # Below the configured central-directory cap but larger than the archive itself.
    path.write_bytes(_set_eocd_cd_size(original, len(original) + 10_000))
    _forbid_zipfile_open(monkeypatch)
    result = ScanEngine(config_with()).scan_file(path)
    assert result["verdict"] != "ERROR"
    assert "ARCHIVE_MALFORMED" in finding_ids(result)
    assert any("malformed" in limitation.lower() for limitation in result["limitations"])


def test_multidisk_archive_is_rejected(tmp_path, monkeypatch):
    path = tmp_path / "multidisk.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("a.txt", "hello")
    buffer = bytearray(path.read_bytes())
    position = _find_eocd_offset(bytes(buffer))
    struct.pack_into("<H", buffer, position + 4, 1)  # number of this disk
    path.write_bytes(bytes(buffer))
    _forbid_zipfile_open(monkeypatch)
    result = ScanEngine(config_with()).scan_file(path)
    assert result["verdict"] != "ERROR"
    assert "ARCHIVE_MALFORMED" in finding_ids(result)
    assert any("Multi-disk" in limitation for limitation in result["limitations"])


def test_zip64_sentinel_without_locator_is_malformed(tmp_path, monkeypatch):
    path = tmp_path / "bad-zip64.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("a.txt", "hello")
    path.write_bytes(_set_eocd_entries(path.read_bytes(), 0xFFFF))
    _forbid_zipfile_open(monkeypatch)
    result = ScanEngine(config_with()).scan_file(path)
    assert result["verdict"] != "ERROR"
    assert "ARCHIVE_MALFORMED" in finding_ids(result)
    assert any("Zip64" in limitation for limitation in result["limitations"])


def test_zip64_locator_with_bad_signature_is_malformed(tmp_path, monkeypatch):
    data = bytearray(_make_zip64_eocd_only_archive(10, cd_size=100))
    data[56:60] = b"BAD!"
    path = tmp_path / "bad-locator.zip"
    path.write_bytes(bytes(data))
    _forbid_zipfile_open(monkeypatch)
    result = ScanEngine(config_with()).scan_file(path)
    assert result["verdict"] != "ERROR"
    assert "ARCHIVE_MALFORMED" in finding_ids(result)
    assert any("Zip64" in limitation for limitation in result["limitations"])


def test_empty_zip64_archive_is_handled_without_error(tmp_path):
    path = tmp_path / "empty-zip64.zip"
    path.write_bytes(_make_zip64_eocd_only_archive(0, 0, 0))
    result = ScanEngine(config_with()).scan_file(path)
    assert result["verdict"] != "ERROR"
    assert result["metadata"]["archives"][0]["entries"] == 0
    assert result["verdict"] in ("CLEAN", "INCONCLUSIVE")


def test_lying_eocd_entry_count_is_still_bounded(tmp_path):
    path = tmp_path / "lying-count.zip"
    with zipfile.ZipFile(path, "w") as archive:
        for index in range(20):
            archive.writestr(f"f{index}.txt", "x")
    # EOCD claims 3 entries, but the central directory contains 20 records.
    path.write_bytes(_set_eocd_entries(path.read_bytes(), 3))
    result = ScanEngine(config_with(max_archive_entries=5)).scan_file(path)
    assert result["verdict"] != "ERROR"
    assert "ARCHIVE_RESOURCE_LIMIT" in finding_ids(result)
    stats = result["metadata"]["archives"][0]
    assert stats["entries"] == 20
    assert stats["truncated"] is True
    assert stats["entries_analyzed"] + stats["entries_skipped"] <= 5


def test_nested_archive_with_extreme_central_directory_is_not_opened(tmp_path, monkeypatch):
    inner = _make_zip64_eocd_only_archive(
        4_000_000_000, cd_size=1_000_000, prefix=b"PK\x03\x04" + b"\x00" * 12
    )
    path = write_jar(tmp_path / "outer.zip", {"inner.zip": inner, "readme.txt": "hello"})
    original_zipfile = zipfile.ZipFile
    opened: list[str] = []

    def spy(file, *args, **kwargs):
        opened.append(str(file))
        return original_zipfile(file, *args, **kwargs)

    monkeypatch.setattr(zipfile, "ZipFile", spy)
    result = ScanEngine(config_with()).scan_file(path)
    assert result["verdict"] != "ERROR"
    assert len(opened) == 1  # only the outer archive; the nested one was rejected by preflight
    assert "ARCHIVE_RESOURCE_LIMIT" in finding_ids(result)
    assert any("4000000000 entries" in limitation for limitation in result["limitations"])


def test_corrupt_central_directory_is_malformed(tmp_path):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("a.txt", "hello")
    data = bytearray(buffer.getvalue())
    central = data.find(b"PK\x01\x02")
    assert central != -1
    data[central : central + 4] = b"BAD!"
    path = tmp_path / "bad-central.zip"
    path.write_bytes(bytes(data))
    result = ScanEngine(config_with()).scan_file(path)
    assert result["verdict"] != "ERROR"
    assert "ARCHIVE_MALFORMED" in finding_ids(result)


def test_corrupt_member_payload_is_reported_as_malformed_entry(tmp_path):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("a.txt", "hello world " * 100)
    data = bytearray(buffer.getvalue())
    local = data.find(b"PK\x03\x04")
    assert local != -1
    for index in range(local + 30, local + 45):
        data[index] ^= 0xFF
    path = tmp_path / "bad-member.zip"
    path.write_bytes(bytes(data))
    result = ScanEngine(config_with()).scan_file(path)
    assert result["verdict"] != "ERROR"
    assert "ARCHIVE_MALFORMED" in finding_ids(result)
    assert any("could not be read" in limitation.lower() for limitation in result["limitations"])
    stats = result["metadata"]["archives"][0]
    assert stats["entries_skipped"] == 1


@pytest.mark.parametrize(
    "payload",
    [
        b"PK\x03\x04",
        b"PK\x03\x04" + b"\x00" * 120,
        b"PK\x03\x04" + b"\xff" * 80,
    ],
)
def test_malformed_archive_payloads_do_not_crash(tmp_path, payload):
    path = tmp_path / "malformed.zip"
    path.write_bytes(payload)
    result = ScanEngine(config_with()).scan_file(path)
    assert result["verdict"] != "ERROR"
    assert "ARCHIVE_MALFORMED" in finding_ids(result)


def test_truncated_archive_is_malformed(tmp_path):
    path = tmp_path / "truncated.zip"
    write_jar(path, {"a.txt": "hello", "b.txt": "world"})
    data = path.read_bytes()
    path.write_bytes(data[: len(data) // 2])
    result = ScanEngine(config_with()).scan_file(path)
    assert result["verdict"] != "ERROR"
    assert "ARCHIVE_MALFORMED" in finding_ids(result)


def test_preflight_handles_comment_and_missing_eocd():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.comment = b"plain archive comment"
        archive.writestr("a.txt", "hello")
    info = preflight_zip(io.BytesIO(buffer.getvalue()), max_entries=100)
    assert info is not None
    assert info.entries == 1
    assert preflight_zip(io.BytesIO(b"not a zip at all"), max_entries=100) is None
    assert preflight_zip(io.BytesIO(b""), max_entries=100) is None


def _make_eocd(entries: int, cd_size: int, cd_offset: int, *, comment_length: int = 0) -> bytes:
    return struct.pack(
        "<IHHHHIIH",
        0x06054B50,
        0,
        0,
        min(entries, 0xFFFF),
        min(entries, 0xFFFF),
        cd_size,
        cd_offset,
        comment_length,
    )


def _build_entry_zip(count: int) -> tuple[bytes, int, int, int]:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for index in range(count):
            archive.writestr(f"f{index}.txt", "x")
    data = buffer.getvalue()
    eocd_position = _find_eocd_offset(data)
    fields = struct.unpack("<IHHHHIIH", data[eocd_position : eocd_position + 22])
    return data, eocd_position, fields[5], fields[6]


def test_eocd_selection_differential_cannot_bypass_preflight(tmp_path, monkeypatch):
    data, eocd_position, cd_size, cd_offset = _build_entry_zip(50)
    assert cd_offset + cd_size == eocd_position
    trailing = b"X"
    total_length = len(data) + 22 + len(trailing)
    # The fake EOCD sits before the central directory, but its declared comment
    # length makes it end exactly at EOF. The old preflight preferred it over the
    # later real EOCD that zipfile actually parses.
    fake_comment_length = total_length - cd_offset - 22
    assert 0 <= fake_comment_length <= 0xFFFF
    fake_eocd = _make_eocd(1, 1, 0, comment_length=fake_comment_length)
    tampered = data[:cd_offset] + fake_eocd + data[cd_offset:] + trailing
    path = tmp_path / "eocd-differential.zip"
    path.write_bytes(tampered)
    _forbid_zipfile_open(monkeypatch)
    result = ScanEngine(config_with(max_archive_entries=5)).scan_file(path)
    assert result["verdict"] != "ERROR"
    assert "ARCHIVE_RESOURCE_LIMIT" in finding_ids(result)
    assert result["metadata"]["archives"][0]["entries"] == 50
    assert any("50 entries" in limitation for limitation in result["limitations"])


def test_zip64_locator_is_honored_when_eocd_has_no_sentinel(tmp_path, monkeypatch):
    data, cd_end, cd_size, cd_offset = _build_entry_zip(50)
    assert cd_offset + cd_size == cd_end
    zip64_record = struct.pack(
        "<4sQHHIIQQQQ",
        b"PK\x06\x06",
        44,
        45,
        45,
        0,
        0,
        50,
        50,
        cd_size,
        cd_offset,
    )
    locator = struct.pack("<IIQI", 0x07064B50, 0, cd_end, 1)
    # Non-sentinel EOCD claims a tiny harmless directory, while the zipfile-
    # honored Zip64 record describes all 50 entries.
    lying_eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, 1, 0, 0)
    tampered = data[:cd_end] + zip64_record + locator + lying_eocd
    path = tmp_path / "zip64-differential.zip"
    path.write_bytes(tampered)
    _forbid_zipfile_open(monkeypatch)
    result = ScanEngine(config_with(max_archive_entries=5)).scan_file(path)
    assert result["verdict"] != "ERROR"
    assert "ARCHIVE_RESOURCE_LIMIT" in finding_ids(result)
    assert result["metadata"]["archives"][0]["entries"] == 50
    assert any("50 entries" in limitation for limitation in result["limitations"])


def test_valid_zip64_locator_with_prepended_data_is_supported():
    data, cd_end, cd_size, cd_offset = _build_entry_zip(3)
    prefix = b"PREPENDED-DATA"
    record_offset = cd_end + len(prefix)
    shifted_cd_offset = cd_offset + len(prefix)
    zip64_record = struct.pack(
        "<4sQHHIIQQQQ",
        b"PK\x06\x06",
        44,
        45,
        45,
        0,
        0,
        3,
        3,
        cd_size,
        shifted_cd_offset,
    )
    locator = struct.pack("<IIQI", 0x07064B50, 0, record_offset, 1)
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0)
    info = preflight_zip(
        io.BytesIO(prefix + data[:cd_end] + zip64_record + locator + eocd), max_entries=100
    )
    assert info is not None
    assert info.zip64 is True
    assert info.entries == 3
    assert info.cd_size == cd_size
    assert info.cd_offset == shifted_cd_offset
