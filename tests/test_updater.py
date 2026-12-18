from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

import ratscan.updater as updater
from ratscan.rules import parse_rule
from ratscan.updater import UpdateError, update_from_source


def rule_doc(rule_id: str = "TEST-PACK-001", **overrides):
    doc = {
        "id": rule_id,
        "name": "Pack test rule",
        "category": "test",
        "description": "Test rule from an update pack.",
        "severity": "LOW",
        "confidence": "MEDIUM",
        "conditions": {"signal": "pack.signal"},
        "evidence_required": ["pack.signal"],
        "remediation": "No action.",
        "tests": [
            {"name": "positive", "expect": True, "signals": ["pack.signal"]},
            {"name": "negative", "expect": False, "signals": []},
        ],
    }
    doc.update(overrides)
    return doc


def make_pack(
    root: Path,
    *,
    rules: dict[str, list[dict]] | None = None,
    intel: dict | None = None,
    version: str = "2027.1.0",
):
    root.mkdir(parents=True, exist_ok=True)
    files = []
    rules = rules if rules is not None else {"pack.json": [rule_doc()]}
    (root / "rules").mkdir(exist_ok=True)
    for name, docs in rules.items():
        data = json.dumps(docs if len(docs) > 1 else docs[0], indent=2).encode("utf-8")
        (root / "rules" / name).write_bytes(data)
        files.append({"path": f"rules/{name}", "sha256": hashlib.sha256(data).hexdigest()})
    if intel is not None:
        data = json.dumps(intel).encode("utf-8")
        (root / "intel.json").write_bytes(data)
        files.append({"path": "intel.json", "sha256": hashlib.sha256(data).hexdigest()})
    manifest = {
        "schema_version": "1.0",
        "pack_version": version,
        "rules_version": version,
        "files": files,
    }
    (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return root


def test_local_pack_update_installs_atomically(tmp_path):
    pack = make_pack(
        tmp_path / "pack",
        rules={"a.json": [rule_doc("TEST-PACK-001")], "b.json": [rule_doc("TEST-PACK-002")]},
        intel={"schema_version": "1.0", "source": "test", "domains": {}},
    )
    target = tmp_path / "data"
    result = update_from_source(str(pack), data_dir_override=target)
    assert result["rules_version"] == "2027.1.0"
    assert result["rules_installed"] == 2
    assert result["intel_installed"] is True
    assert sorted(p.name for p in (target / "rules").iterdir()) == ["a.json", "b.json"]
    installed = json.loads((target / "installed_manifest.json").read_text(encoding="utf-8"))
    assert installed["rules_version"] == "2027.1.0"
    assert (
        installed["manifest_sha256"]
        == hashlib.sha256((pack / "manifest.json").read_bytes()).hexdigest()
    )
    assert all(
        isinstance(entry, dict) and len(entry["sha256"]) == 64 for entry in installed["files"]
    )
    assert list(target.glob(".update-*")) == []
    assert list(target.glob(".backup-*")) == []


def test_update_preserves_intel_when_pack_has_none(tmp_path):
    target = tmp_path / "data"
    (target / "rules").mkdir(parents=True)
    (target / "rules" / "old.json").write_text("[]", encoding="utf-8")
    (target / "intel.json").write_text(
        '{"schema_version": "1.0", "source": "kept", "domains": {}}', encoding="utf-8"
    )
    pack = make_pack(tmp_path / "pack")
    update_from_source(str(pack), data_dir_override=target)
    assert [p.name for p in (target / "rules").iterdir()] == ["pack.json"]
    assert json.loads((target / "intel.json").read_text(encoding="utf-8"))["source"] == "kept"


def test_tampered_file_is_rejected_without_installing(tmp_path):
    pack = make_pack(tmp_path / "pack")
    (pack / "rules" / "pack.json").write_text(
        json.dumps(rule_doc(name="Tampered")), encoding="utf-8"
    )
    target = tmp_path / "data"
    with pytest.raises(UpdateError, match="SHA-256 mismatch"):
        update_from_source(str(pack), data_dir_override=target)
    assert not (target / "rules").exists()


def test_manifest_checksum_required_for_local_when_given(tmp_path):
    pack = make_pack(tmp_path / "pack")
    target = tmp_path / "data"
    with pytest.raises(UpdateError, match="integrity check failed"):
        update_from_source(str(pack), expected_sha256="0" * 64, data_dir_override=target)
    digest = hashlib.sha256((pack / "manifest.json").read_bytes()).hexdigest()
    result = update_from_source(str(pack), expected_sha256=digest, data_dir_override=target)
    assert result["rules_version"] == "2027.1.0"


def test_pack_without_rules_version_is_rejected(tmp_path):
    pack = make_pack(tmp_path / "pack")
    manifest = json.loads((pack / "manifest.json").read_text(encoding="utf-8"))
    manifest.pop("rules_version")
    manifest.pop("pack_version")
    (pack / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(UpdateError, match="rules_version"):
        update_from_source(str(pack), data_dir_override=tmp_path / "data")


@pytest.mark.parametrize(
    "bad_path",
    [
        "../evil.json",
        "rules/../evil.json",
        "/etc/passwd",
        "rules/sub/x.json",
        "rules/.hidden.json",
        "other.json",
        "rules/x.txt",
    ],
)
def test_unsafe_or_unsupported_paths_are_rejected(tmp_path, bad_path):
    pack = make_pack(tmp_path / "pack")
    manifest = json.loads((pack / "manifest.json").read_text(encoding="utf-8"))
    manifest["files"][0]["path"] = bad_path
    (pack / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(UpdateError):
        update_from_source(str(pack), data_dir_override=tmp_path / "data")


def test_manifest_must_be_valid_and_nonempty(tmp_path):
    pack = tmp_path / "pack"
    pack.mkdir()
    (pack / "manifest.json").write_text("{bad", encoding="utf-8")
    with pytest.raises(UpdateError, match="not valid JSON"):
        update_from_source(str(pack), data_dir_override=tmp_path / "data")
    (pack / "manifest.json").write_text(json.dumps({"files": []}), encoding="utf-8")
    with pytest.raises(UpdateError, match="at least one file"):
        update_from_source(str(pack), data_dir_override=tmp_path / "data")


def test_pack_failing_rule_self_test_is_rejected(tmp_path):
    bad = rule_doc()
    bad["tests"] = [{"name": "wrong expectation", "expect": True, "signals": []}]
    pack = make_pack(tmp_path / "pack", rules={"bad.json": [bad]})
    target = tmp_path / "data"
    with pytest.raises(UpdateError, match="self-test failed"):
        update_from_source(str(pack), data_dir_override=target)
    assert not (target / "rules").exists()


def test_pack_with_invalid_rule_and_duplicate_ids_rejected(tmp_path):
    pack = make_pack(tmp_path / "pack", rules={"bad.json": [rule_doc(severity="EXTREME")]})
    with pytest.raises(UpdateError, match="Invalid rule"):
        update_from_source(str(pack), data_dir_override=tmp_path / "data")
    dup = make_pack(
        tmp_path / "dup",
        rules={"a.json": [rule_doc("TEST-DUP-001")], "b.json": [rule_doc("TEST-DUP-001")]},
    )
    with pytest.raises(UpdateError, match="Duplicate rule id"):
        update_from_source(str(dup), data_dir_override=tmp_path / "data")


def test_pack_with_invalid_intel_or_no_rules_rejected(tmp_path):
    pack = make_pack(tmp_path / "pack", intel={"schema_version": "1.0", "domains": "not-a-list"})
    with pytest.raises(UpdateError, match="Invalid intel.json"):
        update_from_source(str(pack), data_dir_override=tmp_path / "data")
    intel_only = tmp_path / "intel-only"
    intel_only.mkdir()
    (intel_only / "intel.json").write_text(
        '{"schema_version": "1.0", "source": "x", "domains": {}}', encoding="utf-8"
    )
    data = (intel_only / "intel.json").read_bytes()
    manifest = {
        "rules_version": "1",
        "files": [{"path": "intel.json", "sha256": hashlib.sha256(data).hexdigest()}],
    }
    (intel_only / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(UpdateError, match="no rule files"):
        update_from_source(str(intel_only), data_dir_override=tmp_path / "data")


def test_source_validation(tmp_path):
    with pytest.raises(UpdateError, match="directory or HTTPS"):
        update_from_source(str(tmp_path / "missing"), data_dir_override=tmp_path / "data")
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(UpdateError, match="Manifest not found"):
        update_from_source(str(empty), data_dir_override=tmp_path / "data")
    with pytest.raises(UpdateError, match="Only HTTPS"):
        update_from_source(
            "http://example.invalid/manifest.json", data_dir_override=tmp_path / "data"
        )


def test_url_update_requires_manifest_hash_and_verifies(tmp_path, monkeypatch):
    pack = make_pack(tmp_path / "pack")
    manifest_bytes = (pack / "manifest.json").read_bytes()
    rule_bytes = (pack / "rules" / "pack.json").read_bytes()
    calls: list[str] = []

    def fake_fetch(url: str, max_bytes: int) -> bytes:
        calls.append(url)
        if url.endswith("/manifest.json"):
            return manifest_bytes
        if url.endswith("/rules/pack.json"):
            return rule_bytes
        raise UpdateError(f"unexpected URL {url}")

    monkeypatch.setattr(updater, "_fetch_url", fake_fetch)
    with pytest.raises(UpdateError, match="requires --sha256"):
        update_from_source("https://example.invalid/pack", data_dir_override=tmp_path / "data")
    assert calls == ["https://example.invalid/pack/manifest.json"]
    digest = hashlib.sha256(manifest_bytes).hexdigest()
    target = tmp_path / "data"
    result = update_from_source(
        "https://example.invalid/pack", expected_sha256=digest, data_dir_override=target
    )
    assert result["rules_version"] == "2027.1.0"
    assert calls == [
        "https://example.invalid/pack/manifest.json",
        "https://example.invalid/pack/manifest.json",
        "https://example.invalid/pack/rules/pack.json",
    ]
    assert (target / "rules" / "pack.json").is_file()


def test_parsed_pack_rules_are_valid_for_runtime():
    rule = parse_rule(rule_doc())
    assert rule.rule_id == "TEST-PACK-001"
