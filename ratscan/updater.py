"""Verified local signature-pack updates.

RATScan never downloads detection content automatically and never executes
anything from a pack. An update is applied only when the user runs
``ratscan rules update`` explicitly. Every file is validated and its SHA-256
must match the pack manifest. URL sources require the manifest SHA-256 so
the manifest itself can be authenticated before its file list is trusted.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC
from pathlib import Path
from typing import Any

from ratscan.config import data_dir
from ratscan.intel import parse_intel
from ratscan.rules import RuleValidationError, parse_rule, run_rule_tests

MAX_MANIFEST_BYTES = 1024 * 1024
MAX_PACK_FILE_BYTES = 4 * 1024 * 1024
MAX_PACK_FILES = 256


class UpdateError(RuntimeError):
    """Raised when a signature pack cannot be verified or installed."""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_https(url: str) -> bool:
    parsed = urllib.parse.urlsplit(url)
    return parsed.scheme == "https" and bool(parsed.netloc)


def _fetch_url(url: str, max_bytes: int) -> bytes:
    if not _is_https(url):
        raise UpdateError(f"Only HTTPS URLs are allowed for rule updates: {url}")
    request = urllib.request.Request(url, headers={"User-Agent": "RATScan-updater"})
    try:
        with urllib.request.urlopen(request, timeout=20) as response:  # noqa: S310 - scheme validated as https
            data = response.read(max_bytes + 1)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise UpdateError(f"Could not download {url}: {exc}") from exc
    if len(data) > max_bytes:
        raise UpdateError(f"Downloaded file exceeds the size limit: {url}")
    return data


def _resolve_member_path(relative: str) -> str:
    normalized = relative.replace("\\", "/").strip()
    if not normalized or normalized.startswith("/") or ".." in normalized.split("/"):
        raise UpdateError(f"Unsafe path in pack manifest: {relative!r}")
    if normalized == "intel.json":
        return "intel.json"
    parts = normalized.split("/")
    if len(parts) == 2 and parts[0] == "rules" and parts[1].endswith(".json"):
        name = parts[1]
        if not name or name.startswith("."):
            raise UpdateError(f"Unsafe rule file name: {relative!r}")
        return f"rules/{name}"
    raise UpdateError(
        f"Unsupported pack file path: {relative!r} (allowed: rules/<name>.json, intel.json)"
    )


def _load_manifest(source_bytes: bytes, expected_sha256: str | None, label: str) -> dict[str, Any]:
    if expected_sha256:
        actual = _sha256(source_bytes)
        if actual.lower() != expected_sha256.strip().lower():
            raise UpdateError(
                f"Manifest integrity check failed for {label}: expected {expected_sha256}, got {actual}"
            )
    elif label != "local":
        raise UpdateError(
            "A URL rules update requires --sha256 of the manifest for integrity verification."
        )
    try:
        manifest = json.loads(source_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise UpdateError(f"Manifest is not valid JSON: {exc}") from exc
    if not isinstance(manifest, dict):
        raise UpdateError("Manifest root must be a JSON object.")
    files = manifest.get("files")
    if not isinstance(files, list) or not files:
        raise UpdateError("Manifest must list at least one file.")
    if len(files) > MAX_PACK_FILES:
        raise UpdateError("Manifest lists too many files.")
    return manifest


def _read_local_file(source_root: Path, relative: str) -> bytes:
    target = (source_root / relative).resolve()
    try:
        target.relative_to(source_root.resolve())
    except ValueError as exc:
        raise UpdateError(f"Pack file escapes the source directory: {relative}") from exc
    if not target.is_file():
        raise UpdateError(f"Pack file is missing: {relative}")
    if target.stat().st_size > MAX_PACK_FILE_BYTES:
        raise UpdateError(f"Pack file exceeds size limit: {relative}")
    return target.read_bytes()


def _validate_pack_files(
    manifest: dict[str, Any], file_loader
) -> tuple[dict[str, bytes], dict[str, Any]]:
    installed: dict[str, bytes] = {}
    parsed_rules: list[Any] = []
    seen_rule_ids: set[str] = set()
    rule_files: list[str] = []
    for entry in manifest["files"]:
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("path"), str)
            or not isinstance(entry.get("sha256"), str)
        ):
            raise UpdateError("Each manifest file entry needs 'path' and 'sha256'.")
        relative = entry["path"]
        installed_path = _resolve_member_path(relative)
        data = file_loader(relative)
        digest = _sha256(data)
        if digest != entry["sha256"].strip().lower():
            raise UpdateError(
                f"SHA-256 mismatch for {relative}: expected {entry['sha256']}, got {digest}"
            )
        if installed_path.endswith(".json") and installed_path.startswith("rules/"):
            try:
                raw = json.loads(data.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise UpdateError(f"Rule file {relative} is not valid JSON: {exc}") from exc
            documents = raw if isinstance(raw, list) else [raw]
            for document in documents:
                try:
                    rule = parse_rule(document, origin="update")
                except RuleValidationError as exc:
                    raise UpdateError(f"Invalid rule in {relative}: {exc}") from exc
                if rule.rule_id in seen_rule_ids:
                    raise UpdateError(f"Duplicate rule id in pack: {rule.rule_id}")
                seen_rule_ids.add(rule.rule_id)
                parsed_rules.append(rule)
            rule_files.append(relative)
        elif installed_path == "intel.json":
            try:
                raw = json.loads(data.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise UpdateError(f"intel.json is not valid JSON: {exc}") from exc
            try:
                parse_intel(raw, origin=str(manifest.get("source", "pack")))
            except ValueError as exc:
                raise UpdateError(f"Invalid intel.json: {exc}") from exc
        else:
            raise UpdateError(f"Unsupported file in pack: {relative}")
        installed[installed_path] = data
    if not rule_files:
        raise UpdateError("Pack contains no rule files.")
    failing = run_rule_tests(parsed_rules)
    if failing:
        raise UpdateError("Pack rule self-test failed: " + "; ".join(failing[:5]))
    return installed, manifest


def update_from_source(
    source: str,
    *,
    expected_sha256: str | None = None,
    data_dir_override: Path | None = None,
) -> dict[str, Any]:
    """Verify and install a signature pack from a local directory or HTTPS URL."""
    target_root = data_dir_override or data_dir()
    url = source.startswith(("https://", "http://"))
    if url:
        manifest_url = (
            source if source.endswith("manifest.json") else source.rstrip("/") + "/manifest.json"
        )
        manifest_bytes = _fetch_url(manifest_url, MAX_MANIFEST_BYTES)
        manifest = _load_manifest(manifest_bytes, expected_sha256, manifest_url)

        def loader(relative: str) -> bytes:
            file_url = urllib.parse.urljoin(manifest_url, relative)
            return _fetch_url(file_url, MAX_PACK_FILE_BYTES)

        source_label = manifest_url
    else:
        source_root = Path(source).expanduser()
        if not source_root.is_dir():
            raise UpdateError(f"Update source must be a directory or HTTPS manifest URL: {source}")
        manifest_path = source_root / "manifest.json"
        if not manifest_path.is_file():
            raise UpdateError(f"Manifest not found: {manifest_path}")
        if manifest_path.stat().st_size > MAX_MANIFEST_BYTES:
            raise UpdateError("Manifest exceeds size limit.")
        manifest_bytes = manifest_path.read_bytes()
        manifest = _load_manifest(manifest_bytes, expected_sha256, "local")
        loader = lambda relative: _read_local_file(source_root, relative)  # noqa: E731
        source_label = str(source_root.resolve())

    installed, manifest = _validate_pack_files(manifest, loader)
    rules_version = str(manifest.get("rules_version") or manifest.get("pack_version") or "")
    if not rules_version:
        raise UpdateError("Manifest is missing 'rules_version'.")

    # Stage everything first so a failure leaves the current pack untouched.
    try:
        target_root.mkdir(parents=True, exist_ok=True)
        staging = Path(tempfile.mkdtemp(prefix=".update-", dir=target_root))
    except OSError as exc:
        raise UpdateError(f"Cannot prepare update directory: {exc}") from exc
    backup: Path | None = None
    rules_target = target_root / "rules"
    try:
        staged_rules = staging / "rules"
        staged_rules.mkdir()
        for relative, data in installed.items():
            if relative.startswith("rules/"):
                (staged_rules / relative.split("/", 1)[1]).write_bytes(data)
        if "intel.json" in installed:
            (staging / "intel.json").write_bytes(installed["intel.json"])
        install_manifest = {
            "schema_version": str(manifest.get("schema_version", "1.0")),
            "pack_version": str(manifest.get("pack_version", rules_version)),
            "rules_version": rules_version,
            "source": source_label,
            "manifest_sha256": _sha256(manifest_bytes),
            "installed_at": _utc_now(),
            "files": [
                {"path": relative, "sha256": _sha256(data)}
                for relative, data in sorted(installed.items())
            ],
        }
        (staging / "installed_manifest.json").write_text(
            json.dumps(install_manifest, indent=2) + "\n", encoding="utf-8"
        )
        if rules_target.exists():
            backup = target_root / f".backup-rules-{os.getpid()}"
            if backup.exists():
                shutil.rmtree(backup)
            rules_target.replace(backup)
        staged_rules.replace(rules_target)
        if "intel.json" in installed:
            os.replace(staging / "intel.json", target_root / "intel.json")
        os.replace(staging / "installed_manifest.json", target_root / "installed_manifest.json")
    except OSError as exc:
        if backup is not None and backup.exists() and not rules_target.exists():
            try:
                backup.replace(rules_target)
            except OSError:
                pass
        shutil.rmtree(staging, ignore_errors=True)
        raise UpdateError(f"Could not install the rule pack: {exc}") from exc
    finally:
        if backup is not None and backup.exists():
            shutil.rmtree(backup, ignore_errors=True)
        shutil.rmtree(staging, ignore_errors=True)

    return {
        "rules_version": rules_version,
        "pack_version": str(manifest.get("pack_version", rules_version)),
        "source": source_label,
        "manifest_sha256": _sha256(manifest_bytes),
        "installed_files": sorted(installed),
        "rules_installed": sum(1 for path in installed if path.startswith("rules/")),
        "intel_installed": "intel.json" in installed,
        "target_directory": str(target_root),
    }


def _utc_now() -> str:
    from datetime import datetime

    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
