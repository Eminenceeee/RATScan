"""Verified local signature-pack updates.

RATScan never downloads detection content automatically and never executes
anything from a pack. An update is applied only when the user runs
``ratscan rules update`` explicitly. Every file is validated and its SHA-256
must match the pack manifest. URL sources require the manifest SHA-256 so
the manifest itself can be authenticated before its file list is trusted.

HTTPS fetching validates every redirect destination, rejects non-HTTPS
schemes and non-public IP addresses, resolves DNS once per hop and pins the
connection to the validated address so DNS rebinding cannot redirect the
request to a private or link-local host.
"""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import tempfile
import time
import urllib.parse
import uuid
from dataclasses import dataclass
from datetime import UTC
from pathlib import Path
from typing import Any

from ratscan.config import data_dir
from ratscan.intel import parse_intel
from ratscan.rules import RuleValidationError, parse_rule, run_rule_tests

MAX_MANIFEST_BYTES = 1024 * 1024
MAX_PACK_FILE_BYTES = 4 * 1024 * 1024
MAX_PACK_FILES = 256
MAX_PACK_TOTAL_BYTES = 32 * 1024 * 1024
MAX_REDIRECTS = 5
READ_CHUNK_BYTES = 64 * 1024
FETCH_TIMEOUT_SECONDS = 20.0
MAX_FETCH_SECONDS = 45.0
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})

_RULE_FILE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,126}\.json$")
_WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{index}" for index in range(1, 10)),
        *(f"LPT{index}" for index in range(1, 10)),
    }
)


class UpdateError(RuntimeError):
    """Raised when a signature pack cannot be verified or installed."""


@dataclass(frozen=True)
class _HopResult:
    status: int
    location: str | None = None
    body: bytes = b""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_public_ip(address: str) -> bool:
    """Return True only for globally routable unicast addresses."""
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return False
    candidates = [ip]
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        candidates.append(mapped)
    for candidate in candidates:
        if not candidate.is_global:
            return False
        if (
            candidate.is_private
            or candidate.is_loopback
            or candidate.is_link_local
            or candidate.is_multicast
            or candidate.is_reserved
            or candidate.is_unspecified
        ):
            return False
    return True


def _resolve_public_addresses(host: str, port: int) -> list[str]:
    lowered = host.lower().strip("[]").rstrip(".")
    if lowered == "localhost" or lowered.endswith(".localhost"):
        raise UpdateError(f"Blocked non-public destination host: {host}")
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, OSError, UnicodeError) as exc:
        raise UpdateError(f"Could not resolve host {host}: {exc}") from exc
    addresses: list[str] = []
    for family, _socktype, _proto, _canonname, sockaddr in infos:
        if family not in (socket.AF_INET, socket.AF_INET6):
            continue
        raw = str(sockaddr[0])
        if not _is_public_ip(raw):
            raise UpdateError(f"Blocked non-public network destination for {host}: {raw}")
        if raw not in addresses:
            addresses.append(raw)
    if not addresses:
        raise UpdateError(f"Host {host} did not resolve to a public IP address.")
    return addresses


def _validate_https_url(url: str) -> tuple[urllib.parse.SplitResult, str, int]:
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise UpdateError("URLs with control characters are not allowed for rule updates.")
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except ValueError as exc:
        raise UpdateError(f"Invalid URL for rule updates: {url}") from exc
    if parsed.scheme.lower() != "https":
        raise UpdateError(f"Only HTTPS URLs are allowed for rule updates: {url}")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise UpdateError("URLs with embedded credentials are not allowed for rule updates.")
    host = parsed.hostname
    if not host:
        raise UpdateError(f"URL has no host: {url}")
    if port is None:
        port = 443
    if not 1 <= port <= 65535:
        raise UpdateError(f"URL port is out of range: {url}")
    return parsed, host, port


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection that dials a pre-validated IP address.

    TLS certificate and hostname verification still uses the original host
    name, so the connection cannot be redirected by a second DNS answer.
    """

    def __init__(self, host: str, port: int, *, pinned_address: str, timeout: float) -> None:
        super().__init__(host, port=port, timeout=timeout, context=ssl.create_default_context())
        self._pinned_address = pinned_address

    def connect(self) -> None:
        sock: socket.socket | None = None
        try:
            sock = socket.create_connection((self._pinned_address, self.port), self.timeout)
            peer = sock.getpeername()
            peer_host = str(peer[0]) if isinstance(peer, tuple) and peer else ""
            if peer_host and not _is_public_ip(peer_host):
                raise OSError("Connected peer address is not a public address")
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
        except OSError:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            raise


def _request_once(
    parsed: urllib.parse.SplitResult,
    host: str,
    port: int,
    addresses: list[str],
    max_bytes: int,
    timeout: float,
    deadline: float | None = None,
) -> _HopResult:
    start = time.monotonic()
    if deadline is None:
        deadline = start + timeout
    if deadline - start <= 0:
        raise UpdateError(f"Timed out downloading from {host}")
    connect_timeout = max(0.05, min(timeout, deadline - start))
    connection = _PinnedHTTPSConnection(
        host, port, pinned_address=addresses[0], timeout=connect_timeout
    )
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    try:
        connection.request(
            "GET",
            path,
            headers={
                "User-Agent": "RATScan-updater",
                "Accept-Encoding": "identity",
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        status = response.status
        location = response.getheader("Location")
        if status in REDIRECT_STATUSES:
            return _HopResult(status=status, location=location, body=b"")
        if status != 200:
            raise UpdateError(f"Unexpected HTTP status {status} from {host}")
        declared_header = response.getheader("Content-Length")
        if declared_header is not None:
            try:
                declared = int(declared_header)
            except ValueError:
                declared = -1
            if declared > max_bytes:
                raise UpdateError(f"Downloaded file exceeds the size limit: {host}")
        # Read in bounded chunks so a slow server cannot hold the transfer open
        # past the caller's absolute deadline. read1() uses at most one socket
        # read per call, so the per-chunk socket timeout bounds each wait.
        reader = getattr(response, "read1", None)
        if not callable(reader):
            reader = response.read
        chunks: list[bytes] = []
        total = 0
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise UpdateError(f"Timed out downloading from {host}")
            sock = getattr(connection, "sock", None)
            set_timeout = getattr(sock, "settimeout", None)
            if callable(set_timeout):
                try:
                    set_timeout(max(0.05, min(timeout, remaining)))
                except OSError:
                    pass
            amount = min(READ_CHUNK_BYTES, max_bytes + 1 - total)
            chunk = reader(amount)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > max_bytes:
                raise UpdateError(f"Downloaded file exceeds the size limit: {host}")
        return _HopResult(status=status, body=b"".join(chunks))
    except UpdateError:
        raise
    except (OSError, http.client.HTTPException, ssl.SSLError, ValueError) as exc:
        raise UpdateError(f"Could not download from {host}: {type(exc).__name__}: {exc}") from exc
    finally:
        close = getattr(connection, "close", None)
        if callable(close):
            try:
                close()
            except Exception:  # noqa: BLE001 - cleanup must not mask the real error
                pass


def _fetch_url(url: str, max_bytes: int) -> bytes:
    deadline = time.monotonic() + MAX_FETCH_SECONDS
    current = url
    visited: set[str] = set()
    for hop in range(MAX_REDIRECTS + 1):
        parsed, host, port = _validate_https_url(current)
        addresses = _resolve_public_addresses(host, port)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise UpdateError(f"Timed out downloading {current}")
        result = _request_once(
            parsed,
            host,
            port,
            addresses,
            max_bytes,
            min(FETCH_TIMEOUT_SECONDS, remaining),
            deadline=deadline,
        )
        if result.status in REDIRECT_STATUSES:
            location = (result.location or "").strip()
            if not location:
                raise UpdateError(f"Redirect response from {host} has no Location header.")
            if any(ord(ch) < 32 or ord(ch) == 127 for ch in location):
                raise UpdateError("Redirect location contains control characters.")
            next_url = urllib.parse.urljoin(current, location)
            if next_url in visited or next_url == current:
                raise UpdateError("Redirect loop detected while downloading rule pack.")
            visited.add(current)
            if hop >= MAX_REDIRECTS:
                raise UpdateError(
                    f"Too many redirects (limit {MAX_REDIRECTS}) while downloading rule pack."
                )
            try:
                next_scheme = urllib.parse.urlsplit(next_url).scheme.lower()
            except ValueError as exc:
                raise UpdateError(f"Invalid redirect URL: {next_url}") from exc
            if next_scheme != "https":
                raise UpdateError(f"Refusing redirect to non-HTTPS URL: {next_url}")
            current = next_url
            continue
        if result.status != 200:
            raise UpdateError(f"Unexpected HTTP status {result.status} from {host}")
        if len(result.body) > max_bytes:
            raise UpdateError(f"Downloaded file exceeds the size limit: {current}")
        return result.body
    raise UpdateError(f"Too many redirects (limit {MAX_REDIRECTS}) while downloading rule pack.")


def _resolve_member_path(relative: str) -> str:
    if not isinstance(relative, str):
        raise UpdateError("Pack manifest file paths must be strings.")
    normalized = relative.replace("\\", "/").strip()
    if not normalized or normalized.startswith("/"):
        raise UpdateError(f"Unsafe path in pack manifest: {relative!r}")
    if any(part in ("", ".", "..") for part in normalized.split("/")):
        raise UpdateError(f"Unsafe path in pack manifest: {relative!r}")
    if normalized == "intel.json":
        return "intel.json"
    parts = normalized.split("/")
    if len(parts) == 2 and parts[0] == "rules" and _RULE_FILE_NAME_RE.match(parts[1]):
        name = parts[1]
        stem = name[: -len(".json")]
        if stem.split(".", 1)[0].upper() in _WINDOWS_RESERVED_NAMES:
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
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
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
    seen_paths: set[str] = set()
    rule_files: list[str] = []
    total_bytes = 0
    for entry in manifest["files"]:
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("path"), str)
            or not isinstance(entry.get("sha256"), str)
        ):
            raise UpdateError("Each manifest file entry needs 'path' and 'sha256'.")
        relative = entry["path"]
        installed_path = _resolve_member_path(relative)
        if installed_path in seen_paths:
            raise UpdateError(f"Duplicate file path in pack manifest: {relative}")
        seen_paths.add(installed_path)
        data = file_loader(relative)
        total_bytes += len(data)
        if total_bytes > MAX_PACK_TOTAL_BYTES:
            raise UpdateError("Pack files exceed the total size limit.")
        digest = _sha256(data)
        if digest != entry["sha256"].strip().lower():
            raise UpdateError(
                f"SHA-256 mismatch for {relative}: expected {entry['sha256']}, got {digest}"
            )
        if installed_path.endswith(".json") and installed_path.startswith("rules/"):
            try:
                raw = json.loads(data.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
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
            except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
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
    try:
        source_scheme = urllib.parse.urlsplit(source).scheme.lower()
    except ValueError:
        source_scheme = ""
    is_url = source_scheme in ("http", "https")
    if is_url:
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
        resolved_root = source_root.resolve()
        manifest_path = source_root / "manifest.json"
        if not manifest_path.is_file():
            raise UpdateError(f"Manifest not found: {manifest_path}")
        try:
            manifest_path.resolve().relative_to(resolved_root)
        except (OSError, ValueError) as exc:
            raise UpdateError("Manifest escapes the source directory.") from exc
        if manifest_path.stat().st_size > MAX_MANIFEST_BYTES:
            raise UpdateError("Manifest exceeds size limit.")
        manifest_bytes = manifest_path.read_bytes()
        manifest = _load_manifest(manifest_bytes, expected_sha256, "local")
        loader = lambda relative: _read_local_file(source_root, relative)  # noqa: E731
        source_label = str(resolved_root)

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
            backup = target_root / f".backup-rules-{os.getpid()}-{uuid.uuid4().hex}"
            if backup.exists():
                raise UpdateError("Could not allocate a backup path for the previous rule pack.")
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
    except UpdateError:
        if backup is not None and backup.exists() and not rules_target.exists():
            try:
                backup.replace(rules_target)
            except OSError:
                pass
        shutil.rmtree(staging, ignore_errors=True)
        raise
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
