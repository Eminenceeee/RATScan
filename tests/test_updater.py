from __future__ import annotations

import hashlib
import json
import os
import socket
import urllib.parse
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


# ---------------------------------------------------------------------------
# Updater network hardening: redirects, private networks and DNS pinning
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("address", ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"])
def test_public_ip_addresses_are_allowed(address):
    assert updater._is_public_ip(address) is True


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.10",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "192.0.2.1",
        "198.18.0.1",
        "::1",
        "fc00::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "ff02::1",
        "not-an-ip",
        "",
    ],
)
def test_non_public_ip_addresses_are_blocked(address):
    assert updater._is_public_ip(address) is False


def test_resolve_public_addresses_blocks_localhost_and_mixed_answers(monkeypatch):
    with pytest.raises(UpdateError, match="non-public"):
        updater._resolve_public_addresses("localhost", 443)
    monkeypatch.setattr(
        updater.socket,
        "getaddrinfo",
        lambda *args, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 443)),
        ],
    )
    with pytest.raises(UpdateError, match="non-public"):
        updater._resolve_public_addresses("cdn.example", 443)


def test_resolve_public_addresses_rejects_dns_failure(monkeypatch):
    def fail(*args, **kwargs):
        raise socket.gaierror("no such host")

    monkeypatch.setattr(updater.socket, "getaddrinfo", fail)
    with pytest.raises(UpdateError, match="Could not resolve"):
        updater._resolve_public_addresses("missing.example", 443)


def _install_fake_requests(monkeypatch, responses):
    calls = []

    def fake_request_once(parsed, host, port, addresses, max_bytes, timeout, deadline=None):
        calls.append((host, parsed.path, tuple(addresses)))
        if not responses:
            raise AssertionError("unexpected request")
        item = responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    monkeypatch.setattr(updater, "_request_once", fake_request_once)
    return calls


@pytest.mark.parametrize(
    "url",
    [
        "http://1.1.1.1/manifest.json",
        "ftp://1.1.1.1/manifest.json",
        "https://user:pass@1.1.1.1/manifest.json",
        "https://1.1.1.1/\nInjected: 1",
        "https:///manifest.json",
        "https://1.1.1.1:99999/manifest.json",
    ],
)
def test_invalid_urls_are_rejected_before_network(url):
    with pytest.raises(UpdateError):
        updater._fetch_url(url, 1024)


def test_fetch_rejects_http_redirect_downgrade(monkeypatch):
    calls = _install_fake_requests(
        monkeypatch, [updater._HopResult(status=302, location="http://1.1.1.1/manifest.json")]
    )
    with pytest.raises(UpdateError, match="non-HTTPS"):
        updater._fetch_url("https://1.1.1.1/manifest.json", 1024)
    assert len(calls) == 1


@pytest.mark.parametrize(
    "location",
    [
        "https://127.0.0.1/manifest.json",
        "https://10.0.0.5/manifest.json",
        "https://172.16.0.1/manifest.json",
        "https://192.168.1.1/manifest.json",
        "https://169.254.169.254/latest/meta-data/",
        "https://100.64.0.1/manifest.json",
        "https://[::1]/manifest.json",
        "https://localhost/manifest.json",
        "https://0.0.0.0/manifest.json",
        "https://[::ffff:127.0.0.1]/manifest.json",
        "https://user:pass@1.1.1.1/manifest.json",
        "//127.0.0.1/manifest.json",
        "file:///etc/passwd",
        "https://1.1.1.1/ok\r\nX-Injected: 1",
    ],
)
def test_redirect_to_private_or_unsafe_destination_is_blocked(monkeypatch, location):
    calls = _install_fake_requests(monkeypatch, [updater._HopResult(status=302, location=location)])
    with pytest.raises(UpdateError):
        updater._fetch_url("https://1.1.1.1/manifest.json", 1024)
    assert len(calls) == 1


def test_fetch_follows_valid_https_redirect_to_public_host(monkeypatch):
    calls = _install_fake_requests(
        monkeypatch,
        [
            updater._HopResult(status=302, location="/pack/manifest.json"),
            updater._HopResult(status=200, body=b"ok"),
        ],
    )
    assert updater._fetch_url("https://1.1.1.1/start", 10) == b"ok"
    assert [call[1] for call in calls] == ["/start", "/pack/manifest.json"]
    assert calls[1][2] == ("1.1.1.1",)


def test_fetch_rejects_redirect_loop(monkeypatch):
    _install_fake_requests(
        monkeypatch, [updater._HopResult(status=302, location="https://1.1.1.1/start")]
    )
    with pytest.raises(UpdateError, match="loop"):
        updater._fetch_url("https://1.1.1.1/start", 1024)


def test_fetch_rejects_too_many_redirects(monkeypatch):
    responses = [
        updater._HopResult(status=302, location=f"/hop{index}")
        for index in range(updater.MAX_REDIRECTS + 1)
    ]
    calls = _install_fake_requests(monkeypatch, responses)
    with pytest.raises(UpdateError, match="Too many redirects"):
        updater._fetch_url("https://1.1.1.1/start", 1024)
    assert len(calls) == updater.MAX_REDIRECTS + 1


def test_fetch_rejects_missing_location_error_status_and_oversized_body(monkeypatch):
    _install_fake_requests(monkeypatch, [updater._HopResult(status=302, location=None)])
    with pytest.raises(UpdateError, match="no Location"):
        updater._fetch_url("https://1.1.1.1/start", 1024)
    _install_fake_requests(monkeypatch, [updater._HopResult(status=404, body=b"")])
    with pytest.raises(UpdateError, match="Unexpected HTTP status"):
        updater._fetch_url("https://1.1.1.1/start", 1024)
    _install_fake_requests(monkeypatch, [updater._HopResult(status=200, body=b"x" * 11)])
    with pytest.raises(UpdateError, match="size limit"):
        updater._fetch_url("https://1.1.1.1/start", 10)


def test_fetch_validates_resolved_address_once_and_pins_connection(monkeypatch):
    dns_calls = []

    def fake_getaddrinfo(host, port, *args, **kwargs):
        dns_calls.append(host)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(updater.socket, "getaddrinfo", fake_getaddrinfo)
    captured = {}

    class FakeResponse:
        status = 200

        def __init__(self):
            self._position = 0

        def getheader(self, name):
            return None

        def read(self, amount):
            chunk = b"manifest"[self._position : self._position + amount]
            self._position += len(chunk)
            return chunk

    class FakeConnection:
        def __init__(self, host, port, *, pinned_address, timeout):
            captured["host"] = host
            captured["pinned"] = pinned_address

        def request(self, method, path, headers=None):
            captured["path"] = path

        def getresponse(self):
            return FakeResponse()

        def close(self):
            captured["closed"] = True

    monkeypatch.setattr(updater, "_PinnedHTTPSConnection", FakeConnection)
    assert updater._fetch_url("https://rebind.example/manifest.json", 1024) == b"manifest"
    assert dns_calls == ["rebind.example"]
    assert captured["pinned"] == "93.184.216.34"
    assert captured["host"] == "rebind.example"
    assert captured["path"] == "/manifest.json"
    assert captured["closed"] is True


def test_pinned_connection_dials_pinned_ip_and_verifies_original_hostname(monkeypatch):
    events = {}

    class FakeSocket:
        def getpeername(self):
            return ("93.184.216.34", 443)

        def close(self):
            events["closed"] = True

    class FakeContext:
        def wrap_socket(self, sock, server_hostname=None):
            events["server_hostname"] = server_hostname
            return sock

    def fake_create_connection(address, timeout=None, *args, **kwargs):
        events["address"] = address
        events["timeout"] = timeout
        return FakeSocket()

    monkeypatch.setattr(updater.socket, "create_connection", fake_create_connection)
    connection = updater._PinnedHTTPSConnection(
        "rebind.example", 443, pinned_address="93.184.216.34", timeout=7.5
    )
    connection._context = FakeContext()
    connection.connect()
    assert events["address"] == ("93.184.216.34", 443)
    assert events["server_hostname"] == "rebind.example"
    assert connection.sock is not None


def test_pinned_connection_rejects_non_public_peer(monkeypatch):
    class FakeSocket:
        def __init__(self):
            self.closed = False

        def getpeername(self):
            return ("127.0.0.1", 443)

        def close(self):
            self.closed = True

    sock = FakeSocket()
    monkeypatch.setattr(updater.socket, "create_connection", lambda *args, **kwargs: sock)
    connection = updater._PinnedHTTPSConnection(
        "rebind.example", 443, pinned_address="93.184.216.34", timeout=5.0
    )
    with pytest.raises(OSError, match="not a public"):
        connection.connect()
    assert sock.closed is True


def test_request_once_uses_pinned_address_and_enforces_size_limit(monkeypatch):
    captured = {}

    class FakeResponse:
        def __init__(self, status, body=b"", length=None):
            self.status = status
            self._body = body
            self._length = length
            self._position = 0

        def getheader(self, name):
            return self._length if name == "Content-Length" else None

        def read(self, amount):
            captured.setdefault("read_amounts", []).append(amount)
            chunk = self._body[self._position : self._position + amount]
            self._position += len(chunk)
            return chunk

    def install(response):
        class FakeConnection:
            def __init__(self, host, port, *, pinned_address, timeout):
                captured["connection"] = (host, port, pinned_address, timeout)

            def request(self, method, path, headers=None):
                captured["request"] = (method, path, dict(headers or {}))

            def getresponse(self):
                return response

            def close(self):
                captured["closed"] = True

        monkeypatch.setattr(updater, "_PinnedHTTPSConnection", FakeConnection)

    parsed = urllib.parse.urlsplit("https://rebind.example/path?q=1")
    install(FakeResponse(200, body=b"abc"))
    result = updater._request_once(parsed, "rebind.example", 443, ["93.184.216.34"], 10, 5.0)
    assert result.body == b"abc"
    host, port, pinned, timeout = captured["connection"]
    assert (host, port, pinned) == ("rebind.example", 443, "93.184.216.34")
    assert 0 < timeout <= 5.0
    assert captured["request"][1] == "/path?q=1"
    assert captured["request"][2]["Accept-Encoding"] == "identity"
    assert captured["read_amounts"][0] == 11
    assert captured["closed"] is True

    install(FakeResponse(200, body=b"", length="100"))
    with pytest.raises(UpdateError, match="size limit"):
        updater._request_once(parsed, "rebind.example", 443, ["93.184.216.34"], 10, 5.0)

    install(FakeResponse(200, body=b"x" * 11))
    with pytest.raises(UpdateError, match="size limit"):
        updater._request_once(parsed, "rebind.example", 443, ["93.184.216.34"], 10, 5.0)


def test_request_once_enforces_absolute_deadline_during_body_read(monkeypatch):
    parsed = urllib.parse.urlsplit("https://rebind.example/path")

    class FakeResponse:
        status = 200

        def getheader(self, name):
            return None

        def read(self, amount):
            return b"data"

    class FakeConnection:
        def __init__(self, *args, **kwargs):
            self.sock = None

        def request(self, *args, **kwargs):
            pass

        def getresponse(self):
            return FakeResponse()

        def close(self):
            pass

    monkeypatch.setattr(updater, "_PinnedHTTPSConnection", FakeConnection)
    times = iter([0.0, 100.0])
    monkeypatch.setattr(updater.time, "monotonic", lambda: next(times))
    with pytest.raises(UpdateError, match="Timed out"):
        updater._request_once(
            parsed, "rebind.example", 443, ["93.184.216.34"], 10, 5.0, deadline=5.0
        )

    monkeypatch.setattr(updater.time, "monotonic", lambda: 10.0)
    with pytest.raises(UpdateError, match="Timed out"):
        updater._request_once(
            parsed, "rebind.example", 443, ["93.184.216.34"], 10, 5.0, deadline=5.0
        )


# ---------------------------------------------------------------------------
# Updater path and manifest handling
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "relative",
    [
        "rules/CON.json",
        "rules/NUL.json",
        "rules/com1.json",
        "rules/LPT9.json",
        "rules/con.backup.json",
        "rules/a:b.json",
        "rules/a*b.json",
        "rules/a?.json",
        "rules/a b.json",
        "rules/..json",
        "rules/sub/x.json",
        "rules/x.JSON",
        "rules//x.json",
        "rules/./x.json",
        "../rules/x.json",
    ],
)
def test_unsafe_rule_file_names_are_rejected(relative):
    with pytest.raises(UpdateError):
        updater._resolve_member_path(relative)


@pytest.mark.parametrize(
    ("relative", "expected"),
    [
        ("rules/pack.json", "rules/pack.json"),
        ("rules/pack-1.2_test.json", "rules/pack-1.2_test.json"),
        ("intel.json", "intel.json"),
    ],
)
def test_valid_rule_file_names_are_accepted(relative, expected):
    assert updater._resolve_member_path(relative) == expected


def test_duplicate_manifest_paths_are_rejected(tmp_path):
    pack = make_pack(tmp_path / "pack")
    manifest = json.loads((pack / "manifest.json").read_text(encoding="utf-8"))
    manifest["files"].append(dict(manifest["files"][0]))
    (pack / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(UpdateError, match="Duplicate file path"):
        update_from_source(str(pack), data_dir_override=tmp_path / "data")


def test_pack_total_size_limit_is_enforced(tmp_path, monkeypatch):
    pack = make_pack(tmp_path / "pack")
    monkeypatch.setattr(updater, "MAX_PACK_TOTAL_BYTES", 8)
    target = tmp_path / "data"
    with pytest.raises(UpdateError, match="total size limit"):
        update_from_source(str(pack), data_dir_override=target)
    assert not (target / "rules").exists()


def test_deeply_nested_rule_conditions_are_rejected(tmp_path):
    doc = rule_doc()
    condition = {"signal": "pack.signal"}
    for _ in range(20):
        condition = {"all": [condition]}
    doc["conditions"] = condition
    pack = make_pack(tmp_path / "pack", rules={"deep.json": [doc]})
    with pytest.raises(UpdateError, match="nested too deeply"):
        update_from_source(str(pack), data_dir_override=tmp_path / "data")


def test_overlong_rule_regex_is_rejected(tmp_path):
    doc = rule_doc()
    doc["conditions"] = {"signal": "pack.signal", "value_matches": "a" * 513}
    pack = make_pack(tmp_path / "pack", rules={"regex.json": [doc]})
    with pytest.raises(UpdateError, match="at most 512"):
        update_from_source(str(pack), data_dir_override=tmp_path / "data")


def test_deeply_nested_manifest_json_raises_update_error(tmp_path):
    pack = tmp_path / "pack"
    pack.mkdir()
    (pack / "manifest.json").write_text("[" * 20_000 + "]" * 20_000, encoding="utf-8")
    with pytest.raises(UpdateError, match="not valid JSON"):
        update_from_source(str(pack), data_dir_override=tmp_path / "data")


@pytest.mark.skipif(os.name == "nt", reason="symlink creation needs extra privileges on Windows")
def test_local_pack_rejects_manifest_symlink_escape(tmp_path):
    outside = tmp_path / "outside-manifest.json"
    outside.write_text("{}", encoding="utf-8")
    pack = tmp_path / "pack"
    pack.mkdir()
    os.symlink(outside, pack / "manifest.json")
    with pytest.raises(UpdateError, match="escapes the source directory"):
        update_from_source(str(pack), data_dir_override=tmp_path / "data")


@pytest.mark.skipif(os.name == "nt", reason="symlink creation needs extra privileges on Windows")
def test_local_pack_rejects_rule_symlink_escape(tmp_path):
    pack = make_pack(tmp_path / "pack")
    outside_rule = tmp_path / "outside-rule.json"
    outside_rule.write_bytes((pack / "rules" / "pack.json").read_bytes())
    (pack / "rules" / "pack.json").unlink()
    os.symlink(outside_rule, pack / "rules" / "pack.json")
    with pytest.raises(UpdateError, match="escapes the source directory"):
        update_from_source(str(pack), data_dir_override=tmp_path / "data")
