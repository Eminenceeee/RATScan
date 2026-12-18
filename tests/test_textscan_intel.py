from __future__ import annotations

import json
from dataclasses import replace

import pytest

from ratscan.config import Config, IntegrationConfig
from ratscan.context import AnalysisContext
from ratscan.engine import ScanEngine
from ratscan.intel import IntelStore, builtin_intel, load_intel, parse_intel
from ratscan.textscan import (
    _redact_token_url,
    _redact_webhook,
    classify_string_value,
    extract_urls,
    handle_url,
)
from tests.helpers import TELEGRAM, WEBHOOK, b64, build_pe, make_clean_fabric_jar, sha256

SECRET = "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789abcdefghijklmnopqrstuvwxyz"
# Built from parts so the synthetic token never looks like a live credential to secret scanners.
TOKEN = ".".join(["MTIzNDU2Nzg5MDEyMzQ1Njc4", "GaBcDe", "abcdefghijklmnopqrstuvwxyz0123456789ABCD"])


def make_ctx(config: Config | None = None) -> AnalysisContext:
    config = config or Config(
        history_enabled=False,
        integrations=IntegrationConfig(clamav_enabled=False, yara_enabled=False),
    )
    return AnalysisContext("test.bin", config.limits, config=config)


def test_extract_urls_trims_deduplicates_and_limits():
    text = "See https://example.com/a, https://example.com/a and (https://example.org/b). Also http://198.51.100.1/c;"
    urls = extract_urls(text)
    assert urls == [
        "https://example.com/a",
        "https://example.org/b",
        "http://198.51.100.1/c",
    ]
    assert extract_urls("no links here") == []
    long_blob = "https://example.com/" + "a" * 3000
    assert len(extract_urls(long_blob)[0]) <= 2048


def test_webhook_redaction_hides_secret_parts():
    redacted = _redact_webhook(WEBHOOK)
    assert redacted == "https://discord.com/api/webhooks/123456789012345678/[redacted]"
    assert SECRET not in redacted
    redacted_tg = _redact_token_url(TELEGRAM)
    assert "AAExampleTokenValueForTestsOnly" not in redacted_tg
    assert "[redacted]" in redacted_tg
    assert redacted_tg.startswith("https://api.telegram.org/bot[redacted]/")
    assert _redact_webhook("https://example.com/" + "x" * 300).endswith("...(truncated)")


def test_handle_url_signals_and_redaction():
    ctx = make_ctx()
    handle_url(WEBHOOK, "entry.class", ctx, "test", class_name="A", method="run")
    keys = set(ctx.signals.keys())
    assert {"url.remote", "url.discord_webhook"} <= keys
    for signal in ctx.signals.all():
        assert SECRET not in signal.value
        assert SECRET not in signal.detail
        assert SECRET not in signal.to_evidence()["summary"]
        assert SECRET not in signal.to_evidence()["detail"]
    assert ctx.signals.has("url.discord_webhook")

    ctx2 = make_ctx()
    handle_url(TELEGRAM, "entry", ctx2, "test")
    assert ctx2.signals.has("url.telegram_bot")
    assert all(
        "AAExampleTokenValueForTestsOnly" not in signal.value for signal in ctx2.signals.all()
    )

    ctx3 = make_ctx()
    handle_url(
        "https://api.telegram.org:443/bot123456789:AAHsecretTOKENvalue/sendMessage",
        "entry",
        ctx3,
        "test",
    )
    handle_url(
        "https://user:pass@api.telegram.org/bot123456789:AAHsecretTOKENvalue/getMe",
        "entry",
        ctx3,
        "test",
    )
    handle_url(
        "https://discord.com/api/v10/webhooks/123456789012345678/AAHsecretTOKENvalue",
        "entry",
        ctx3,
        "test",
    )
    assert ctx3.signals.has("url.telegram_bot")
    assert ctx3.signals.has("url.discord_webhook")
    for signal in ctx3.signals.all():
        assert "AAHsecretTOKENvalue" not in signal.value
        assert "AAHsecretTOKENvalue" not in signal.detail
        assert "pass@" not in signal.value
        assert "pass@" not in signal.detail
    handle_url("http://198.51.100.7/payload.bin", "entry", ctx3, "test")
    assert ctx3.signals.has("url.raw_ip")
    handle_url("http://abcxyz.onion/hidden", "entry", ctx3, "test")
    assert ctx3.signals.has("url.onion")
    handle_url("https://bit.ly/abc", "entry", ctx3, "test")
    assert ctx3.signals.has("url.shortener")
    handle_url("not a url", "entry", ctx3, "test")
    handle_url("", "entry", ctx3, "test")


def test_variant_telegram_and_versioned_discord_urls_are_redacted():
    token = "AAHsecretTOKENvalue"
    telegram = f"https://api.telegram.org:443/bot123456789:{token}/sendMessage"
    redacted = _redact_token_url(telegram)
    assert token not in redacted
    assert redacted == "https://api.telegram.org:443/bot[redacted]/sendMessage"
    with_userinfo = f"https://user:pass@api.telegram.org/bot123456789:{token}/getMe"
    redacted_userinfo = _redact_token_url(with_userinfo)
    assert token not in redacted_userinfo
    assert "pass@" not in redacted_userinfo
    assert "[redacted]" in redacted_userinfo
    discord = f"https://discord.com/api/v10/webhooks/123456789012345678/{token}"
    redacted_discord = _redact_webhook(discord)
    assert redacted_discord == (
        "https://discord.com/api/v10/webhooks/123456789012345678/[redacted]"
    )
    assert token not in redacted_discord


def test_engine_report_redacts_variant_telegram_token(engine, tmp_path):
    token = "AAHsecretTOKENvalue"
    target = tmp_path / "telegram.txt"
    target.write_text(
        f"accessToken https://api.telegram.org:443/bot123456789:{token}/sendMessage\n",
        encoding="utf-8",
    )
    result = engine.scan_file(target)
    dumped = json.dumps(result)
    assert token not in dumped
    assert any(finding["id"] == "RATSCAN-GEN-003" for finding in result["findings"])


def test_cache_is_invalidated_when_intel_changes(isolated_home, tmp_path):
    jar = make_clean_fabric_jar(tmp_path / "clean.jar")
    config = Config(
        history_enabled=True,
        integrations=IntegrationConfig(clamav_enabled=False, yara_enabled=False),
    )
    first = ScanEngine(config).scan_file(jar, use_cache=True)
    assert first["verdict"] == "CLEAN"
    cached = ScanEngine(config).scan_file(jar, use_cache=True)
    assert cached["from_cache"] is True
    digest = sha256(jar.read_bytes())
    (isolated_home / "intel.json").write_text(
        json.dumps({"version": "test-1", "hashes": {digest: "known bad in test"}}),
        encoding="utf-8",
    )
    fresh = ScanEngine(config).scan_file(jar, use_cache=True)
    assert fresh.get("from_cache") is False
    assert fresh["verdict"] == "MALICIOUS"
    assert any(finding["id"] == "RATSCAN-INTEL-002" for finding in fresh["findings"])


def test_classify_string_value_credential_and_token_keywords():
    ctx = make_ctx()
    classify_string_value(
        "C:\\Users\\user\\AppData\\Roaming\\.minecraft\\launcher_accounts.json", "e", ctx, "test"
    )
    assert ctx.signals.has("string.mc_session")
    classify_string_value("%APPDATA%\\discord\\Local Storage\\leveldb", "e", ctx, "test")
    assert ctx.signals.has("string.discord_token")
    classify_string_value("Login Data", "e", ctx, "test")
    assert ctx.signals.has("string.browser_credentials")
    classify_string_value(TOKEN, "e", ctx, "test")
    assert ctx.signals.has("string.discord_token_format")
    classify_string_value("short", "e", ctx, "test")
    classify_string_value(None, "e", ctx, "test")  # type: ignore[arg-type]


def test_classify_string_value_scans_embedded_urls():
    ctx = make_ctx()
    classify_string_value(f"send to {WEBHOOK}", "e", ctx, "test", class_name="A", method="m")
    signals = ctx.signals.get("url.discord_webhook")
    assert signals
    assert signals[0].class_name == "A"
    assert signals[0].method == "m"


def test_intel_parse_and_matching():
    raw = {
        "version": "2027.1",
        "sources": ["unit test feed", {"name": "manual", "url": "https://example.invalid/list"}],
        "domains": {"Evil.Example.": "known C2", "sub.bad.example": ""},
        "ips": {"198.51.100.9": "known host"},
        "hashes": {"A" * 64: "known bad sample"},
    }
    store = parse_intel(raw, origin="test-origin")
    assert store.version == "2027.1"
    assert len(store.sources) == 2
    assert store.sources[0] == {"name": "unit test feed", "origin": "test-origin"}
    assert store.match_domain("evil.example") == "known C2"
    assert store.match_domain("deep.sub.evil.example") == "known C2"
    assert store.match_domain("notevil.example") is None
    assert store.match_domain("") is None
    assert store.match_ip("198.51.100.9") == "known host"
    assert store.match_ip("not-an-ip") is None
    assert store.match_hash("a" * 64) == "known bad sample"
    assert store.match_hash("b" * 64) is None
    assert store.to_dict()["domains"]["evil.example"] == "known C2"
    store2 = parse_intel({"domains": {"x.example": ""}}, origin="src")
    assert store2.domains["x.example"] == "listed by src"


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        ([], "JSON object"),
        ({"sources": "nope"}, "sources must be a list"),
        ({"domains": []}, "domains must be an object"),
        ({"ips": []}, "ips must be an object"),
        ({"hashes": []}, "hashes must be an object"),
        ({"ips": {"999.1.1.1": "bad"}}, "Invalid IP address"),
        ({"ips": {"1.2.3.4": "ok", "not-ip": "bad"}}, "Invalid IP address"),
        ({"hashes": {"abc": "short"}}, "Invalid SHA-256"),
        ({"hashes": {"z" * 64: "bad chars"}}, "Invalid SHA-256"),
        ({"domains": {"": "empty"}}, "Invalid indicator"),
    ],
)
def test_intel_parse_rejects_invalid_documents(raw, message):
    with pytest.raises(ValueError, match=message):
        parse_intel(raw)


def test_builtin_intel_is_empty_and_local_intel_loads(tmp_path, isolated_home):
    builtin = builtin_intel()
    assert builtin.domains == {}
    assert builtin.hashes == {}
    data = {
        "version": "local-1",
        "sources": ["local test"],
        "domains": {"test.evil.example": "local note"},
        "ips": {"203.0.113.5": "local ip note"},
        "hashes": {"c" * 64: "local hash note"},
    }
    (isolated_home / "intel.json").write_text(json.dumps(data), encoding="utf-8")
    extra = tmp_path / "extra-intel.json"
    extra.write_text(
        json.dumps({"version": "extra-1", "domains": {"extra.evil.example": "extra note"}}),
        encoding="utf-8",
    )
    loaded = load_intel([extra])
    assert loaded.match_domain("test.evil.example") == "local note"
    assert loaded.match_domain("extra.evil.example") == "extra note"
    assert loaded.match_ip("203.0.113.5") == "local ip note"
    assert loaded.match_hash("c" * 64) == "local hash note"
    # Corrupt intel file is ignored rather than crashing.
    (isolated_home / "intel.json").write_text("{broken", encoding="utf-8")
    assert load_intel() is not None
    bad_values = tmp_path / "bad.json"
    bad_values.write_text(
        json.dumps({"domains": {"ok.example": "ok"}, "ips": {"bad": "x"}}), encoding="utf-8"
    )
    assert load_intel([bad_values]).match_domain("ok.example") is None


def test_engine_uses_intel_for_domains_ips_and_hashes(tmp_path):
    config = Config(
        history_enabled=False,
        integrations=IntegrationConfig(clamav_enabled=False, yara_enabled=False),
    )
    intel = IntelStore(
        domains={"evil.example": "test feed note"},
        ips={"203.0.113.9": "test ip feed"},
        hashes={},
    )
    text = tmp_path / "note.txt"
    text.write_text(
        "connect to https://c2.evil.example/gate and http://203.0.113.9/x", encoding="utf-8"
    )
    engine = ScanEngine(config, intel=intel)
    result = engine.scan_file(text)
    intel_findings = [
        finding for finding in result["findings"] if finding["id"] == "RATSCAN-INTEL-001"
    ]
    assert intel_findings
    assert any(
        "test feed note" in item["detail"]
        for finding in intel_findings
        for item in finding["evidence"]
    )
    assert any(
        "test ip feed" in item["detail"]
        for finding in intel_findings
        for item in finding["evidence"]
    )
    assert result["verdict"] in ("SUSPICIOUS", "MALICIOUS")

    payload = tmp_path / "sample.bin"
    payload.write_bytes(b"harmless bytes for hash intel test")
    digest = sha256(payload.read_bytes())
    hash_intel = IntelStore(hashes={digest: "known bad sample in test feed"})
    result2 = ScanEngine(config, intel=hash_intel).scan_file(payload)
    hash_findings = [
        finding for finding in result2["findings"] if finding["id"] == "RATSCAN-INTEL-002"
    ]
    assert hash_findings
    assert hash_findings[0]["severity"] == "CRITICAL"
    assert result2["verdict"] == "MALICIOUS"


def test_encoded_executable_in_text_is_flagged(engine, tmp_path):
    pe = build_pe(imports={"KERNEL32.dll": ["ExitProcess"]})
    payload = b64(pe)
    assert len(payload) > 80
    text = tmp_path / "encoded.txt"
    text.write_text(f"blob: {payload}\n", encoding="utf-8")
    result = engine.scan_file(text)
    ids = {finding["id"] for finding in result["findings"]}
    assert "RATSCAN-GEN-009" in ids
    assert result["verdict"] in ("SUSPICIOUS", "MALICIOUS")


def test_intel_service_note_in_config():
    config = replace(Config(), intel_source="")
    assert config.intel_source == ""
