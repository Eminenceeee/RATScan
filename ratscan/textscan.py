"""Shared indicator and string classification used by all analyzers."""

from __future__ import annotations

import base64
import binascii
import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit

from ratscan.context import AnalysisContext

URL_RE = re.compile(r"(?i)\b(?:https?|wss?|ftp)://[^\s\"'<>\]\)\},;\\]{4,2048}")
DISCORD_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])[\w-]{20,30}\.[\w-]{6}\.[\w-]{25,110}(?![A-Za-z0-9_.-])"
)
BASE64_BLOB_RE = re.compile(r"[A-Za-z0-9+/]{80,}={0,2}")
HEX_BLOB_RE = re.compile(r"(?:[0-9a-fA-F]{2}){32,}")

DISCORD_HOSTS = {"discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com"}
_DISCORD_WEBHOOK_PATH_RE = re.compile(r"(?i)/api/(?:v\d+/)?webhooks/")
_TELEGRAM_BOT_PATH_RE = re.compile(r"(?i)^/bot[^/]+")
PASTE_HOSTS = {
    "pastebin.com",
    "paste.ee",
    "hastebin.com",
    "termbin.com",
    "transfer.sh",
    "file.io",
    "anonfiles.com",
    "gofile.io",
    "0x0.st",
    "ix.io",
    "ghostbin.com",
    "privatebin.net",
    "dpaste.org",
    "dpaste.com",
    "controlc.com",
    "paste.gg",
    "pastes.dev",
    "rentry.co",
    "justpaste.it",
    "pastebin.pl",
}
SHORTENER_HOSTS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "rebrand.ly",
    "shorturl.at",
    "goo.gl",
    "ow.ly",
    "buff.ly",
    "rb.gy",
    "v.gd",
}

# (signal key, compiled pattern, human label)
KEYWORD_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "string.mc_session",
        re.compile(
            r"access[_-]?token|session[_-]?token|session[_-]?id|"
            r"launcher_accounts\.json|launcher_profiles\.json|launcher_msa_credentials|"
            r"sessionserver\.mojang\.com|authserver\.mojang\.com|minecraftsession|usercache\.json",
            re.IGNORECASE,
        ),
        "Minecraft session or account data reference",
    ),
    (
        "string.ms_auth",
        re.compile(
            r"login\.live\.com|oauth20_token\.srf|user\.auth\.xboxlive\.com|"
            r"xsts\.auth\.xboxlive\.com|xboxlive\.com|refresh[_-]?token",
            re.IGNORECASE,
        ),
        "Microsoft / Xbox authentication reference",
    ),
    (
        "string.discord_token",
        re.compile(
            r"discord(?:canary|ptb)?[\\/](?:local storage[\\/]leveldb|tokens)|"
            r"discordcanary|discordptb|lightcord|discord[\\/]local storage|leveldb",
            re.IGNORECASE,
        ),
        "Discord token storage path",
    ),
    (
        "string.browser_credentials",
        re.compile(
            r"login data|logins\.json|key[34]\.db|cookies\.sqlite|webappsstore\.sqlite|"
            r"local state|places\.sqlite|"
            r'(?:appdata|user data)[\\/][^"\'\s]{0,40}(?:chrome|edge|bravesoftware|opera software|firefox)|'
            r"mozilla[\\/]+firefox[\\/]+profiles|"
            r"network[\\/]+cookies|cryptunprotectdata",
            re.IGNORECASE,
        ),
        "Browser credential or cookie store reference",
    ),
    (
        "string.crypto_wallet",
        re.compile(
            r"wallet\.dat|electrum|exodus[\\/]|keystore[\\/]|metamask|"
            r"nkbihfbeogaeaoehlefnkodbefgpgknn|local extension settings",
            re.IGNORECASE,
        ),
        "Cryptocurrency wallet reference",
    ),
    (
        "string.persistence",
        re.compile(
            r"currentversion[\\/]+run|current version[\\/]+run|"
            r"start menu[\\/]+programs[\\/]+startup|microsoft[\\/]+windows[\\/]+start menu|"
            r"\bschtasks\b|\bcrontab\b|\.bashrc|launchagents|systemd[\\/]+system|rc\.local|"
            r"\breg(?:\.exe)?\s+add\b|new-itemproperty[^\n]{0,80}\brun\b|"
            r"hkcu:|hklm:[^\n]{0,80}\\run\b",
            re.IGNORECASE,
        ),
        "Autostart or persistence reference",
    ),
    (
        "string.shell_command",
        re.compile(
            r"powershell(?:\.exe)?\b|cmd(?:\.exe)?\s+/[ck]\b|/bin/(?:ba)?sh|"
            r"bash\s+-[ic]|sh\s+-c|certutil(?:\.exe)?\b|bitsadmin(?:\.exe)?\b|"
            r"mshta(?:\.exe)?\b|regsvr32(?:\.exe)?\b|rundll32(?:\.exe)?\b|"
            r"wscript(?:\.exe)?\b|cscript(?:\.exe)?\b|\bwhoami\b|\bnc\s+-e\b",
            re.IGNORECASE,
        ),
        "Command interpreter or living-off-the-land binary reference",
    ),
    (
        "string.defense_evasion",
        re.compile(
            r"disablerealtimemonitoring|add-mppreference|set-mppreference|amsi(?:utils|\.dll)?|"
            r"windows defender|exclusionpath|exclusionprocess|vssadmin\s+delete|wevtutil\s+cl|"
            r"recoveryenabled\s+no",
            re.IGNORECASE,
        ),
        "Security-tool tampering reference",
    ),
    (
        "string.lsass",
        re.compile(r"\blsass(?:\.exe|\.dmp)?\b|\bmimikatz\b|\bsekurlsa\b", re.IGNORECASE),
        "LSASS or credential-dumping tool reference",
    ),
    (
        "string.windows_script_object",
        re.compile(
            r"msxml2\.serverxmlhttp|wscript\.shell|shell\.application|"
            r"scripting\.filesystemobject|adodb\.stream",
            re.IGNORECASE,
        ),
        "Windows scripting object reference",
    ),
    (
        "string.malware_terminology",
        re.compile(
            r"\b(?:stealer|infostealer|grabber|keylogger|exfiltrat\w*|backdoor|ransomware)\b",
            re.IGNORECASE,
        ),
        "Self-identifying malware terminology",
    ),
    (
        "string.private_key",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
        "Embedded private key",
    ),
    (
        "string.native_library",
        re.compile(r"[\w.-]{1,64}\.(?:dll|so(?:\.\d+)?|dylib)\b", re.IGNORECASE),
        "Native library name",
    ),
    (
        "string.encoded_command",
        re.compile(
            r"-(?:e|en|enc|enco|encod|encode|encoded|encodedc\w*)\s+[A-Za-z0-9+/]{20,}={0,2}",
            re.IGNORECASE,
        ),
        "Encoded command-line argument",
    ),
]


def _clean_value(value: str, limit: int = 240) -> str:
    cleaned = "".join(ch if ch.isprintable() else " " for ch in value)
    return " ".join(cleaned.split())[:limit]


def extract_urls(text: str, limit: int = 200) -> list[str]:
    seen: list[str] = []
    seen_set: set[str] = set()
    for match in URL_RE.finditer(text):
        url = _trim_url(match.group(0))
        if url and url not in seen_set:
            seen_set.add(url)
            seen.append(url)
            if len(seen) >= limit:
                break
    return seen


def _trim_url(url: str) -> str:
    url = url.strip().rstrip(".,;:!?")
    while url.endswith((")", "]", "}")) and url.count("(") < url.count(")"):
        url = url[:-1]
    return url[:2048]


def handle_url(url: str, entry: str, ctx: AnalysisContext, source: str, **loc: str) -> None:
    url = _trim_url(url)
    if not url:
        return
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower().strip(".")
    except ValueError:
        return
    if not host:
        return
    path = parts.path or ""
    add = ctx.add_signal
    is_webhook = (host in DISCORD_HOSTS or host.endswith(".discord.com")) and bool(
        _DISCORD_WEBHOOK_PATH_RE.search(path)
    )
    is_telegram = host == "api.telegram.org" and bool(_TELEGRAM_BOT_PATH_RE.match(path))
    shown_url = (
        _redact_webhook(url) if is_webhook else _redact_token_url(url) if is_telegram else url
    )
    safe_url = _clean_value(shown_url)
    add("url.remote", safe_url, entry=entry, source=source, detail=shown_url, **loc)

    if is_webhook:
        redacted = _redact_webhook(url)
        add(
            "url.discord_webhook",
            redacted,
            entry=entry,
            source=source,
            detail=redacted,
            **loc,
        )
    if is_telegram:
        add(
            "url.telegram_bot",
            _redact_token_url(url),
            entry=entry,
            source=source,
            detail="Telegram bot API URL",
            **loc,
        )
    if host in PASTE_HOSTS or any(host.endswith("." + h) for h in PASTE_HOSTS):
        add("url.paste_service", safe_url, entry=entry, source=source, detail=host, **loc)
    if host in SHORTENER_HOSTS or any(host.endswith("." + h) for h in SHORTENER_HOSTS):
        add("url.shortener", safe_url, entry=entry, source=source, detail=host, **loc)
    if host.endswith(".onion"):
        add("url.onion", safe_url, entry=entry, source=source, detail=host, **loc)
    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        pass
    if is_ip:
        add("url.raw_ip", safe_url, entry=entry, source=source, detail=host, **loc)

    intel = getattr(ctx, "intel", None)
    if intel is not None:
        note = intel.match_domain(host) or intel.match_ip(host)
        if note:
            add(
                "url.known_bad",
                safe_url,
                entry=entry,
                source=source,
                detail=f"{host}: {note}",
                **loc,
            )


def _host_port(parts: Any) -> str:
    host = (parts.hostname or "").lower().strip(".")
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = parts.port
    except ValueError:
        port = None
    return f"{host}:{port}" if port else host


def _redact_webhook(url: str) -> str:
    """Hide the secret token part of a Discord webhook URL while keeping the ID."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return _truncate_url(url)
    path = parts.path or ""
    match = _DISCORD_WEBHOOK_PATH_RE.search(path)
    if match and parts.hostname:
        prefix = path[: match.end()]
        ident = path[match.end() :].split("/", 1)[0]
        return f"{parts.scheme}://{_host_port(parts)}{prefix}{ident}/[redacted]"
    return _truncate_url(url)


def _truncate_url(url: str) -> str:
    if len(url) <= 160:
        return url
    return url[:120] + "...(truncated)"


def _redact_token_url(url: str) -> str:
    """Hide the bot token part of a Telegram Bot API URL (any port or userinfo)."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return _redact_webhook(url)
    host = (parts.hostname or "").lower().strip(".")
    path = parts.path or ""
    match = _TELEGRAM_BOT_PATH_RE.match(path)
    if host == "api.telegram.org" and match:
        rest = path[match.end() :]
        return f"{parts.scheme}://{_host_port(parts)}/bot[redacted]{rest}"
    return _redact_webhook(url)


def classify_string_value(
    value: str,
    entry: str,
    ctx: AnalysisContext,
    source: str,
    *,
    class_name: str = "",
    method: str = "",
    depth: int = 0,
) -> None:
    """Classify a single string constant or extracted string."""
    if not isinstance(value, str) or len(value) < 4:
        return
    if len(value) > 100_000:
        value = value[:100_000]
    loc = {"class_name": class_name, "method": method}
    add = ctx.add_signal

    for url in extract_urls(value, limit=20):
        handle_url(url, entry, ctx, source, **loc)

    for key, pattern, label in KEYWORD_PATTERNS:
        for match in _limited_finditer(pattern, value, 3):
            matched = _clean_value(match.group(0), 120)
            add(key, matched, entry=entry, source=source, detail=label, **loc)

    for match in _limited_finditer(DISCORD_TOKEN_RE, value, 2):
        add(
            "string.discord_token_format",
            _clean_value(match.group(0), 120),
            entry=entry,
            source=source,
            detail="String matches the Discord token format",
            **loc,
        )

    if len(value) >= 80:
        checked = 0
        for match in BASE64_BLOB_RE.finditer(value):
            if checked >= 3:
                break
            checked += 1
            blob = match.group(0)
            decoded = _try_b64(blob)
            if decoded:
                _inspect_blob(decoded, entry, ctx, source, "base64", loc, depth)
        if len(value) >= 64:
            for match in _limited_finditer(HEX_BLOB_RE, value, 2):
                blob = match.group(0)
                if len(blob) % 2:
                    blob = blob[:-1]
                try:
                    decoded = bytes.fromhex(blob)
                except ValueError:
                    continue
                _inspect_blob(decoded, entry, ctx, source, "hex", loc, depth)


def scan_text_blob(
    text: str, entry: str, ctx: AnalysisContext, source: str, depth: int = 0
) -> None:
    """Run indicator extraction over raw text (scripts, documents, PE strings)."""
    if not text:
        return
    if len(text) > 200_000:
        text = text[:200_000]
    add = ctx.add_signal
    for key, pattern, label in KEYWORD_PATTERNS:
        for match in _limited_finditer(pattern, text, 5):
            add(key, _clean_value(match.group(0), 120), entry=entry, source=source, detail=label)
    for url in extract_urls(text, limit=100):
        handle_url(url, entry, ctx, source)
    for match in _limited_finditer(DISCORD_TOKEN_RE, text, 3):
        add(
            "string.discord_token_format",
            _clean_value(match.group(0), 120),
            entry=entry,
            source=source,
            detail="Text matches the Discord token format",
        )
    if depth >= 2:
        return
    for index, match in enumerate(BASE64_BLOB_RE.finditer(text)):
        if index >= 30:
            break
        decoded = _try_b64(match.group(0))
        if decoded:
            _inspect_blob(decoded, entry, ctx, source, "base64", {}, depth)


def _limited_finditer(pattern: re.Pattern[str], text: str, limit: int):
    count = 0
    for match in pattern.finditer(text):
        yield match
        count += 1
        if count >= limit:
            break


def _try_b64(blob: str) -> bytes | None:
    if len(blob) < 24:
        return None
    candidate = blob.strip()
    padding = (-len(candidate)) % 4
    if padding == 3:
        return None
    candidate = candidate + "=" * padding
    try:
        data = base64.b64decode(candidate, validate=True)
    except (binascii.Error, ValueError):
        return None
    return data or None


def _printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    sample = data[:512]
    printable = sum(1 for byte in sample if byte in (9, 10, 13) or 32 <= byte < 127)
    return printable / len(sample)


def _inspect_blob(
    decoded: bytes,
    entry: str,
    ctx: AnalysisContext,
    source: str,
    encoding: str,
    loc: dict[str, str],
    depth: int,
) -> None:
    add = ctx.add_signal
    prefix = decoded[:16]
    detail = f"{encoding}-decoded payload ({len(decoded)} bytes)"
    if prefix.startswith(b"PK\x03\x04") or prefix.startswith(b"PK\x05\x06"):
        add(
            "string.encoded_archive",
            f"{encoding} archive payload",
            entry=entry,
            source=source,
            detail=detail,
            **loc,
        )
        return
    if prefix.startswith(b"MZ"):
        add(
            "string.encoded_pe",
            f"{encoding} PE payload",
            entry=entry,
            source=source,
            detail=detail,
            **loc,
        )
        return
    if prefix.startswith(b"\xca\xfe\xba\xbe"):
        add(
            "string.encoded_class",
            f"{encoding} Java class payload",
            entry=entry,
            source=source,
            detail=detail,
            **loc,
        )
        return
    if prefix.startswith(b"\xac\xed\x00\x05"):
        add(
            "string.encoded_serialized",
            f"{encoding} Java serialized object",
            entry=entry,
            source=source,
            detail=detail,
            **loc,
        )
        return
    if prefix.startswith(b"\x1f\x8b"):
        add(
            "string.encoded_gzip",
            f"{encoding} gzip payload",
            entry=entry,
            source=source,
            detail=detail,
            **loc,
        )
        return
    if len(decoded) >= 24 and _printable_ratio(decoded) < 0.75:
        add(
            "string.encoded_blob",
            f"{encoding} binary blob",
            entry=entry,
            source=source,
            detail=detail,
            **loc,
        )
        return
    if encoding == "base64" and depth < 2 and len(decoded) >= 8:
        text = decoded[:8192].decode("utf-8", errors="ignore")
        if text.strip():
            before = len(ctx.signals.all())
            scan_text_blob(text, entry, ctx, source, depth=depth + 1)
            # Mark signals derived from the decoded text as nested evidence.
            for signal in ctx.signals.all()[before:]:
                signal.detail = (signal.detail + " (inside base64-decoded text)").strip()
