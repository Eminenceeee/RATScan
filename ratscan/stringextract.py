"""Bounded printable-string extraction for binary formats."""

from __future__ import annotations

import re

_ASCII_RE = re.compile(rb"[\x20-\x7e]{5,}")
_UTF16LE_RE = re.compile(rb"(?:[\x20-\x7e]\x00){5,}")
MAX_STRING_LENGTH = 512


def extract_strings(data: bytes, *, min_len: int = 5, limit: int = 20_000) -> list[str]:
    """Extract unique ASCII and UTF-16LE printable strings, newest first."""
    results: list[str] = []
    seen: set[str] = set()
    if min_len < 5:
        ascii_re = re.compile(rb"[\x20-\x7e]{" + str(min_len).encode() + rb",}")
    else:
        ascii_re = _ASCII_RE
    for match in ascii_re.finditer(data):
        if len(results) >= limit:
            break
        value = match.group(0)[:MAX_STRING_LENGTH].decode("ascii", errors="ignore")
        if value not in seen:
            seen.add(value)
            results.append(value)
    if len(results) < limit:
        for match in _UTF16LE_RE.finditer(data):
            if len(results) >= limit:
                break
            raw = match.group(0)
            try:
                value = raw.decode("utf-16le", errors="ignore")
            except UnicodeDecodeError:
                continue
            value = value[:MAX_STRING_LENGTH]
            if value and value not in seen:
                seen.add(value)
                results.append(value)
    return results
