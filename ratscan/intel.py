"""Local threat-intelligence store for known-bad observables.

No known-bad data is bundled by default and RATScan never downloads
detection content automatically. Operators can install a verified local
pack with ``ratscan rules update``; every entry records its source.
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

from ratscan.config import data_dir


@dataclass
class IntelStore:
    domains: dict[str, str] = field(default_factory=dict)
    ips: dict[str, str] = field(default_factory=dict)
    hashes: dict[str, str] = field(default_factory=dict)
    sources: list[dict[str, Any]] = field(default_factory=list)
    version: str = "builtin-empty"

    def match_domain(self, host: str) -> str | None:
        host = host.lower().strip(".")
        if not host:
            return None
        if host in self.domains:
            return self.domains[host]
        parts = host.split(".")
        for index in range(1, len(parts) - 1):
            parent = ".".join(parts[index:])
            if parent in self.domains:
                return self.domains[parent]
        return None

    def match_ip(self, host: str) -> str | None:
        try:
            ipaddress.ip_address(host)
        except ValueError:
            return None
        return self.ips.get(host)

    def match_hash(self, sha256: str) -> str | None:
        return self.hashes.get(sha256.lower())

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "sources": self.sources,
            "domains": self.domains,
            "ips": self.ips,
            "hashes": self.hashes,
        }


def parse_intel(raw: Any, origin: str = "local") -> IntelStore:
    """Parse an intel document. Raises ValueError on schema problems."""
    if not isinstance(raw, dict):
        raise ValueError("Intel document must be a JSON object.")
    store = IntelStore(version=str(raw.get("version", "unknown")))
    raw_sources = raw.get("sources", [])
    if not isinstance(raw_sources, list):
        raise ValueError("intel.sources must be a list.")
    for item in raw_sources:
        if isinstance(item, str):
            store.sources.append({"name": item, "origin": origin})
        elif isinstance(item, dict):
            entry = dict(item)
            entry.setdefault("origin", origin)
            store.sources.append(entry)
    for key, target, lower in (
        ("domains", store.domains, True),
        ("ips", store.ips, False),
        ("hashes", store.hashes, True),
    ):
        section = raw.get(key, {})
        if not isinstance(section, dict):
            raise ValueError(f"intel.{key} must be an object mapping indicator to note/source.")
        for indicator, note in section.items():
            if not isinstance(indicator, str) or not indicator.strip():
                raise ValueError(f"Invalid indicator in intel.{key}.")
            clean = indicator.strip().lower() if lower else indicator.strip()
            if key == "domains":
                clean = clean.strip(".")
            if key == "ips":
                try:
                    ipaddress.ip_address(clean)
                except ValueError as exc:
                    raise ValueError(f"Invalid IP address in intel.ips: {indicator!r}") from exc
            if key == "hashes":
                clean = clean.lower()
                if len(clean) != 64 or any(ch not in "0123456789abcdef" for ch in clean):
                    raise ValueError(f"Invalid SHA-256 in intel.hashes: {indicator!r}")
            target[clean] = str(note) if note else f"listed by {origin}"
    return store


def builtin_intel() -> IntelStore:
    try:
        text = resources.files("ratscan").joinpath("builtin/intel.json").read_text(encoding="utf-8")
        return parse_intel(json.loads(text), origin="builtin")
    except (OSError, ValueError, json.JSONDecodeError, UnicodeDecodeError):
        return IntelStore()


def load_intel(extra_paths: list[Path] | None = None) -> IntelStore:
    """Load bundled (empty) intel plus a local installed pack and extra files."""
    store = builtin_intel()
    candidates = [data_dir() / "intel.json"]
    for extra in extra_paths or []:
        candidates.append(Path(extra))
    for path in candidates:
        if not path.is_file():
            continue
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            loaded = parse_intel(raw, origin=str(path))
        except (OSError, ValueError, json.JSONDecodeError, UnicodeDecodeError):
            continue
        store.domains.update(loaded.domains)
        store.ips.update(loaded.ips)
        store.hashes.update(loaded.hashes)
        store.sources.extend(loaded.sources)
        store.version = loaded.version
    return store
