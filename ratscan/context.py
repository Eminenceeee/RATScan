"""Signature, signal and archive helpers shared by all analyzers."""

from __future__ import annotations

import hashlib
import os
import stat
import time
from dataclasses import dataclass, field
from typing import Any


class ScanTimeout(RuntimeError):
    """Raised when a scan exceeds its configured time budget."""


class ClassFormatError(ValueError):
    """Raised when a Java class file is structurally invalid."""


@dataclass
class Signal:
    """One observed indicator, with enough location data for evidence."""

    key: str
    value: str = ""
    entry: str = ""
    class_name: str = ""
    method: str = ""
    detail: str = ""
    source: str = ""

    def location(self) -> str:
        parts = [self.entry] if self.entry else []
        if self.class_name:
            parts.append(self.class_name)
        if self.method:
            parts.append(self.method)
        return " | ".join(parts)

    def to_evidence(self) -> dict[str, str]:
        summary = self.key
        if self.value:
            summary = f"{self.key}: {self.value}"
        detail = self.detail or self.value
        return {
            "summary": summary[:300],
            "location": self.location()[:400],
            "detail": detail[:400],
            "kind": "indicator",
        }


class SignalStore:
    """Bounded, de-duplicated collection of signals with scope helpers."""

    def __init__(self, max_signals: int = 4000) -> None:
        self.max_signals = max_signals
        self._signals: list[Signal] = []
        self._seen: set[tuple[str, str, str, str, str]] = set()
        self._by_key: dict[str, list[Signal]] = {}
        self.truncated = False

    def add(
        self,
        key: str,
        value: str = "",
        *,
        entry: str = "",
        class_name: str = "",
        method: str = "",
        detail: str = "",
        source: str = "",
    ) -> None:
        value = _clean(value)[:240]
        ident = (key, value, entry[:300], class_name[:200], method[:200])
        if ident in self._seen:
            return
        if len(self._signals) >= self.max_signals:
            self.truncated = True
            return
        signal = Signal(
            key=key,
            value=value,
            entry=entry[:300],
            class_name=class_name[:200],
            method=method[:200],
            detail=_clean(detail)[:300],
            source=source,
        )
        self._seen.add(ident)
        self._signals.append(signal)
        self._by_key.setdefault(key, []).append(signal)

    def extend(self, signals: list[Signal]) -> None:
        for item in signals:
            self.add(
                item.key,
                item.value,
                entry=item.entry,
                class_name=item.class_name,
                method=item.method,
                detail=item.detail,
                source=item.source,
            )

    def get(self, key: str) -> list[Signal]:
        return list(self._by_key.get(key, ()))

    def has(self, key: str) -> bool:
        return bool(self._by_key.get(key))

    def keys(self) -> list[str]:
        return list(self._by_key)

    def all(self) -> list[Signal]:
        return list(self._signals)

    def count(self, key: str) -> int:
        return len(self._by_key.get(key, ()))

    def match(self, key: str, value_pattern: str | None = None) -> list[Signal]:
        items = self._by_key.get(key, [])
        if not value_pattern:
            return list(items)
        import re

        pattern = re.compile(value_pattern, re.IGNORECASE)
        return [item for item in items if pattern.search(item.value)]

    def together(self, keys: list[str], scope: str = "file") -> list[Signal] | None:
        """Return the signals for ``keys`` when they share one scope group.

        Scopes: ``method`` (entry+class+method), ``class`` (entry+class),
        ``entry`` (archive entry or file), ``file``. Returns ``None`` when no
        group contains every key.
        """
        if not keys:
            return None
        relevant: list[tuple[Signal, tuple[str, ...]]] = []
        for key in keys:
            for signal in self._by_key.get(key, ()):
                relevant.append((signal, _scope_key(signal, scope)))
        groups: dict[tuple[str, ...], dict[str, Signal]] = {}
        for signal, group_key in relevant:
            bucket = groups.setdefault(group_key, {})
            bucket.setdefault(signal.key, signal)
        for bucket in groups.values():
            if all(key in bucket for key in keys):
                return [bucket[key] for key in keys]
        return None

    def to_summary(self) -> dict[str, int]:
        return {key: len(items) for key, items in sorted(self._by_key.items())}


def _scope_key(signal: Signal, scope: str) -> tuple[str, ...]:
    if scope == "file":
        return ("file",)
    if scope == "entry":
        return ("entry", signal.entry)
    if scope == "class":
        return ("class", signal.entry, signal.class_name)
    if scope == "method":
        return ("method", signal.entry, signal.class_name, signal.method)
    raise ValueError(f"Unknown scope: {scope}")


def _clean(value: str) -> str:
    if not value:
        return ""
    cleaned = "".join(ch if ch.isprintable() else " " for ch in value)
    return " ".join(cleaned.split())


@dataclass
class MetadataFile:
    """A bounded metadata/resource text file collected from an archive."""

    archive_label: str
    path: str
    kind: str
    data: bytes


@dataclass
class JavaCollection:
    """Java analysis state accumulated while archives are traversed."""

    classes: list[tuple[str, Any]] = field(default_factory=list)
    metadata_files: list[MetadataFile] = field(default_factory=list)
    archive_entries: dict[str, set[str]] = field(default_factory=dict)
    nested_archives: list[str] = field(default_factory=list)
    class_parse_failures: list[tuple[str, str]] = field(default_factory=list)
    class_files_seen: int = 0


@dataclass
class AnalysisContext:
    """Mutable state for one file scan."""

    target_label: str
    limits: Any
    intel: Any = None
    config: Any = None
    started: float = field(default_factory=time.monotonic)
    deadline: float | None = None
    signals: SignalStore = field(default_factory=SignalStore)
    metadata: dict[str, Any] = field(default_factory=dict)
    limitations: list[str] = field(default_factory=list)
    capabilities: list[str] = field(default_factory=list)
    analyzers: list[str] = field(default_factory=list)
    coverage: str = "none"  # none < basic < partial < full
    deep_analysis: bool = False
    incomplete: bool = False
    some_analysis: bool = False
    java: JavaCollection = field(default_factory=JavaCollection)
    archive_entries_read: int = 0
    archive_bytes_read: int = 0
    archive_max_depth_seen: int = 0
    js_archive_count: int = 0
    files_analyzed: int = 0

    def __post_init__(self) -> None:
        if self.deadline is None:
            self.deadline = self.started + float(self.limits.timeout_seconds)

    # -- signals ---------------------------------------------------------
    def add_signal(self, key: str, value: str = "", **kwargs: Any) -> None:
        self.signals.add(key, value, **kwargs)

    def check_deadline(self) -> None:
        if self.deadline is not None and time.monotonic() > self.deadline:
            raise ScanTimeout("Scan exceeded the configured time limit.")

    def remaining(self) -> float:
        if self.deadline is None:
            return float("inf")
        return max(0.0, self.deadline - time.monotonic())

    # -- annotations -----------------------------------------------------
    def add_limitation(self, text: str) -> None:
        if text and text not in self.limitations:
            self.limitations.append(text)

    def add_capability(self, text: str) -> None:
        if text and text not in self.capabilities:
            self.capabilities.append(text)

    def add_analyzer(self, name: str) -> None:
        if name not in self.analyzers:
            self.analyzers.append(name)

    def _recompute_coverage(self) -> None:
        if self.deep_analysis and not self.incomplete:
            self.coverage = "full"
        elif self.deep_analysis or (self.some_analysis and self.incomplete):
            self.coverage = "partial"
        elif self.some_analysis:
            self.coverage = "basic"
        else:
            self.coverage = "none"

    def mark_deep(self) -> None:
        self.deep_analysis = True
        self.some_analysis = True
        self._recompute_coverage()

    def mark_analyzed(self) -> None:
        self.some_analysis = True
        self._recompute_coverage()

    def mark_incomplete(self) -> None:
        self.incomplete = True
        self.some_analysis = True
        self._recompute_coverage()

    def raise_coverage(self, level: str) -> None:
        if level == "full":
            self.mark_deep()
        elif level == "partial":
            self.mark_incomplete()
        elif level in ("basic", "none"):
            if level == "basic":
                self.mark_analyzed()

    @property
    def coverage_sufficient(self) -> bool:
        return self.coverage == "full"


@dataclass(frozen=True)
class ZipEntryPolicy:
    """Result of checking one archive member name and metadata."""

    safe: bool
    is_symlink: bool = False
    encrypted: bool = False
    reason: str = ""


def inspect_entry_name(raw_name: str) -> tuple[bool, list[str]]:
    """Return (is_safe, reasons) for a ZIP member name."""
    reasons: list[str] = []
    if not raw_name:
        reasons.append("empty_name")
        return False, reasons
    if "\x00" in raw_name or any(ord(ch) < 32 for ch in raw_name):
        reasons.append("control_characters")
    if len(raw_name) > 4096:
        reasons.append("excessive_length")
    normalized = raw_name.replace("\\", "/")
    if normalized.startswith("/"):
        reasons.append("absolute_path")
    if len(normalized) >= 2 and normalized[1] == ":" and normalized[0].isalpha():
        reasons.append("windows_drive_path")
    if normalized.startswith("//"):
        reasons.append("unc_path")
    parts = normalized.split("/")
    if any(part == ".." for part in parts):
        reasons.append("parent_traversal")
    if any(part in (".", "") for part in parts[:-1]):
        # "./" prefixes are common and harmless; keep them allowed.
        pass
    return (not reasons), reasons


def is_symlink_info(info: Any) -> bool:
    mode = (getattr(info, "external_attr", 0) or 0) >> 16
    return stat.S_ISLNK(mode)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | os.PathLike[str], chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()
