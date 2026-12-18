"""Configuration loading, validation and default paths."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tomllib
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any

DEFAULT_EXCLUSIONS = (".git/**", "node_modules/**", "__pycache__/**", "*.tmp", "*.log")

KNOWN_ANALYZERS = ("archive", "java", "pe", "script", "text", "optional")

LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")


class ConfigError(ValueError):
    """Raised when configuration is invalid."""


@dataclass(frozen=True)
class Limits:
    """Resource limits applied to every scanned file and archive."""

    max_file_size: int = 512 * 1024 * 1024
    max_archive_entries: int = 5_000
    max_member_uncompressed: int = 100 * 1024 * 1024
    max_total_uncompressed: int = 500 * 1024 * 1024
    max_compression_ratio: float = 250.0
    max_nesting_depth: int = 3
    max_class_files: int = 4_000
    max_class_size: int = 8 * 1024 * 1024
    max_entry_analysis_size: int = 64 * 1024 * 1024
    max_nested_archive_bytes: int = 64 * 1024 * 1024
    max_strings: int = 20_000
    max_text_scan_bytes: int = 5 * 1024 * 1024
    timeout_seconds: float = 60.0


# Hard ceilings protect users from configurations that silently disable safety.
LIMIT_CEILINGS: dict[str, Any] = {
    "max_file_size": 4 * 1024 * 1024 * 1024,
    "max_archive_entries": 50_000,
    "max_member_uncompressed": 1024 * 1024 * 1024,
    "max_total_uncompressed": 2 * 1024 * 1024 * 1024,
    "max_compression_ratio": 10_000.0,
    "max_nesting_depth": 5,
    "max_class_files": 20_000,
    "max_class_size": 64 * 1024 * 1024,
    "max_entry_analysis_size": 256 * 1024 * 1024,
    "max_nested_archive_bytes": 256 * 1024 * 1024,
    "max_strings": 200_000,
    "max_text_scan_bytes": 64 * 1024 * 1024,
    "timeout_seconds": 600.0,
}

LIMIT_MINIMUMS: dict[str, Any] = {
    "max_file_size": 1,
    "max_archive_entries": 1,
    "max_member_uncompressed": 1,
    "max_total_uncompressed": 1,
    "max_compression_ratio": 1.0,
    "max_nesting_depth": 0,
    "max_class_files": 0,
    "max_class_size": 64,
    "max_entry_analysis_size": 1024,
    "max_nested_archive_bytes": 1024,
    "max_strings": 0,
    "max_text_scan_bytes": 256,
    "timeout_seconds": 0.1,
}

LOW_SIDE_EFFECT_POLICY = (
    "max_archive_entries",
    "max_member_uncompressed",
    "max_total_uncompressed",
    "max_compression_ratio",
    "max_nesting_depth",
    "max_entry_analysis_size",
    "max_nested_archive_bytes",
)

DEFAULT_LIMITS_SECTION = {
    "max_file_size": Limits.max_file_size,
    "max_archive_entries": Limits.max_archive_entries,
    "max_member_uncompressed": Limits.max_member_uncompressed,
    "max_total_uncompressed": Limits.max_total_uncompressed,
    "max_compression_ratio": Limits.max_compression_ratio,
    "max_nesting_depth": Limits.max_nesting_depth,
    "max_class_files": Limits.max_class_files,
    "max_class_size": Limits.max_class_size,
    "max_entry_analysis_size": Limits.max_entry_analysis_size,
    "max_nested_archive_bytes": Limits.max_nested_archive_bytes,
    "max_strings": Limits.max_strings,
    "max_text_scan_bytes": Limits.max_text_scan_bytes,
    "timeout_seconds": Limits.timeout_seconds,
}


@dataclass(frozen=True)
class IntegrationConfig:
    clamav_enabled: bool = True
    clamav_path: str = ""
    clamav_database: str = ""
    yara_enabled: bool = True
    yara_rules_dir: str = ""


@dataclass(frozen=True)
class Config:
    """Validated scan configuration with secure defaults."""

    limits: Limits = field(default_factory=Limits)
    enabled_analyzers: tuple[str, ...] = KNOWN_ANALYZERS
    enabled_rules: tuple[str, ...] = ()  # empty means all rules
    disabled_rules: tuple[str, ...] = ()
    exclusions: tuple[str, ...] = DEFAULT_EXCLUSIONS
    report_directory: str = "ratscan-reports"
    history_enabled: bool = True
    history_database: str = ""
    log_level: str = "WARNING"
    rules_source: str = ""
    intel_source: str = ""
    jobs: int = 0  # 0 means automatic
    integrations: IntegrationConfig = field(default_factory=IntegrationConfig)

    def with_limits(self, **changes: Any) -> Config:
        return replace(self, limits=replace(self.limits, **changes))

    def fingerprint(self) -> str:
        """Hash of settings that can change the result of a scan."""
        payload = {
            "limits": asdict(self.limits),
            "enabled_analyzers": sorted(self.enabled_analyzers),
            "enabled_rules": sorted(self.enabled_rules),
            "disabled_rules": sorted(self.disabled_rules),
            "clamav_enabled": self.integrations.clamav_enabled,
            "yara_enabled": self.integrations.yara_enabled,
        }
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()


def data_dir() -> Path:
    """Return the per-user data directory (history, updates, signatures)."""
    override = os.environ.get("RATSCAN_HOME")
    if override:
        return Path(override).expanduser()
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA")
        if base:
            return Path(base) / "RATScan"
    elif sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "RATScan"
    base = os.environ.get("XDG_DATA_HOME")
    if base:
        return Path(base) / "ratscan"
    return Path.home() / ".local" / "share" / "ratscan"


def user_config_path() -> Path:
    return data_dir() / "ratscan.toml"


def default_config_path() -> Path | None:
    """Locate the configuration file: env override, local file, then user file."""
    override = os.environ.get("RATSCAN_CONFIG")
    if override:
        return Path(override).expanduser()
    local = Path.cwd() / "ratscan.toml"
    if local.is_file():
        return local
    user = user_config_path()
    if user.is_file():
        return user
    return None


_SECTIONS = {
    "limits",
    "analysis",
    "detection",
    "exclusions",
    "reports",
    "history",
    "logging",
    "updates",
    "integrations",
}


def _require_type(value: Any, expected: type | tuple[type, ...], label: str) -> Any:
    if isinstance(value, bool) and bool not in (
        expected if isinstance(expected, tuple) else (expected,)
    ):
        raise ConfigError(f"{label} must be {_type_name(expected)}.")
    if not isinstance(value, expected):
        raise ConfigError(f"{label} must be {_type_name(expected)}.")
    return value


def _type_name(expected: type | tuple[type, ...]) -> str:
    if isinstance(expected, tuple):
        return " or ".join(t.__name__ for t in expected)
    return expected.__name__


def _string_list(value: Any, label: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ConfigError(f"{label} must be a list of strings.")
    return tuple(value)


def _as_limits(section: dict[str, Any], base: Limits) -> Limits:
    known = set(DEFAULT_LIMITS_SECTION)
    for key in section:
        if key not in known:
            raise ConfigError(f"Unknown limits key: {key}")
    values: dict[str, Any] = {}
    for key, raw in section.items():
        if key in ("max_compression_ratio", "timeout_seconds"):
            if isinstance(raw, bool) or not isinstance(raw, (int, float)):
                raise ConfigError(f"limits.{key} must be a number.")
            values[key] = float(raw)
        else:
            if isinstance(raw, bool) or not isinstance(raw, int):
                raise ConfigError(f"limits.{key} must be an integer.")
            values[key] = int(raw)
        if values[key] < LIMIT_MINIMUMS[key]:
            raise ConfigError(f"limits.{key} must be at least {LIMIT_MINIMUMS[key]}.")
        if values[key] > LIMIT_CEILINGS[key]:
            raise ConfigError(
                f"limits.{key} exceeds the hard safety ceiling of {LIMIT_CEILINGS[key]}."
            )
    return replace(base, **values)


def _as_int_list(value: Any, label: str) -> tuple[str, ...]:
    return _string_list(value, label)


def config_from_dict(raw: dict[str, Any], base: Config | None = None) -> Config:
    """Validate a parsed TOML mapping and return a Config."""
    base = base or Config()
    for section in raw:
        if section not in _SECTIONS:
            raise ConfigError(f"Unknown configuration section: {section}")
    config = base
    if "limits" in raw:
        section = raw["limits"]
        if not isinstance(section, dict):
            raise ConfigError("limits must be a table.")
        config = replace(config, limits=_as_limits(section, config.limits))
    if "analysis" in raw:
        section = raw["analysis"]
        if not isinstance(section, dict):
            raise ConfigError("analysis must be a table.")
        for key in section:
            if key not in ("enabled_analyzers", "jobs"):
                raise ConfigError(f"Unknown analysis key: {key}")
        if "enabled_analyzers" in section:
            analyzers = _string_list(section["enabled_analyzers"], "analysis.enabled_analyzers")
            unknown = [name for name in analyzers if name not in KNOWN_ANALYZERS]
            if unknown:
                raise ConfigError(f"Unknown analyzer(s): {', '.join(unknown)}")
            if not analyzers:
                raise ConfigError("analysis.enabled_analyzers must contain at least one analyzer.")
            config = replace(config, enabled_analyzers=tuple(analyzers))
        if "jobs" in section:
            jobs = _require_type(section["jobs"], int, "analysis.jobs")
            if jobs < 0 or jobs > 32:
                raise ConfigError("analysis.jobs must be between 0 and 32.")
            config = replace(config, jobs=jobs)
    if "detection" in raw:
        section = raw["detection"]
        if not isinstance(section, dict):
            raise ConfigError("detection must be a table.")
        for key in section:
            if key not in ("enabled_rules", "disabled_rules"):
                raise ConfigError(f"Unknown detection key: {key}")
        if "enabled_rules" in section:
            config = replace(
                config,
                enabled_rules=_string_list(section["enabled_rules"], "detection.enabled_rules"),
            )
        if "disabled_rules" in section:
            config = replace(
                config,
                disabled_rules=_string_list(section["disabled_rules"], "detection.disabled_rules"),
            )
    if "exclusions" in raw:
        section = raw["exclusions"]
        if not isinstance(section, dict):
            raise ConfigError("exclusions must be a table.")
        for key in section:
            if key != "patterns":
                raise ConfigError(f"Unknown exclusions key: {key}")
        config = replace(
            config, exclusions=_string_list(section.get("patterns", []), "exclusions.patterns")
        )
    if "reports" in raw:
        section = raw["reports"]
        if not isinstance(section, dict):
            raise ConfigError("reports must be a table.")
        for key in section:
            if key != "directory":
                raise ConfigError(f"Unknown reports key: {key}")
        if "directory" in section:
            config = replace(
                config,
                report_directory=_require_type(section["directory"], str, "reports.directory"),
            )
    if "history" in raw:
        section = raw["history"]
        if not isinstance(section, dict):
            raise ConfigError("history must be a table.")
        for key in section:
            if key not in ("enabled", "database"):
                raise ConfigError(f"Unknown history key: {key}")
        if "enabled" in section:
            config = replace(
                config, history_enabled=_require_type(section["enabled"], bool, "history.enabled")
            )
        if "database" in section:
            config = replace(
                config,
                history_database=_require_type(section["database"], str, "history.database"),
            )
    if "logging" in raw:
        section = raw["logging"]
        if not isinstance(section, dict):
            raise ConfigError("logging must be a table.")
        for key in section:
            if key != "level":
                raise ConfigError(f"Unknown logging key: {key}")
        if "level" in section:
            level = _require_type(section["level"], str, "logging.level").upper()
            if level not in LOG_LEVELS:
                raise ConfigError(f"logging.level must be one of: {', '.join(LOG_LEVELS)}.")
            config = replace(config, log_level=level)
    if "updates" in raw:
        section = raw["updates"]
        if not isinstance(section, dict):
            raise ConfigError("updates must be a table.")
        for key in section:
            if key not in ("rules_source", "intel_source"):
                raise ConfigError(f"Unknown updates key: {key}")
        if "rules_source" in section:
            config = replace(
                config,
                rules_source=_require_type(section["rules_source"], str, "updates.rules_source"),
            )
        if "intel_source" in section:
            config = replace(
                config,
                intel_source=_require_type(section["intel_source"], str, "updates.intel_source"),
            )
    if "integrations" in raw:
        section = raw["integrations"]
        if not isinstance(section, dict):
            raise ConfigError("integrations must be a table.")
        current = config.integrations
        for key in section:
            if key not in (
                "clamav_enabled",
                "clamav_path",
                "clamav_database",
                "yara_enabled",
                "yara_rules_dir",
            ):
                raise ConfigError(f"Unknown integrations key: {key}")
        updates: dict[str, Any] = {}
        for key in ("clamav_enabled", "yara_enabled"):
            if key in section:
                updates[key] = _require_type(section[key], bool, f"integrations.{key}")
        for key in ("clamav_path", "clamav_database", "yara_rules_dir"):
            if key in section:
                updates[key] = _require_type(section[key], str, f"integrations.{key}")
        config = replace(config, integrations=replace(current, **updates))
    return config


def load_config(path: str | os.PathLike[str] | None = None, *, explicit: bool = False) -> Config:
    """Load configuration from ``path`` (or the default location)."""
    if path is None:
        resolved = default_config_path()
        if resolved is None:
            return Config()
        explicit = False
    else:
        resolved = Path(path).expanduser()
        explicit = True
    if not resolved.exists():
        if explicit:
            raise ConfigError(f"Configuration file not found: {resolved}")
        return Config()
    try:
        with resolved.open("rb") as handle:
            raw = tomllib.load(handle)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"Invalid TOML in {resolved}: {exc}") from exc
    except OSError as exc:
        raise ConfigError(f"Cannot read configuration file {resolved}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError("Configuration root must be a table.")
    return config_from_dict(raw)


def config_to_dict(config: Config) -> dict[str, Any]:
    """Serialisable view used by ``ratscan config show``."""
    return {
        "limits": asdict(config.limits),
        "analysis": {
            "enabled_analyzers": list(config.enabled_analyzers),
            "jobs": config.jobs,
        },
        "detection": {
            "enabled_rules": list(config.enabled_rules),
            "disabled_rules": list(config.disabled_rules),
        },
        "exclusions": {"patterns": list(config.exclusions)},
        "reports": {"directory": config.report_directory},
        "history": {
            "enabled": config.history_enabled,
            "database": config.history_database,
        },
        "logging": {"level": config.log_level},
        "updates": {
            "rules_source": config.rules_source,
            "intel_source": config.intel_source,
        },
        "integrations": asdict(config.integrations),
        "fingerprint": config.fingerprint(),
    }
