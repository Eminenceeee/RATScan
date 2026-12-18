"""Minecraft mod and plugin metadata parsing.

Supports Fabric, Quilt, Forge, NeoForge, legacy mcmod.info, Bukkit/Spigot
plugin.yml and Paper paper-plugin.yml. Parsers are tolerant, never execute
content, and report malformed metadata as issues rather than crashing.
"""

from __future__ import annotations

import json
import re
import tomllib
from typing import Any

from ratscan.context import AnalysisContext, MetadataFile

METADATA_KINDS: dict[str, str] = {
    "meta-inf/manifest.mf": "manifest",
    "fabric.mod.json": "fabric",
    "quilt.mod.json": "quilt",
    "mcmod.info": "mcmod",
    "meta-inf/mods.toml": "forge",
    "meta-inf/neoforge.mods.toml": "neoforge",
    "mods.toml": "forge",
    "plugin.yml": "bukkit",
    "paper-plugin.yml": "paper",
}

PLATFORM_LABELS = {
    "fabric": "Fabric",
    "quilt": "Quilt",
    "forge": "Forge",
    "neoforge": "NeoForge",
    "mcmod": "Legacy Forge (mcmod.info)",
    "bukkit": "Bukkit/Spigot",
    "paper": "Paper",
}

SUSPICIOUS_TEXT_RE = re.compile(
    r"[\u202a-\u202e\u2066-\u2069\u200e\u200f\u200b-\u200d\u2060\ufeff]"
)
MAX_METADATA_BYTES = 1024 * 1024


def metadata_kind_for(path: str) -> str | None:
    """Return the metadata kind for an archive entry path, if any."""
    normalized = path.replace("\\", "/").lstrip("/")
    if normalized.startswith("./"):
        normalized = normalized[2:]
    return METADATA_KINDS.get(normalized.lower())


def normalize_archive_path(path: str) -> str:
    normalized = path.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized.lstrip("/")


class YamlSubsetError(ValueError):
    """Raised when a YAML file uses syntax outside the supported subset."""


def _strip_comment(line: str) -> str:
    quote: str | None = None
    for index, ch in enumerate(line):
        if quote:
            if ch == quote and (index == 0 or line[index - 1] != "\\"):
                quote = None
        elif ch in ("'", '"'):
            quote = ch
        elif ch == "#" and (index == 0 or line[index - 1].isspace()):
            return line[:index]
    return line


def _parse_scalar(text: str, _depth: int = 0) -> Any:
    text = text.strip()
    if not text or text in ("~", "null", "Null", "NULL"):
        return None
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
        inner = text[1:-1]
        if text[0] == '"':
            inner = inner.replace('\\"', '"').replace("\\\\", "\\")
        else:
            inner = inner.replace("''", "'")
        return inner
    if text.startswith("[") and text.endswith("]"):
        if _depth >= 32:
            raise YamlSubsetError("YAML flow nesting is too deep")
        inner = text[1:-1].strip()
        if not inner:
            return []
        items: list[Any] = []
        current = ""
        quote: str | None = None
        for ch in inner:
            if quote:
                current += ch
                if ch == quote:
                    quote = None
            elif ch in ("'", '"'):
                quote = ch
                current += ch
            elif ch == ",":
                items.append(_parse_scalar(current, _depth + 1))
                current = ""
            else:
                current += ch
        items.append(_parse_scalar(current, _depth + 1))
        return items
    return text


def parse_simple_yaml(text: str) -> Any:
    """Parse the small YAML subset used by plugin.yml and paper-plugin.yml."""
    raw_lines: list[tuple[int, str]] = []
    for raw in text.splitlines():
        if "\t" in raw[: len(raw) - len(raw.lstrip())]:
            raise YamlSubsetError("tab indentation is not supported in YAML")
        cleaned = _strip_comment(raw).rstrip()
        if not cleaned.strip():
            continue
        if cleaned.strip() in ("---", "..."):
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        raw_lines.append((indent, cleaned.strip()))

    def parse_block(index: int, indent: int, depth: int = 0) -> tuple[Any, int]:
        if depth > 32:
            raise YamlSubsetError("YAML nesting is too deep")
        if index >= len(raw_lines):
            return {}, index
        first_indent, first_text = raw_lines[index]
        if first_indent < indent:
            return {}, index
        if first_text.startswith("- ") or first_text == "-":
            items: list[Any] = []
            while index < len(raw_lines):
                line_indent, line_text = raw_lines[index]
                if line_indent < indent:
                    break
                if line_indent > indent or not (line_text.startswith("- ") or line_text == "-"):
                    raise YamlSubsetError(f"unexpected YAML line: {line_text[:60]!r}")
                item_text = line_text[2:].strip() if line_text.startswith("- ") else ""
                if not item_text:
                    nested, index = parse_block(index + 1, indent + 1, depth + 1)
                    items.append(nested)
                elif ":" in item_text and not item_text.startswith(("'", '"', "[")):
                    # Mapping entry inside a list item, possibly with more keys below.
                    key, _, rest = item_text.partition(":")
                    mapping: dict[str, Any] = {}
                    if rest.strip():
                        mapping[key.strip()] = _parse_scalar(rest)
                        index += 1
                    else:
                        index += 1
                        if index < len(raw_lines) and raw_lines[index][0] > indent:
                            nested, index = parse_block(index, raw_lines[index][0], depth + 1)
                            mapping[key.strip()] = nested
                        else:
                            mapping[key.strip()] = None
                    while index < len(raw_lines) and raw_lines[index][0] > indent:
                        more, index = parse_block(index, raw_lines[index][0], depth + 1)
                        if not isinstance(more, dict):
                            raise YamlSubsetError(
                                f"unexpected YAML line in list item: {raw_lines[index - 1][1][:60]!r}"
                            )
                        mapping.update(more)
                    items.append(mapping)
                else:
                    items.append(_parse_scalar(item_text))
                    index += 1
            return items, index
        mapping = {}
        while index < len(raw_lines):
            line_indent, line_text = raw_lines[index]
            if line_indent < indent:
                break
            if line_indent > indent:
                raise YamlSubsetError(f"unexpected indentation near {line_text[:60]!r}")
            if line_text.startswith("- "):
                break
            if ":" not in line_text:
                raise YamlSubsetError(f"expected 'key: value' but found {line_text[:60]!r}")
            key, _, rest = line_text.partition(":")
            key = key.strip().strip("'\"")
            if not key:
                raise YamlSubsetError("empty YAML key")
            rest = rest.strip()
            if rest in ("|", ">", "|-", ">-", "|+", ">+"):
                folded = rest.startswith(">")
                block_lines: list[str] = []
                index += 1
                while index < len(raw_lines) and raw_lines[index][0] > indent:
                    block_lines.append(raw_lines[index][1])
                    index += 1
                mapping[key] = (" " if folded else "\n").join(block_lines)
            elif rest:
                mapping[key] = _parse_scalar(rest)
                index += 1
            else:
                index += 1
                if index < len(raw_lines) and raw_lines[index][0] > indent:
                    nested, index = parse_block(index, raw_lines[index][0], depth + 1)
                    mapping[key] = nested
                elif (
                    index < len(raw_lines)
                    and raw_lines[index][0] == indent
                    and raw_lines[index][1].startswith("- ")
                ):
                    # YAML allows a list at the same indentation as its key.
                    nested, index = parse_block(index, indent, depth + 1)
                    mapping[key] = nested
                else:
                    mapping[key] = None
        return mapping, index

    if not raw_lines:
        return {}
    value, end = parse_block(0, raw_lines[0][0], 0)
    if end != len(raw_lines):
        raise YamlSubsetError("could not parse the whole YAML document")
    return value


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return ", ".join(_text(item) for item in value if item is not None)
    return str(value).strip()


def _string_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item) for item in value if isinstance(item, (str, int, float))]
    if isinstance(value, dict):
        return [str(key) for key in value]
    return [str(value)]


def _authors_text(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        result = []
        for item in value:
            if isinstance(item, str):
                result.append(item)
            elif isinstance(item, dict) and item.get("name"):
                result.append(str(item["name"]))
        return result
    if isinstance(value, str):
        return [part.strip() for part in value.split(",") if part.strip()]
    return [str(value)]


class MetadataAnalyzer:
    def __init__(self, ctx: AnalysisContext) -> None:
        self.ctx = ctx
        self.summary: dict[str, Any] = {
            "detected": False,
            "platforms": [],
            "mods": [],
            "plugins": [],
            "metadata_files": [],
            "issues": [],
            "manifest": {},
            "signed": False,
            "signature_files": [],
        }
        self._platforms: set[str] = set()

    # -- reporting helpers ------------------------------------------------
    def issue(
        self, path: str, archive: str, message: str, signal: str | None, value: str = ""
    ) -> None:
        self.summary["issues"].append({"file": path, "archive": archive, "message": message})
        if signal:
            self.ctx.add_signal(
                signal,
                value or path,
                entry=archive if archive else path,
                source="minecraft-metadata",
                detail=message[:240],
            )

    def _entry_exists(self, archive_label: str, class_name: str) -> bool:
        entries = self.ctx.java.archive_entries.get(archive_label, set())
        normalized = class_name.replace("\\", "/").lstrip("/")
        if "::" in normalized:
            normalized = normalized.split("::", 1)[0]
        if normalized.endswith(".class"):
            candidates = [normalized]
        else:
            path = normalized.replace(".", "/") + ".class"
            candidates = [path]
        for candidate in candidates:
            if candidate in entries:
                return True
            prefix = candidate[: -len(".class")] + "$"
            if any(entry.startswith(prefix) and entry.endswith(".class") for entry in entries):
                return True
        return False

    def _check_class_exists(self, archive: str, class_name: str, path: str, signal: str) -> None:
        if not class_name:
            return
        entries = self.ctx.java.archive_entries.get(archive)
        if not entries:
            return  # no archive inventory available (e.g. standalone metadata file)
        if not self._entry_exists(archive, class_name):
            self.issue(
                path,
                archive,
                f"Declared class '{class_name}' is not present in the archive.",
                signal,
                f"{archive}!{path}: {class_name}",
            )

    def _check_resource_exists(self, archive: str, resource: str, path: str, what: str) -> None:
        entries = self.ctx.java.archive_entries.get(archive)
        if not entries:
            return
        normalized = normalize_archive_path(resource)
        if normalized not in entries:
            self.issue(
                path,
                archive,
                f"Referenced {what} '{resource}' is not present in the archive.",
                "mc.meta.mixin_missing",
                f"{archive}!{path}: {resource}",
            )

    def _suspicious_text(self, archive: str, path: str, values: list[str]) -> None:
        for item in values:
            if SUSPICIOUS_TEXT_RE.search(item):
                self.issue(
                    path,
                    archive,
                    "Metadata contains invisible or text-direction control characters.",
                    "mc.meta.suspicious_text",
                    f"{archive}!{path}",
                )
                return

    def ingest(self, file: MetadataFile) -> None:
        if len(file.data) > MAX_METADATA_BYTES:
            self.issue(
                file.path, file.archive_label, "Metadata file is too large and was skipped.", None
            )
            self.ctx.add_limitation(f"Skipped oversized metadata file: {file.path}")
            return
        kind = metadata_kind_for(file.path) or file.kind
        self.summary["detected"] = True
        self.summary["metadata_files"].append(
            {"path": file.path, "kind": kind, "archive": file.archive_label}
        )
        try:
            text = file.data.decode("utf-8-sig")
        except UnicodeDecodeError:
            self.issue(
                file.path,
                file.archive_label,
                "Metadata is not valid UTF-8.",
                "mc.meta.malformed",
                f"{file.archive_label}!{file.path}",
            )
            return
        handler = getattr(self, f"_parse_{kind}", None)
        if handler is None:
            return
        try:
            handler(file.archive_label, file.path, text)
            self.summary["detected"] = True
        except (
            ValueError,
            json.JSONDecodeError,
            tomllib.TOMLDecodeError,
            YamlSubsetError,
            RecursionError,
        ) as exc:
            self.issue(
                file.path,
                file.archive_label,
                f"Could not parse metadata: {type(exc).__name__}: {exc}"[:240],
                "mc.meta.malformed",
                f"{file.archive_label}!{file.path}",
            )

    # -- individual formats -----------------------------------------------
    def _parse_manifest(self, archive: str, path: str, text: str) -> None:
        attributes: dict[str, str] = {}
        current_key: str | None = None
        malformed = False
        in_main = True
        for line in text.splitlines():
            if not line.strip():
                in_main = False
                continue
            if not in_main:
                continue
            if line.startswith(" ") and current_key is not None:
                attributes[current_key] += line[1:]
                continue
            if ":" not in line:
                malformed = True
                continue
            key, _, value = line.partition(":")
            current_key = key.strip()
            attributes[current_key] = value.strip().lstrip(" ")
        if malformed:
            self.issue(
                path,
                archive,
                "Manifest contains malformed lines.",
                "mc.meta.malformed",
                f"{archive}!{path}",
            )
        lowered = {key.lower(): value for key, value in attributes.items()}
        manifest_summary = {
            "main_class": lowered.get("main-class", ""),
            "title": lowered.get("implementation-title", ""),
            "version": lowered.get("implementation-version", ""),
            "vendor": lowered.get("implementation-vendor", ""),
            "created_by": lowered.get("created-by", ""),
            "built_by": lowered.get("built-by", ""),
            "automatic_module_name": lowered.get("automatic-module-name", ""),
            "multi_release": lowered.get("multi-release", ""),
            "launcher_agent_class": lowered.get("launcher-agent-class", ""),
            "premain_class": lowered.get("premain-class", ""),
            "agent_class": lowered.get("agent-class", ""),
            "class_path": lowered.get("class-path", ""),
        }
        if not self.summary["manifest"]:
            self.summary["manifest"] = manifest_summary
        agent_entry = (
            manifest_summary["premain_class"]
            or manifest_summary["agent_class"]
            or manifest_summary["launcher_agent_class"]
        )
        if agent_entry:
            self.ctx.add_signal(
                "mc.meta.java_agent",
                agent_entry,
                entry=archive,
                source="minecraft-metadata",
                detail="Manifest declares a Java agent entry point.",
            )
        self._suspicious_text(
            archive, path, [manifest_summary["title"], manifest_summary["vendor"]]
        )

    def _require_fields(
        self, archive: str, path: str, data: dict[str, Any], fields: tuple[str, ...]
    ) -> None:
        for field_name in fields:
            if not _text(data.get(field_name)):
                self.issue(
                    path,
                    archive,
                    f"Required metadata field '{field_name}' is missing or empty.",
                    "mc.meta.missing_field",
                    f"{archive}!{path}: {field_name}",
                )

    def _parse_fabric(self, archive: str, path: str, text: str) -> None:
        data = json.loads(text)
        if not isinstance(data, dict):
            raise ValueError("fabric.mod.json root must be an object")
        self._require_fields(archive, path, data, ("id", "version"))
        entrypoints = data.get("entrypoints") or {}
        if not isinstance(entrypoints, dict):
            entrypoints = {}
        entrypoint_classes: list[str] = []
        for key, values in entrypoints.items():
            for value in _string_list(values):
                if isinstance(value, dict):
                    value = str(value.get("value", ""))
                if value:
                    entrypoint_classes.append(f"{key}:{value}")
        for entry in entrypoint_classes:
            _, _, value = entry.partition(":")
            if value.startswith(".") or value.startswith("/"):
                continue
            class_name = value.split("::", 1)[0]
            if class_name:
                self._check_class_exists(archive, class_name, path, "mc.meta.entrypoint_missing")
        mixins = data.get("mixins") or []
        for mixin in mixins if isinstance(mixins, list) else []:
            config = mixin.get("config") if isinstance(mixin, dict) else mixin
            if isinstance(config, str) and config:
                self._check_resource_exists(archive, config, path, "mixin configuration")
        depends = data.get("depends") if isinstance(data.get("depends"), dict) else {}
        minecraft_versions = _string_list(depends.get("minecraft"))
        self._platforms.add("fabric")
        self._suspicious_text(
            archive,
            path,
            [_text(data.get("name")), _text(data.get("description")), _text(data.get("id"))],
        )
        self.summary["mods"].append(
            {
                "platform": "fabric",
                "archive": archive,
                "id": _text(data.get("id")),
                "name": _text(data.get("name")) or _text(data.get("id")),
                "version": _text(data.get("version")),
                "authors": _authors_text(data.get("authors")),
                "description": _text(data.get("description"))[:500],
                "license": _text(data.get("license")),
                "environment": _text(data.get("environment")),
                "entrypoints": {key: _string_list(value) for key, value in entrypoints.items()},
                "dependencies": {
                    key: _string_list(value)
                    for key, value in depends.items()
                    if isinstance(value, (str, list))
                },
                "minecraft_versions": minecraft_versions,
                "mixins": _string_list(mixins),
                "metadata_file": path,
            }
        )

    def _parse_quilt(self, archive: str, path: str, text: str) -> None:
        data = json.loads(text)
        if not isinstance(data, dict):
            raise ValueError("quilt.mod.json root must be an object")
        loader = data.get("quilt_loader") if isinstance(data.get("quilt_loader"), dict) else {}
        if not loader:
            self.issue(
                path,
                archive,
                "quilt.mod.json is missing the quilt_loader object.",
                "mc.meta.missing_field",
                f"{archive}!{path}: quilt_loader",
            )
        self._require_fields(archive, path, loader, ("id", "version"))
        metadata = loader.get("metadata") if isinstance(loader.get("metadata"), dict) else {}
        entrypoints = (
            loader.get("entrypoints") if isinstance(loader.get("entrypoints"), dict) else {}
        )
        for value_list in entrypoints.values():
            for value in _string_list(value_list):
                class_name = value.split("::", 1)[0]
                if class_name and not class_name.startswith("."):
                    self._check_class_exists(
                        archive, class_name, path, "mc.meta.entrypoint_missing"
                    )
        depends = loader.get("depends") if isinstance(loader.get("depends"), dict) else {}
        minecraft_versions = _string_list(depends.get("minecraft"))
        self._platforms.add("quilt")
        self._suspicious_text(
            archive, path, [_text(metadata.get("name")), _text(metadata.get("description"))]
        )
        self.summary["mods"].append(
            {
                "platform": "quilt",
                "archive": archive,
                "id": _text(loader.get("id")),
                "name": _text(metadata.get("name")) or _text(loader.get("id")),
                "version": _text(loader.get("version")),
                "authors": _authors_text(metadata.get("contributors")),
                "description": _text(metadata.get("description"))[:500],
                "license": _text(metadata.get("license")),
                "entrypoints": {key: _string_list(value) for key, value in entrypoints.items()},
                "dependencies": {
                    key: _string_list(value)
                    for key, value in depends.items()
                    if isinstance(value, (str, list))
                },
                "minecraft_versions": minecraft_versions,
                "mixins": _string_list(data.get("mixin")),
                "metadata_file": path,
            }
        )

    def _parse_mcmod(self, archive: str, path: str, text: str) -> None:
        data = json.loads(text)
        mods: list[Any]
        if isinstance(data, dict):
            mods = data.get("modList") or data.get("modlist") or []
            if not isinstance(mods, list):
                raise ValueError("mcmod.info modList must be a list")
        elif isinstance(data, list):
            mods = data
        else:
            raise ValueError("mcmod.info root must be a list or object")
        self._platforms.add("mcmod")
        for item in mods[:50]:
            if not isinstance(item, dict):
                continue
            modid = _text(item.get("modid"))
            if not modid:
                self.issue(
                    path,
                    archive,
                    "mcmod.info entry has no modid.",
                    "mc.meta.missing_field",
                    f"{archive}!{path}: modid",
                )
            self.summary["mods"].append(
                {
                    "platform": "mcmod",
                    "archive": archive,
                    "id": modid,
                    "name": _text(item.get("name")) or modid,
                    "version": _text(item.get("version")),
                    "authors": _authors_text(item.get("authorList") or item.get("author")),
                    "description": _text(item.get("description"))[:500],
                    "license": "",
                    "entrypoints": {},
                    "dependencies": {
                        "required": _string_list(item.get("requiredMods")),
                        "dependencies": _string_list(item.get("dependencies")),
                    },
                    "minecraft_versions": _string_list(item.get("mcversion")),
                    "mixins": [],
                    "metadata_file": path,
                }
            )
            self._suspicious_text(
                archive, path, [_text(item.get("name")), _text(item.get("description"))]
            )

    def _parse_toml_mods(self, archive: str, path: str, text: str, platform: str) -> None:
        data = tomllib.loads(text)
        mods = data.get("mods")
        if not isinstance(mods, list) or not mods:
            self.issue(
                path,
                archive,
                "mods.toml has no [[mods]] entries.",
                "mc.meta.missing_field",
                f"{archive}!{path}: mods",
            )
            mods = []
        if not _text(data.get("modLoader")):
            self.issue(
                path,
                archive,
                "mods.toml is missing modLoader.",
                "mc.meta.missing_field",
                f"{archive}!{path}: modLoader",
            )
        dependencies = (
            data.get("dependencies") if isinstance(data.get("dependencies"), dict) else {}
        )
        mixins = data.get("mixins") if isinstance(data.get("mixins"), list) else []
        for mixin in mixins:
            if isinstance(mixin, dict) and _text(mixin.get("config")):
                self._check_resource_exists(
                    archive, _text(mixin.get("config")), path, "mixin configuration"
                )
        self._platforms.add(platform)
        for mod in mods:
            if not isinstance(mod, dict):
                continue
            mod_id = _text(mod.get("modId"))
            for field_name in ("modId", "version"):
                if not _text(mod.get(field_name)):
                    self.issue(
                        path,
                        archive,
                        f"Required field '{field_name}' is missing in [[mods]].",
                        "mc.meta.missing_field",
                        f"{archive}!{path}: {field_name}",
                    )
            mod_deps = dependencies.get(mod_id, []) if isinstance(dependencies, dict) else []
            dep_summary: dict[str, list[str]] = {}
            minecraft_versions: list[str] = []
            if isinstance(mod_deps, list):
                for dep in mod_deps:
                    if not isinstance(dep, dict):
                        continue
                    dep_id = _text(dep.get("modId"))
                    if not dep_id:
                        continue
                    dep_summary[dep_id] = [_text(dep.get("versionRange")), _text(dep.get("side"))]
                    if dep_id == "minecraft":
                        minecraft_versions.append(_text(dep.get("versionRange")) or "unspecified")
            self._suspicious_text(
                archive, path, [_text(mod.get("displayName")), _text(mod.get("description"))]
            )
            self.summary["mods"].append(
                {
                    "platform": platform,
                    "archive": archive,
                    "id": mod_id,
                    "name": _text(mod.get("displayName")) or mod_id,
                    "version": _text(mod.get("version")),
                    "authors": _authors_text(mod.get("authors") or data.get("authors")),
                    "description": _text(mod.get("description"))[:500],
                    "license": _text(data.get("license")),
                    "entrypoints": {},
                    "dependencies": dep_summary,
                    "minecraft_versions": minecraft_versions,
                    "mixins": [_text(m.get("config")) for m in mixins if isinstance(m, dict)],
                    "metadata_file": path,
                    "mod_loader": _text(data.get("modLoader")),
                }
            )

    def _parse_forge(self, archive: str, path: str, text: str) -> None:
        self._parse_toml_mods(archive, path, text, "forge")

    def _parse_neoforge(self, archive: str, path: str, text: str) -> None:
        self._parse_toml_mods(archive, path, text, "neoforge")

    def _parse_bukkit(self, archive: str, path: str, text: str, platform: str = "bukkit") -> None:
        data = parse_simple_yaml(text)
        if not isinstance(data, dict):
            raise ValueError("plugin descriptor root must be a mapping")
        self._platforms.add(platform)
        self._require_fields(archive, path, data, ("name", "version", "main"))
        main_class = _text(data.get("main"))
        self._check_class_exists(archive, main_class, path, "mc.meta.main_class_missing")
        commands = data.get("commands") if isinstance(data.get("commands"), dict) else {}
        permissions = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
        command_names = [str(key) for key in commands]
        permission_names = [str(key) for key in permissions]
        self.summary["plugins"].append(
            {
                "platform": platform,
                "archive": archive,
                "name": _text(data.get("name")),
                "version": _text(data.get("version")),
                "main": main_class,
                "api_version": _text(data.get("api-version")),
                "authors": _authors_text(data.get("authors") or data.get("author")),
                "description": _text(data.get("description"))[:500],
                "website": _text(data.get("website")),
                "depend": _string_list(data.get("depend")),
                "softdepend": _string_list(data.get("softdepend")),
                "loadbefore": _string_list(data.get("loadbefore")),
                "commands": command_names[:200],
                "permissions": permission_names[:200],
                "metadata_file": path,
            }
        )
        self._suspicious_text(
            archive,
            path,
            [_text(data.get("name")), _text(data.get("description")), _text(data.get("main"))],
        )

    def _parse_paper(self, archive: str, path: str, text: str) -> None:
        self._parse_bukkit(archive, path, text, platform="paper")

    # -- finalisation ------------------------------------------------------
    def finish(self) -> dict[str, Any]:
        self.summary["platforms"] = sorted(self._platforms)
        if len(self._platforms) > 1:
            self.ctx.add_signal(
                "mc.meta.multiple_platforms",
                ",".join(sorted(self._platforms)),
                entry=self.ctx.target_label,
                source="minecraft-metadata",
                detail="Archive declares metadata for multiple mod loaders.",
            )
        has_classes = bool(self.ctx.java.classes)
        if self.summary["detected"]:
            self.ctx.add_capability(
                "Minecraft metadata parsing ("
                + ", ".join(sorted(PLATFORM_LABELS.get(p, p) for p in self._platforms))
                + ")"
            )
        elif has_classes and self.ctx.java.archive_entries:
            self.ctx.add_signal(
                "mc.meta.missing",
                self.ctx.target_label,
                entry=self.ctx.target_label,
                source="minecraft-metadata",
                detail="JAR contains Java classes but no recognized mod or plugin metadata.",
            )
        # Signed-JAR presence (signatures are recorded, not cryptographically verified).
        signature_files: list[str] = []
        signed_archives = 0
        for archive_label, entries in self.ctx.java.archive_entries.items():
            for entry in entries:
                upper = entry.upper()
                if upper.startswith("META-INF/") and (
                    upper.endswith(".SF")
                    or upper.endswith(".RSA")
                    or upper.endswith(".DSA")
                    or upper.endswith(".EC")
                ):
                    signature_files.append(f"{archive_label}!{entry}")
            if any(item.startswith(f"{archive_label}!") for item in signature_files):
                signed_archives += 1
        self.summary["signature_files"] = sorted(set(signature_files))[:50]
        self.summary["signed"] = bool(signature_files)
        if signed_archives:
            self.ctx.add_capability(
                "JAR signature files detected (presence only; signatures are not verified)"
            )
        return self.summary


def analyze_metadata(ctx: AnalysisContext) -> dict[str, Any]:
    analyzer = MetadataAnalyzer(ctx)
    for file in ctx.java.metadata_files:
        analyzer.ingest(file)
    return analyzer.finish()
