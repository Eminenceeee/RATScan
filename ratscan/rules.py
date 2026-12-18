"""Extensible detection-rule engine with declarative, testable rules.

Rules are JSON documents with a stable schema:

    {
      "id": "RATSCAN-JAVA-001",
      "name": "Short human-readable name",
      "category": "credential-theft",
      "description": "What the rule means.",
      "severity": "HIGH",
      "confidence": "MEDIUM",
      "conditions": {"all": [...]},
      "evidence_required": ["signal.key", ...],
      "remediation": "What the user should do.",
      "tags": ["java"],
      "tests": [
        {"name": "positive case", "expect": true, "signals": ["signal.key", ...]},
        {"name": "negative case", "expect": false, "signals": ["java.network"]}
      ]
    }

Condition forms:
    {"signal": "key", "value_matches": "regex", "min_count": 1}
    {"all": [cond, ...]} / {"any": [cond, ...]} / {"none": [cond, ...]}
    {"at_least": {"count": 2, "of": [cond, ...]}}
    {"together": ["key.a", "key.b"], "scope": "method"|"class"|"entry"|"file"}
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

from ratscan.context import Signal, SignalStore
from ratscan.models import Confidence, Evidence, Finding, Severity

RULE_ID_RE = re.compile(r"^[A-Z0-9][A-Z0-9_-]{2,63}$")
SCOPES = ("method", "class", "entry", "file")
MAX_CONDITION_DEPTH = 16
MAX_CONDITION_NODES = 512
MAX_REGEX_LENGTH = 512
MAX_RULE_TESTS = 200
MAX_EVIDENCE_KEYS = 64
REQUIRED_RULE_FIELDS = (
    "id",
    "name",
    "category",
    "description",
    "severity",
    "confidence",
    "conditions",
    "evidence_required",
    "remediation",
    "tests",
)


class RuleValidationError(ValueError):
    """Raised when a rule document is malformed."""


class RuleExecutionError(RuntimeError):
    """Raised when a rule condition cannot be evaluated."""


@dataclass(frozen=True)
class Rule:
    rule_id: str
    name: str
    category: str
    description: str
    severity: Severity
    confidence: Confidence
    conditions: dict[str, Any]
    evidence_required: tuple[str, ...]
    remediation: str
    tests: tuple[dict[str, Any], ...] = ()
    tags: tuple[str, ...] = ()
    max_evidence: int = 6
    origin: str = "builtin"

    def to_finding(self, store: SignalStore) -> Finding | None:
        matched = evaluate_condition(self.conditions, store)
        if matched is None:
            return None
        evidence_signals: list[Signal] = []
        for key in self.evidence_required:
            evidence_signals.extend(store.get(key))
        evidence_signals.extend(matched)
        if not evidence_signals:
            # Matched only through negative conditions; collect any referenced keys.
            for key in _referenced_signal_keys(self.conditions):
                evidence_signals.extend(store.get(key))
        evidence: list[Evidence] = []
        seen: set[tuple[str, str]] = set()
        for signal in evidence_signals:
            item = signal.to_evidence()
            ident = (item["summary"], item["location"])
            if ident in seen:
                continue
            seen.add(ident)
            evidence.append(Evidence(**item))
            if len(evidence) >= self.max_evidence:
                break
        if not evidence:
            return None
        primary = evidence_signals[0]
        return Finding(
            rule_id=self.rule_id,
            name=self.name,
            category=self.category,
            severity=self.severity,
            confidence=self.confidence,
            explanation=self.description,
            remediation=self.remediation,
            evidence=evidence,
            location=primary.location(),
            class_name=primary.class_name,
            method=primary.method,
            tags=list(self.tags),
            source="ratscan",
        )


def _referenced_signal_keys(condition: dict[str, Any]) -> list[str]:
    keys: list[str] = []
    if "signal" in condition:
        keys.append(condition["signal"])
    if "together" in condition:
        keys.extend(condition["together"])
    for combiner in ("all", "any", "none"):
        for sub in condition.get(combiner, ()):
            keys.extend(_referenced_signal_keys(sub))
    for sub in condition.get("at_least", {}).get("of", ()):
        keys.extend(_referenced_signal_keys(sub))
    return keys


def _signal_condition(condition: dict[str, Any], store: SignalStore) -> list[Signal] | None:
    key = condition["signal"]
    pattern = condition.get("value_matches")
    min_count = condition.get("min_count", 1)
    if pattern is None:
        signals = store.get(key)
    else:
        try:
            compiled = re.compile(pattern, re.IGNORECASE)
        except re.error as exc:
            raise RuleExecutionError(
                f"Invalid regex in rule condition: {pattern!r}: {exc}"
            ) from exc
        signals = [item for item in store.get(key) if compiled.search(item.value)]
    if len(signals) < min_count:
        return None
    return signals[: min(len(signals), 6)]


def evaluate_condition(
    condition: dict[str, Any], store: SignalStore, _depth: int = 0
) -> list[Signal] | None:
    """Return matching evidence signals, or None when the condition is false."""
    if _depth > MAX_CONDITION_DEPTH:
        raise RuleExecutionError("Rule condition nesting is too deep.")
    if not isinstance(condition, dict):
        raise RuleExecutionError("Condition must be an object.")
    if "signal" in condition:
        return _signal_condition(condition, store)
    if "together" in condition:
        keys = condition["together"]
        if not isinstance(keys, list) or not all(isinstance(k, str) for k in keys):
            raise RuleExecutionError("'together' must be a list of signal keys.")
        scope = condition.get("scope", "file")
        if scope not in SCOPES:
            raise RuleExecutionError(f"Unknown scope: {scope}")
        return store.together(keys, scope)
    if "all" in condition:
        subs = condition["all"]
        if not isinstance(subs, list):
            raise RuleExecutionError("'all' must be a list of conditions.")
        collected: list[Signal] = []
        for sub in subs:
            result = evaluate_condition(sub, store, _depth + 1)
            if result is None:
                return None
            collected.extend(result)
        return collected
    if "any" in condition:
        subs = condition["any"]
        if not isinstance(subs, list):
            raise RuleExecutionError("'any' must be a list of conditions.")
        for sub in subs:
            result = evaluate_condition(sub, store, _depth + 1)
            if result is not None:
                return result
        return None
    if "none" in condition:
        subs = condition["none"]
        if not isinstance(subs, list):
            raise RuleExecutionError("'none' must be a list of conditions.")
        for sub in subs:
            if evaluate_condition(sub, store, _depth + 1) is not None:
                return None
        return []
    if "at_least" in condition:
        spec = condition["at_least"]
        if not isinstance(spec, dict) or not isinstance(spec.get("of"), list):
            raise RuleExecutionError("'at_least' requires {'count': n, 'of': [...]}.")
        count = int(spec.get("count", 1))
        collected = []
        hits = 0
        for sub in spec["of"]:
            result = evaluate_condition(sub, store, _depth + 1)
            if result is not None:
                hits += 1
                collected.extend(result)
        return collected if hits >= count else None
    raise RuleExecutionError(f"Unsupported condition form: {sorted(condition)}")


def validate_conditions(condition: Any) -> None:
    _validate_conditions(condition, 0, [0])


def _validate_conditions(condition: Any, depth: int, nodes: list[int]) -> None:
    if depth > MAX_CONDITION_DEPTH:
        raise RuleValidationError("conditions are nested too deeply.")
    nodes[0] += 1
    if nodes[0] > MAX_CONDITION_NODES:
        raise RuleValidationError("conditions contain too many nodes.")
    if not isinstance(condition, dict) or not condition:
        raise RuleValidationError("conditions must be a non-empty object.")
    if "signal" in condition:
        if not isinstance(condition["signal"], str) or not condition["signal"]:
            raise RuleValidationError("condition.signal must be a non-empty string.")
        if "min_count" in condition and (
            isinstance(condition["min_count"], bool)
            or not isinstance(condition["min_count"], int)
            or condition["min_count"] < 1
        ):
            raise RuleValidationError("condition.min_count must be a positive integer.")
        if "value_matches" in condition:
            pattern = condition["value_matches"]
            if not isinstance(pattern, str) or len(pattern) > MAX_REGEX_LENGTH:
                raise RuleValidationError(
                    f"condition.value_matches must be a string of at most {MAX_REGEX_LENGTH} characters."
                )
            try:
                re.compile(pattern)
            except (re.error, TypeError) as exc:
                raise RuleValidationError(f"invalid value_matches regex: {exc}") from exc
        extra = set(condition) - {"signal", "value_matches", "min_count"}
        if extra:
            raise RuleValidationError(f"Unknown signal condition field(s): {sorted(extra)}")
        return
    if "together" in condition:
        keys = condition["together"]
        if (
            not isinstance(keys, list)
            or len(keys) < 2
            or len(keys) > MAX_EVIDENCE_KEYS
            or not all(isinstance(k, str) and k for k in keys)
        ):
            raise RuleValidationError("together requires at least two signal keys.")
        if condition.get("scope", "file") not in SCOPES:
            raise RuleValidationError(f"invalid scope: {condition.get('scope')}")
        extra = set(condition) - {"together", "scope"}
        if extra:
            raise RuleValidationError(f"Unknown together field(s): {sorted(extra)}")
        return
    for combiner in ("all", "any"):
        if combiner in condition:
            subs = condition[combiner]
            if not isinstance(subs, list) or not subs:
                raise RuleValidationError(f"'{combiner}' requires a non-empty list.")
            for sub in subs:
                _validate_conditions(sub, depth + 1, nodes)
            return
    if "none" in condition:
        subs = condition["none"]
        if not isinstance(subs, list) or not subs:
            raise RuleValidationError("'none' requires a non-empty list.")
        for sub in subs:
            _validate_conditions(sub, depth + 1, nodes)
        return
    if "at_least" in condition:
        spec = condition["at_least"]
        if not isinstance(spec, dict) or not isinstance(spec.get("of"), list) or not spec["of"]:
            raise RuleValidationError("'at_least' requires {'count': n, 'of': [...]}.")
        count = spec.get("count")
        if (
            isinstance(count, bool)
            or not isinstance(count, int)
            or count < 1
            or count > len(spec["of"])
        ):
            raise RuleValidationError("'at_least.count' must be a valid positive integer.")
        for sub in spec["of"]:
            _validate_conditions(sub, depth + 1, nodes)
        return
    raise RuleValidationError(f"Unsupported condition form: {sorted(condition)}")


def parse_rule(raw: Any, origin: str = "builtin") -> Rule:
    if not isinstance(raw, dict):
        raise RuleValidationError("rule must be a JSON object.")
    missing = [name for name in REQUIRED_RULE_FIELDS if name not in raw]
    if missing:
        raise RuleValidationError(f"missing required field(s): {', '.join(missing)}")
    allowed = set(REQUIRED_RULE_FIELDS) | {"tags", "max_evidence"}
    unknown = set(raw) - allowed
    if unknown:
        raise RuleValidationError(f"unknown rule field(s): {', '.join(sorted(unknown))}")
    rule_id = raw["id"]
    if not isinstance(rule_id, str) or not RULE_ID_RE.match(rule_id):
        raise RuleValidationError(f"invalid rule id: {rule_id!r}")
    for field_name in ("name", "category", "description", "remediation"):
        if not isinstance(raw[field_name], str) or not raw[field_name].strip():
            raise RuleValidationError(f"{field_name} must be a non-empty string.")
    try:
        severity = Severity(str(raw["severity"]).upper())
    except ValueError as exc:
        raise RuleValidationError(f"invalid severity: {raw['severity']!r}") from exc
    try:
        confidence = Confidence(str(raw["confidence"]).upper())
    except ValueError as exc:
        raise RuleValidationError(f"invalid confidence: {raw['confidence']!r}") from exc
    validate_conditions(raw["conditions"])
    evidence_required = raw["evidence_required"]
    if (
        not isinstance(evidence_required, list)
        or not evidence_required
        or len(evidence_required) > MAX_EVIDENCE_KEYS
        or not all(isinstance(item, str) and item for item in evidence_required)
    ):
        raise RuleValidationError("evidence_required must be a non-empty list of signal keys.")
    tests = raw["tests"]
    if not isinstance(tests, list) or not tests or len(tests) > MAX_RULE_TESTS:
        raise RuleValidationError("tests must be a non-empty list.")
    for index, test in enumerate(tests):
        if not isinstance(test, dict) or not isinstance(test.get("name"), str):
            raise RuleValidationError(f"tests[{index}] must have a name.")
        if not isinstance(test.get("expect"), bool):
            raise RuleValidationError(f"tests[{index}].expect must be a boolean.")
        signals = test.get("signals")
        if not isinstance(signals, list) or not all(isinstance(s, (str, dict)) for s in signals):
            raise RuleValidationError(f"tests[{index}].signals must be a list of keys or objects.")
    tags = raw.get("tags", [])
    if not isinstance(tags, list) or not all(isinstance(t, str) for t in tags):
        raise RuleValidationError("tags must be a list of strings.")
    max_evidence = raw.get("max_evidence", 6)
    if (
        isinstance(max_evidence, bool)
        or not isinstance(max_evidence, int)
        or not 1 <= max_evidence <= 20
    ):
        raise RuleValidationError("max_evidence must be an integer between 1 and 20.")
    return Rule(
        rule_id=rule_id,
        name=raw["name"],
        category=raw["category"],
        description=raw["description"],
        severity=severity,
        confidence=confidence,
        conditions=raw["conditions"],
        evidence_required=tuple(evidence_required),
        remediation=raw["remediation"],
        tests=tuple(tests),
        tags=tuple(tags),
        max_evidence=max_evidence,
        origin=origin,
    )


def _load_rule_file(path: Path, origin: str) -> list[Rule]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError, RecursionError) as exc:
        raise RuleValidationError(f"{path.name}: cannot read rule file: {exc}") from exc
    documents = raw if isinstance(raw, list) else [raw]
    rules = []
    for document in documents:
        rules.append(parse_rule(document, origin=origin))
    return rules


@dataclass
class RuleSet:
    rules: list[Rule] = field(default_factory=list)
    version: str = "unknown"
    errors: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)

    def by_id(self) -> dict[str, Rule]:
        return {rule.rule_id: rule for rule in self.rules}

    def select(
        self, enabled: tuple[str, ...] = (), disabled: tuple[str, ...] = ()
    ) -> tuple[list[Rule], list[str]]:
        """Return (selected_rules, warnings) for the configured allow/deny lists."""
        available = self.by_id()
        warnings: list[str] = []
        unknown = [rule_id for rule_id in (*enabled, *disabled) if rule_id not in available]
        for rule_id in unknown:
            warnings.append(f"Unknown rule id in configuration: {rule_id}")
        if enabled:
            selected = [rule for rule_id, rule in available.items() if rule_id in set(enabled)]
        else:
            selected = list(available.values())
        disabled_set = set(disabled)
        selected = [rule for rule in selected if rule.rule_id not in disabled_set]
        selected.sort(key=lambda rule: rule.rule_id)
        return selected, warnings


def builtin_rules_dir() -> Path:
    return Path(str(resources.files("ratscan").joinpath("builtin/rules")))


def builtin_manifest() -> dict[str, Any]:
    try:
        text = (
            resources.files("ratscan").joinpath("builtin/manifest.json").read_text(encoding="utf-8")
        )
        data = json.loads(text)
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return {}


def local_rules_dir() -> Path:
    from ratscan.config import data_dir

    return data_dir() / "rules"


def load_rules(extra_dirs: list[Path] | None = None) -> RuleSet:
    """Load built-in rules plus optional local override directories."""
    ruleset = RuleSet()
    dirs: list[tuple[Path, str]] = [(builtin_rules_dir(), "builtin")]
    local = local_rules_dir()
    if local.is_dir():
        dirs.append((local, "local"))
    for extra in extra_dirs or []:
        dirs.append((Path(extra), "extra"))
    merged: dict[str, Rule] = {}
    for directory, origin in dirs:
        if not directory.is_dir():
            if origin != "builtin":
                ruleset.errors.append(f"Rules directory not found: {directory}")
            continue
        ruleset.sources.append(str(directory))
        for path in sorted(directory.glob("*.json")):
            try:
                for rule in _load_rule_file(path, origin=origin):
                    merged[rule.rule_id] = rule
            except RuleValidationError as exc:
                ruleset.errors.append(f"{path}: {exc}")
    manifest = builtin_manifest()
    version = str(manifest.get("rules_version", "unknown"))
    local_manifest_path = local.parent / "installed_manifest.json"
    if local_manifest_path.is_file():
        try:
            local_manifest = json.loads(local_manifest_path.read_text(encoding="utf-8"))
            if isinstance(local_manifest, dict) and local_manifest.get("rules_version"):
                version = f"{local_manifest['rules_version']} (local pack)"
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            pass
    ruleset.rules = sorted(merged.values(), key=lambda rule: rule.rule_id)
    ruleset.version = version
    return ruleset


def run_rule_tests(rules: list[Rule]) -> list[str]:
    """Run declarative rule tests. Returns a list of failure descriptions."""
    failures: list[str] = []
    for rule in rules:
        for test in rule.tests:
            store = SignalStore()
            for item in test["signals"]:
                if isinstance(item, str):
                    store.add(item, "", source="test")
                else:
                    store.add(
                        str(item.get("key", "")),
                        str(item.get("value", "")),
                        entry=str(item.get("entry", "test.bin")),
                        class_name=str(item.get("class", "")),
                        method=str(item.get("method", "")),
                        detail=str(item.get("detail", "")),
                        source="test",
                    )
            finding = rule.to_finding(store)
            matched = finding is not None
            if matched != test["expect"]:
                failures.append(
                    f"{rule.rule_id}: test {test['name']!r} expected "
                    f"{test['expect']} but got {matched}"
                )
    return failures


def validate_rule_files(directory: Path) -> tuple[list[Rule], list[str]]:
    """Validate all rule files in a directory (used by ``rules validate``)."""
    rules: list[Rule] = []
    errors: list[str] = []
    seen: set[str] = set()
    if not directory.is_dir():
        return [], [f"Directory not found: {directory}"]
    for path in sorted(directory.glob("*.json")):
        try:
            for rule in _load_rule_file(path, origin="validate"):
                if rule.rule_id in seen:
                    errors.append(f"{path.name}: duplicate rule id {rule.rule_id}")
                seen.add(rule.rule_id)
                rules.append(rule)
        except RuleValidationError as exc:
            errors.append(f"{path.name}: {exc}")
    failures = run_rule_tests(rules)
    errors.extend(f"test failure: {failure}" for failure in failures)
    return rules, errors
