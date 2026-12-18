from __future__ import annotations

import json
from pathlib import Path

import pytest

from ratscan.context import SignalStore
from ratscan.models import Severity
from ratscan.rules import (
    RuleExecutionError,
    RuleValidationError,
    builtin_rules_dir,
    evaluate_condition,
    load_rules,
    parse_rule,
    run_rule_tests,
    validate_rule_files,
)


def test_builtin_rules_load_and_validate():
    ruleset = load_rules()
    assert ruleset.errors == []
    assert ruleset.version == "2026.12.1"
    assert len(ruleset.rules) == 70
    assert len({rule.rule_id for rule in ruleset.rules}) == 70
    rules, errors = validate_rule_files(builtin_rules_dir())
    assert errors == []
    assert len(rules) == 70


def test_every_builtin_rule_has_positive_and_negative_tests():
    ruleset = load_rules()
    for rule in ruleset.rules:
        expectations = {test["expect"] for test in rule.tests}
        assert True in expectations, f"{rule.rule_id} lacks a positive test"
        assert False in expectations, f"{rule.rule_id} lacks a negative test"


def test_signal_condition_min_count_and_regex():
    store = SignalStore()
    store.add("pe.import", "VirtualAllocEx")
    store.add("pe.import", "CreateRemoteThread")
    assert evaluate_condition({"signal": "pe.import"}, store)
    assert evaluate_condition({"signal": "pe.import", "min_count": 2}, store)
    assert evaluate_condition({"signal": "pe.import", "min_count": 3}, store) is None
    assert evaluate_condition({"signal": "pe.import", "value_matches": "^CreateRemote"}, store)
    assert (
        evaluate_condition({"signal": "pe.import", "value_matches": "^WriteProcess"}, store) is None
    )


def test_condition_combinators():
    store = SignalStore()
    store.add("a")
    store.add("b")
    assert evaluate_condition({"all": [{"signal": "a"}, {"signal": "b"}]}, store) is not None
    assert evaluate_condition({"all": [{"signal": "a"}, {"signal": "missing"}]}, store) is None
    assert evaluate_condition({"any": [{"signal": "missing"}, {"signal": "b"}]}, store)
    assert evaluate_condition({"none": [{"signal": "missing"}]}, store) == []
    assert evaluate_condition({"none": [{"signal": "a"}]}, store) is None
    assert evaluate_condition(
        {"at_least": {"count": 2, "of": [{"signal": "a"}, {"signal": "b"}, {"signal": "missing"}]}},
        store,
    )
    assert (
        evaluate_condition(
            {
                "at_least": {
                    "count": 3,
                    "of": [{"signal": "a"}, {"signal": "b"}, {"signal": "missing"}],
                }
            },
            store,
        )
        is None
    )


def test_together_scopes():
    store = SignalStore()
    store.add("url.discord_webhook", "https://x", entry="m.jar", class_name="a.A", method="run")
    store.add("java.network", "URL.openConnection", entry="m.jar", class_name="a.A", method="run")
    store.add(
        "java.file_read", "Files.readAllBytes", entry="m.jar", class_name="a.B", method="read"
    )
    assert store.together(["url.discord_webhook", "java.network"], "class")
    assert store.together(["url.discord_webhook", "java.network"], "method")
    assert store.together(["url.discord_webhook", "java.file_read"], "entry")
    assert store.together(["url.discord_webhook", "java.file_read"], "file")
    assert store.together(["url.discord_webhook", "java.network"], "file")
    other_entry = SignalStore()
    other_entry.add("url.discord_webhook", "x", entry="m.jar", class_name="a.A")
    other_entry.add("java.network", "y", entry="other.jar", class_name="a.A")
    assert other_entry.together(["url.discord_webhook", "java.network"], "class") is None
    assert other_entry.together(["url.discord_webhook", "java.network"], "file") is not None
    with pytest.raises(RuleExecutionError):
        evaluate_condition({"together": ["a", "b"], "scope": "unknown"}, store)


def test_unsupported_condition_raises():
    with pytest.raises(RuleExecutionError):
        evaluate_condition({"unknown": []}, SignalStore())
    with pytest.raises(RuleExecutionError):
        evaluate_condition({"signal": "x", "value_matches": "("}, SignalStore())


def test_signal_store_deduplicates_and_caps():
    store = SignalStore(max_signals=3)
    for _ in range(5):
        store.add("k", "v")
    assert store.count("k") == 1
    store.add("k", "v2")
    store.add("k", "v3")
    store.add("k", "v4")
    assert len(store.all()) == 3
    assert store.truncated is True
    assert store.has("k")
    assert store.match("k", "^v2$")


def test_signal_store_together_requires_all_keys():
    store = SignalStore()
    store.add("a")
    assert evaluate_condition({"together": ["a", "b"], "scope": "file"}, store) is None


def test_rule_selection_allow_and_deny_lists():
    ruleset = load_rules()
    selected, warnings = ruleset.select(enabled=("RATSCAN-JAVA-001",), disabled=())
    assert [rule.rule_id for rule in selected] == ["RATSCAN-JAVA-001"]
    assert warnings == []
    selected, warnings = ruleset.select(enabled=(), disabled=("RATSCAN-JAVA-001", "NOPE-1"))
    assert all(rule.rule_id != "RATSCAN-JAVA-001" for rule in selected)
    assert len(selected) == 69
    assert any("NOPE-1" in item for item in warnings)


def valid_rule(**overrides):
    rule = {
        "id": "TEST-RULE-001",
        "name": "Test rule",
        "category": "test",
        "description": "Test description",
        "severity": "LOW",
        "confidence": "MEDIUM",
        "conditions": {"signal": "test.signal"},
        "evidence_required": ["test.signal"],
        "remediation": "Do something.",
        "tests": [
            {"name": "positive", "expect": True, "signals": ["test.signal"]},
            {"name": "negative", "expect": False, "signals": []},
        ],
    }
    rule.update(overrides)
    return rule


def test_parse_rule_valid_and_to_finding():
    rule = parse_rule(valid_rule())
    store = SignalStore()
    store.add("test.signal", "value", entry="file.bin", class_name="A", method="m")
    finding = rule.to_finding(store)
    assert finding is not None
    assert finding.rule_id == "TEST-RULE-001"
    assert finding.severity == Severity.LOW
    assert finding.evidence[0].summary.startswith("test.signal")
    assert finding.class_name == "A"


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"id": "bad id!"}, "invalid rule id"),
        ({"severity": "SEVERE"}, "invalid severity"),
        ({"confidence": "CERTAIN"}, "invalid confidence"),
        ({"conditions": {}}, "conditions"),
        ({"conditions": {"signal": "x", "min_count": 0}}, "min_count"),
        ({"conditions": {"together": ["only-one"]}}, "together"),
        ({"conditions": {"together": ["a", "b"], "scope": "planet"}}, "scope"),
        ({"conditions": {"all": []}}, "non-empty"),
        ({"evidence_required": []}, "evidence_required"),
        ({"tests": []}, "tests"),
        ({"tests": [{"name": "x", "expect": "yes", "signals": []}]}, "expect"),
        ({"tags": "nope"}, "tags"),
    ],
)
def test_parse_rule_rejects_invalid_documents(overrides, message):
    with pytest.raises(RuleValidationError) as excinfo:
        parse_rule(valid_rule(**overrides))
    assert message in str(excinfo.value)


def test_parse_rule_requires_all_fields():
    rule = valid_rule()
    del rule["remediation"]
    with pytest.raises(RuleValidationError, match="missing required field"):
        parse_rule(rule)


def test_rule_without_evidence_produces_no_finding():
    rule = parse_rule(
        valid_rule(
            conditions={"none": [{"signal": "test.signal"}]}, evidence_required=["test.signal"]
        )
    )
    assert rule.to_finding(SignalStore()) is None


def test_run_rule_tests_detects_failure():
    rule = parse_rule(valid_rule())
    assert run_rule_tests([rule]) == []
    broken = parse_rule(
        valid_rule(
            tests=[{"name": "wrong", "expect": True, "signals": []}],
        )
    )
    failures = run_rule_tests([broken])
    assert len(failures) == 1
    assert "expected True but got False" in failures[0]


def test_custom_rule_directory_overrides_builtin(tmp_path):
    custom = valid_rule(id="RATSCAN-GEN-001", name="Overridden webhook rule")
    (tmp_path / "custom.json").write_text(json.dumps(custom), encoding="utf-8")
    ruleset = load_rules([Path(tmp_path)])
    by_id = ruleset.by_id()
    assert by_id["RATSCAN-GEN-001"].name == "Overridden webhook rule"
    assert by_id["RATSCAN-GEN-001"].origin == "extra"
    assert len(ruleset.rules) == 70


def test_validate_rule_files_reports_errors(tmp_path):
    (tmp_path / "bad.json").write_text("{not json", encoding="utf-8")
    (tmp_path / "dup1.json").write_text(json.dumps(valid_rule(id="DUP-001")), encoding="utf-8")
    (tmp_path / "dup2.json").write_text(json.dumps(valid_rule(id="DUP-001")), encoding="utf-8")
    rules, errors = validate_rule_files(tmp_path)
    assert len(rules) == 2
    assert any("cannot read rule file" in message for message in errors)
    assert any("duplicate rule id" in message for message in errors)
    _, missing_errors = validate_rule_files(tmp_path / "missing")
    assert missing_errors
