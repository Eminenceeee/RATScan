"""Obfuscation assessment for Java bytecode.

Obfuscation is never treated as proof of malicious behaviour. The assessment
produces an explainable score with indicator names and emits a single signal
(``java.obfuscation.heavy``) only for strongly obfuscated code.
"""

from __future__ import annotations

import re
from typing import Any

from ratscan.context import AnalysisContext

CONFUSABLE_RE = re.compile(r"^[Il10O]{5,}")
ENCODED_STRING_RE = re.compile(r"^[A-Za-z0-9+/=]{60,}$")


def assess(ctx: AnalysisContext) -> dict[str, Any]:
    classes = [cls for _, cls in ctx.java.classes]
    total = len(classes)
    indicators: list[dict[str, Any]] = []
    score = 0
    if total == 0:
        return {"score": 0, "level": "none", "indicators": indicators}

    short_class_names = 0
    confusable_names = 0
    for cls in classes:
        simple = cls.simple_name
        if len(simple) <= 2 or (simple.startswith("C_") and len(simple) <= 4):
            short_class_names += 1
        if CONFUSABLE_RE.match(simple):
            confusable_names += 1

    methods = [method for cls in classes for method in cls.methods]
    method_count = len(methods)
    short_methods = sum(
        1 for method in methods if len(method.name) <= 2 and not method.is_initializer
    )
    string_constants = [value for cls in classes for value in cls.string_constants]
    encoded_strings = sum(1 for value in string_constants if ENCODED_STRING_RE.match(value))
    total_strings = len(string_constants)

    def add(name: str, points: int, detail: str) -> None:
        nonlocal score
        indicators.append({"name": name, "points": points, "detail": detail})
        score += points

    if total >= 10 and short_class_names / total >= 0.5:
        add(
            "short_class_names",
            min(35, int(short_class_names / total * 40)),
            f"{short_class_names} of {total} classes have 1-2 character names.",
        )
    if method_count >= 20 and short_methods / method_count >= 0.6:
        add(
            "short_method_names",
            15,
            f"{short_methods} of {method_count} methods have 1-2 character names.",
        )
    if confusable_names >= 2:
        add(
            "confusable_class_names",
            min(25, confusable_names * 5),
            f"{confusable_names} class names use confusable I/l/1/O/0 sequences.",
        )
    if total_strings >= 20 and encoded_strings / total_strings >= 0.3 and encoded_strings >= 5:
        add(
            "encoded_string_constants",
            20,
            f"{encoded_strings} of {total_strings} string constants look base64/hex encoded.",
        )
    base64_calls = ctx.signals.count("java.base64_decode")
    if base64_calls >= 3:
        add(
            "string_decoding_calls",
            min(15, base64_calls),
            f"{base64_calls} base64 decode call sites found in bytecode.",
        )
    reflection_calls = ctx.signals.count("java.reflection")
    dynamic_define = ctx.signals.count("java.dynamic_define_class")
    if reflection_calls >= 10 and (method_count == 0 or reflection_calls / method_count >= 0.2):
        add(
            "reflection_heavy",
            15,
            f"{reflection_calls} reflection call sites across {method_count} methods.",
        )
    if dynamic_define > 0:
        add(
            "dynamic_class_definition",
            min(20, dynamic_define * 10),
            f"{dynamic_define} call sites define classes at runtime.",
        )
    unicode_names = 0
    for cls in classes:
        simple = cls.simple_name
        if any(ord(ch) < 32 or ord(ch) > 126 for ch in simple):
            unicode_names += 1
    if unicode_names > 0:
        add(
            "non_ascii_identifiers",
            min(25, unicode_names * 5),
            f"{unicode_names} classes use non-ASCII or control characters in their names.",
        )

    score = min(100, score)
    if score >= 55:
        level = "heavy"
    elif score >= 30:
        level = "moderate"
    elif score >= 10:
        level = "light"
    else:
        level = "minimal"
    if level == "heavy":
        ctx.add_signal(
            "java.obfuscation.heavy",
            str(score),
            entry=ctx.target_label,
            source="obfuscation",
            detail=", ".join(item["name"] for item in indicators)[:240],
        )
    return {"score": score, "level": level, "indicators": indicators}
