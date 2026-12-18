from __future__ import annotations

import struct

import pytest

from ratscan.java.classfile import ClassFormatError, parse_class
from tests.helpers import WEBHOOK, build_class_file


def test_parse_complete_class_structure():
    data = build_class_file(
        "com/example/ExampleMod",
        major=61,
        source_file="ExampleMod.java",
        methods=[
            {"name": "<init>", "descriptor": "()V", "calls": []},
            {
                "name": "run",
                "descriptor": "()V",
                "ldc": [WEBHOOK, "hello world", "examplemod:main"],
                "calls": [("java/lang/Runtime", "getRuntime", "()Ljava/lang/Runtime;")],
                "virtual_calls": [
                    ("java/lang/Runtime", "exec", "(Ljava/lang/String;)Ljava/lang/Process;", False),
                    ("java/util/List", "add", "(Ljava/lang/Object;)Z", True),
                ],
                "new": ["java/net/URL"],
                "indy": [("makeConcatWithConstants", "(Ljava/lang/String;)Ljava/lang/String;")],
            },
            {"name": "nativeHook", "descriptor": "()V", "access": 0x0109},
            {"name": "abstractMethod", "descriptor": "()V", "access": 0x0401},
        ],
        fields=[
            {"name": "MOD_ID", "descriptor": "Ljava/lang/String;", "constant": "examplemod"},
            {"name": "counter", "descriptor": "I"},
        ],
        extra_constant_doubles=True,
    )
    parsed = parse_class(data, label="ExampleMod.class")
    assert parsed.parse_ok is True
    assert parsed.internal_name == "com/example/ExampleMod"
    assert parsed.name == "com.example.ExampleMod"
    assert parsed.package == "com/example"
    assert parsed.simple_name == "ExampleMod"
    assert parsed.super_name == "java.lang.Object"
    assert parsed.major_version == 61
    assert parsed.source_file == "ExampleMod.java"
    assert {field.name for field in parsed.fields} == {"MOD_ID", "counter"}
    const_field = [field for field in parsed.fields if field.name == "MOD_ID"][0]
    assert const_field.constant == "examplemod"
    assert const_field.is_static is True
    names = [method.name for method in parsed.methods]
    assert names == ["<init>", "run", "nativeHook", "abstractMethod"]
    run = parsed.method_by_name("run")[0]
    assert WEBHOOK in run.strings
    assert "hello world" in run.strings
    assert run.has_code is True
    assert run.instruction_count >= 8
    assert any(
        call.owner == "java/lang/Runtime" and call.name == "exec" for call in run.method_calls
    )
    assert any(call.name == "add" for call in run.method_calls)
    assert "java/net/URL" in run.class_refs
    assert run.invokedynamic_calls
    assert run.is_static is True
    native = parsed.method_by_name("nativeHook")[0]
    assert native.is_native is True
    assert native.has_code is False
    abstract = parsed.method_by_name("abstractMethod")[0]
    assert abstract.is_abstract is True
    assert "java/lang/Runtime" in parsed.class_refs
    assert WEBHOOK in parsed.string_constants
    assert any(ref.name == "exec" for ref in parsed.method_refs)
    assert parsed.warnings == []


def test_static_initializer_strings_and_calls_are_captured():
    data = build_class_file(
        "com/example/Boot",
        methods=[
            {
                "name": "<clinit>",
                "descriptor": "()V",
                "calls": [("java/lang/System", "load", "(Ljava/lang/String;)V")],
                "ldc": ["/tmp/payload.so"],
            }
        ],
    )
    parsed = parse_class(data)
    clinit = parsed.method_by_name("<clinit>")[0]
    assert clinit.is_static_initializer is True
    assert clinit.is_initializer is True
    assert "/tmp/payload.so" in clinit.strings
    assert clinit.method_calls[0].name == "load"


def test_method_descriptors_and_source_file_optional():
    data = build_class_file("a/B", source_file=None, methods=[{"name": "x", "descriptor": "(II)V"}])
    parsed = parse_class(data)
    assert parsed.source_file is None
    assert parsed.methods[0].descriptor == "(II)V"


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"", "too small"),
        (b"\xca\xfe\xba\xbf" + b"\x00" * 100, "bad magic"),
        (b"MZ" + b"\x00" * 200, "bad magic"),
        (b"\xca\xfe\xba\xbe\x00\x00\x00\x34\xff\xff", "truncated"),
        (b"\xca\xfe\xba\xbe\x00\x00\x00\x34\x00\x0a\x01\x00\x05", "truncated"),
        (b"\xca\xfe\xba\xbe\x00\x00\x00\x34\x00\x02\x7f\x00\x00", "constant pool"),
    ],
)
def test_malformed_class_files_raise_class_format_error(data, message):
    with pytest.raises(ClassFormatError, match=message):
        parse_class(data)


def test_truncated_valid_class_is_rejected():
    data = build_class_file("com/example/Truncated", methods=[{"name": "run", "ldc": ["hello"]}])
    for cut in (10, 40, len(data) // 2, len(data) - 3):
        with pytest.raises(ClassFormatError):
            parse_class(data[:cut])


def test_max_size_limit_is_enforced():
    data = build_class_file("com/example/Large")
    with pytest.raises(ClassFormatError, match="size limit"):
        parse_class(data, max_size=16)
    assert parse_class(data, max_size=len(data)).name == "com.example.Large"


def test_long_and_double_constants_do_not_break_indices():
    # The helper inserts long/double constants (two CP slots each) before methods.
    data = build_class_file(
        "com/example/Slots",
        methods=[
            {
                "name": "x",
                "ldc": ["after-wide"],
                "calls": [("java/lang/System", "currentTimeMillis", "()J")],
            }
        ],
        extra_constant_doubles=True,
    )
    parsed = parse_class(data)
    assert parsed.methods[0].strings == ["after-wide"]
    assert parsed.methods[0].method_calls[0].name == "currentTimeMillis"


def test_bad_condition_branch_is_tolerated_with_warning():
    # Code with an invalid opcode should not crash the parser.
    raw = b"\xb2\x00"
    data = build_class_file(
        "com/example/BadBytecode", methods=[{"name": "x", "raw_instructions": raw}]
    )
    parsed = parse_class(data)
    method = parsed.methods[0]
    assert method.bytecode_errors


def test_cp_count_absurd_is_rejected():
    data = b"\xca\xfe\xba\xbe" + struct.pack(">HHH", 0, 52, 60000) + b"\x01" * 10
    with pytest.raises(ClassFormatError):
        parse_class(data)


def _minimal_class_prefix() -> bytes:
    constant_pool = b"\x00\x03" + b"\x01\x00\x01X" + b"\x07\x00\x01"
    return (
        b"\xca\xfe\xba\xbe"
        + struct.pack(">HH", 0, 52)
        + constant_pool
        + struct.pack(">HHHH", 0x0021, 2, 0, 0)
    )


def test_absurd_field_and_method_counts_are_rejected():
    prefix = _minimal_class_prefix()
    with pytest.raises(ClassFormatError, match="too many fields"):
        parse_class(prefix + struct.pack(">H", 10001))
    with pytest.raises(ClassFormatError, match="too many methods"):
        parse_class(prefix + struct.pack(">HH", 0, 10001))
    with pytest.raises(ClassFormatError, match="too many attributes"):
        parse_class(prefix + struct.pack(">HHH", 0, 0, 4097))
