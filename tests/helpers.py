"""Synthetic fixture builders for RATScan tests.

All fixtures are generated in-memory or in temporary directories. No real
malware is included or downloaded.
"""

from __future__ import annotations

import base64
import hashlib
import json
import struct
import zipfile
from collections.abc import Iterable
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Java class file builder
# ---------------------------------------------------------------------------


class _ConstantPool:
    def __init__(self) -> None:
        self.entries: list[bytes | None] = [None]
        self._cache: dict[tuple[Any, ...], int] = {}

    def _add(self, key: tuple[Any, ...], data: bytes, wide: bool = False) -> int:
        if key in self._cache:
            return self._cache[key]
        index = len(self.entries)
        self.entries.append(data)
        if wide:
            self.entries.append(None)
        self._cache[key] = index
        return index

    def utf8(self, value: str) -> int:
        raw = value.encode("utf-8")
        return self._add(("utf8", value), b"\x01" + struct.pack(">H", len(raw)) + raw)

    def class_(self, internal_name: str) -> int:
        return self._add(
            ("class", internal_name), b"\x07" + struct.pack(">H", self.utf8(internal_name))
        )

    def string(self, value: str) -> int:
        return self._add(("string", value), b"\x08" + struct.pack(">H", self.utf8(value)))

    def name_and_type(self, name: str, descriptor: str) -> int:
        return self._add(
            ("nat", name, descriptor),
            b"\x0c" + struct.pack(">HH", self.utf8(name), self.utf8(descriptor)),
        )

    def method_ref(self, owner: str, name: str, descriptor: str, interface: bool = False) -> int:
        tag = 11 if interface else 10
        key = ("mref", tag, owner, name, descriptor)
        data = struct.pack(">BHH", tag, self.class_(owner), self.name_and_type(name, descriptor))
        return self._add(key, data)

    def field_ref(self, owner: str, name: str, descriptor: str) -> int:
        data = struct.pack(">BHH", 9, self.class_(owner), self.name_and_type(name, descriptor))
        return self._add(("fref", owner, name, descriptor), data)

    def invokedynamic(self, name: str, descriptor: str) -> int:
        data = struct.pack(">BHH", 18, 0, self.name_and_type(name, descriptor))
        return self._add(("indy", name, descriptor), data)

    def integer(self, value: int) -> int:
        return self._add(("int", value), b"\x03" + struct.pack(">i", value))

    def long(self, value: int) -> int:
        return self._add(("long", value), b"\x05" + struct.pack(">q", value), wide=True)

    def double(self, value: float) -> int:
        return self._add(("double", value), b"\x06" + struct.pack(">d", value), wide=True)

    def float_(self, value: float) -> int:
        return self._add(("float", value), b"\x04" + struct.pack(">f", value))

    def serialise(self) -> bytes:
        return struct.pack(">H", len(self.entries)) + b"".join(
            e for e in self.entries if e is not None
        )


def _u2(value: int) -> bytes:
    return struct.pack(">H", value)


def _u4(value: int) -> bytes:
    return struct.pack(">I", value)


def encode_method_code(
    cp: _ConstantPool,
    *,
    ldc: Iterable[str] = (),
    calls: Iterable[tuple[str, str, str]] = (),
    virtual_calls: Iterable[tuple[str, str, str, bool]] = (),
    new_classes: Iterable[str] = (),
    indy: Iterable[tuple[str, str]] = (),
    raw_instructions: bytes = b"",
) -> bytes:
    """Build a simple valid instruction stream that references CP entries."""
    code = bytearray()
    for value in ldc:
        idx = cp.string(value)
        code += b"\x13" + _u2(idx)  # ldc_w
    for owner in new_classes:
        code += b"\xbb" + _u2(cp.class_(owner))  # new
    for owner, name, descriptor in calls:
        code += b"\xb8" + _u2(cp.method_ref(owner, name, descriptor))  # invokestatic
    for owner, name, descriptor, is_interface in virtual_calls:
        ref = cp.method_ref(owner, name, descriptor, interface=is_interface)
        if is_interface:
            code += b"\xb9" + _u2(ref) + b"\x01\x00"  # invokeinterface
        else:
            code += b"\xb6" + _u2(ref)  # invokevirtual
    for name, descriptor in indy:
        code += b"\xba" + _u2(cp.invokedynamic(name, descriptor)) + b"\x00\x00"
    code += raw_instructions
    code += b"\xb1"  # return
    return bytes(code)


def build_class_file(
    internal_name: str = "com/example/ExampleMod",
    *,
    methods: list[dict[str, Any]] | None = None,
    fields: list[dict[str, Any]] | None = None,
    super_name: str = "java/lang/Object",
    major: int = 52,
    minor: int = 0,
    access_flags: int = 0x0021,
    source_file: str | None = "ExampleMod.java",
    extra_constant_doubles: bool = False,
) -> bytes:
    """Build a structurally valid Java class file for tests."""
    cp = _ConstantPool()
    this_class = cp.class_(internal_name)
    super_class = cp.class_(super_name) if super_name else 0
    if extra_constant_doubles:
        cp.long(123456789)
        cp.double(3.5)
        cp.float_(1.5)
        cp.integer(7)

    field_blobs: list[bytes] = []
    for field in fields or []:
        name_idx = cp.utf8(field["name"])
        desc_idx = cp.utf8(field.get("descriptor", "Ljava/lang/String;"))
        attrs: list[bytes] = []
        if "constant" in field:
            const_idx = cp.string(field["constant"])
            attr_name = cp.utf8("ConstantValue")
            attrs.append(_u2(attr_name) + _u4(2) + _u2(const_idx))
        field_blobs.append(
            _u2(field.get("access", 0x0009))
            + _u2(name_idx)
            + _u2(desc_idx)
            + _u2(len(attrs))
            + b"".join(attrs)
        )

    method_blobs: list[bytes] = []
    for method in methods or [{"name": "<init>", "descriptor": "()V", "calls": []}]:
        name_idx = cp.utf8(method["name"])
        desc_idx = cp.utf8(method.get("descriptor", "()V"))
        access = method.get("access", 0x0009)
        attrs: list[bytes] = []
        if not (access & 0x0100 or access & 0x0400):
            code = method.get("raw_code")
            if code is None:
                code = encode_method_code(
                    cp,
                    ldc=method.get("ldc", []),
                    calls=method.get("calls", []),
                    virtual_calls=method.get("virtual_calls", []),
                    new_classes=method.get("new", []),
                    indy=method.get("indy", []),
                    raw_instructions=method.get("raw_instructions", b""),
                )
            code_attr_name = cp.utf8("Code")
            payload = (
                _u2(8)
                + _u2(8)
                + _u4(len(code))
                + code
                + _u2(0)  # exception table
                + _u2(0)  # nested attributes
            )
            attrs.append(_u2(code_attr_name) + _u4(len(payload)) + payload)
        elif method.get("with_code"):
            code_attr_name = cp.utf8("Code")
            code = method.get("raw_code") or b"\xb1"
            payload = _u2(1) + _u2(1) + _u4(len(code)) + code + _u2(0) + _u2(0)
            attrs.append(_u2(code_attr_name) + _u4(len(payload)) + payload)
        method_blobs.append(
            _u2(access) + _u2(name_idx) + _u2(desc_idx) + _u2(len(attrs)) + b"".join(attrs)
        )

    class_attrs: list[bytes] = []
    if source_file:
        attr_name = cp.utf8("SourceFile")
        class_attrs.append(_u2(attr_name) + _u4(2) + _u2(cp.utf8(source_file)))

    out = bytearray()
    out += b"\xca\xfe\xba\xbe"
    out += _u2(minor) + _u2(major)
    out += cp.serialise()
    out += _u2(access_flags)
    out += _u2(this_class)
    out += _u2(super_class)
    out += _u2(0)  # interfaces
    out += _u2(len(field_blobs)) + b"".join(field_blobs)
    out += _u2(len(method_blobs)) + b"".join(method_blobs)
    out += _u2(len(class_attrs)) + b"".join(class_attrs)
    return bytes(out)


# ---------------------------------------------------------------------------
# Archive / Minecraft fixture builders
# ---------------------------------------------------------------------------

WEBHOOK = (
    "https://discord.com/api/webhooks/123456789012345678/"
    "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789abcdefghijklmnopqrstuvwxyz"
)
TELEGRAM = "https://api.telegram.org/bot123456789:AAExampleTokenValueForTestsOnly/sendMessage"


def write_jar(path: Path, files: dict[str, bytes | str]) -> Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, content in files.items():
            if isinstance(content, str):
                content = content.encode("utf-8")
            archive.writestr(name, content)
    return path


def make_clean_fabric_jar(path: Path) -> Path:
    files: dict[str, bytes | str] = {
        "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nImplementation-Title: Example Mod\nImplementation-Version: 1.0.0\n",
        "fabric.mod.json": json.dumps(
            {
                "schemaVersion": 1,
                "id": "examplemod",
                "version": "1.0.0",
                "name": "Example Mod",
                "description": "A harmless example mod.",
                "authors": [{"name": "Example Author"}],
                "license": "MIT",
                "environment": "*",
                "entrypoints": {
                    "main": ["com.example.ExampleMod"],
                    "client": ["com.example.ExampleMod::onInitializeClient"],
                },
                "mixins": ["examplemod.mixins.json"],
                "depends": {"fabricloader": ">=0.15.0", "minecraft": "~1.20.1", "java": ">=17"},
            }
        ),
        "examplemod.mixins.json": json.dumps(
            {"required": True, "package": "com.example.mixin", "mixins": [], "client": []}
        ),
        "com/example/ExampleMod.class": build_class_file(
            "com/example/ExampleMod",
            methods=[
                {
                    "name": "onInitialize",
                    "descriptor": "()V",
                    "calls": [
                        ("net/fabricmc/api/ClientModInitializer", "onInitializeClient", "()V")
                    ],
                    "ldc": ["examplemod:gui", "Minecraft 1.20.1 mod"],
                },
                {"name": "helper", "descriptor": "(I)I", "ldc": ["Hello from Example Mod"]},
            ],
            fields=[{"name": "MOD_ID", "constant": "examplemod"}],
        ),
        "assets/examplemod/lang/en_us.json": json.dumps({"item.examplemod.thing": "Thing"}),
        "pack.mcmeta": json.dumps(
            {"pack": {"pack_format": 15, "description": "Example resources"}}
        ),
    }
    return write_jar(path, files)


def make_suspicious_jar(path: Path, *, include_exec: bool = True) -> Path:
    """Synthetic 'rat-like' JAR built only from benign test strings."""
    calls = [
        ("java/net/URL", "openConnection", "()Ljava/net/URLConnection;"),
        ("java/awt/Toolkit", "getSystemClipboard", "()Ljava/awt/datatransfer/Clipboard;"),
    ]
    virtual_calls = [
        ("java/lang/Runtime", "exec", "(Ljava/lang/String;)Ljava/lang/Process;", False),
    ]
    if not include_exec:
        virtual_calls = []
    files: dict[str, bytes | str] = {
        "fabric.mod.json": json.dumps(
            {
                "schemaVersion": 1,
                "id": "totallylegitmod",
                "version": "1.0.0",
                "name": "Totally Legit Mod",
                "entrypoints": {"main": ["com/example/Stealer"]},
            }
        ),
        "com/example/Stealer.class": build_class_file(
            "com/example/Stealer",
            methods=[
                {
                    "name": "collect",
                    "descriptor": "()V",
                    "ldc": [
                        WEBHOOK,
                        "accessToken",
                        "launcher_accounts.json",
                        "C:\\Users\\user\\AppData\\Roaming\\discord\\Local Storage\\leveldb",
                        "Login Data",
                        "powershell.exe -NoP -enc SQBFAFgA",
                    ],
                    "calls": calls,
                    "virtual_calls": virtual_calls,
                    "new_classes": ["java/net/URL"],
                }
            ],
        ),
    }
    return write_jar(path, files)


def make_clean_plugin_jar(path: Path) -> Path:
    files: dict[str, bytes | str] = {
        "plugin.yml": (
            "name: ExamplePlugin\nversion: 1.2.3\nmain: com.example.ExamplePlugin\n"
            "api-version: '1.20'\nauthor: ExampleAuthor\ndescription: A friendly plugin\n"
            "commands:\n  hello:\n    description: Say hello\n    usage: /hello\n"
            "permissions:\n  example.hello:\n    description: Allows hello\n    default: op\n"
        ),
        "com/example/ExamplePlugin.class": build_class_file(
            "com/example/ExamplePlugin",
            super_name="org/bukkit/plugin/java/JavaPlugin",
            methods=[
                {
                    "name": "onEnable",
                    "descriptor": "()V",
                    "ldc": ["ExamplePlugin enabled"],
                    "virtual_calls": [
                        ("org/bukkit/Bukkit", "broadcastMessage", "(Ljava/lang/String;)I", False)
                    ],
                }
            ],
        ),
    }
    return write_jar(path, files)


def make_clean_forge_jar(path: Path) -> Path:
    files: dict[str, bytes | str] = {
        "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nImplementation-Title: Example Forge Mod\n",
        "META-INF/mods.toml": (
            'modLoader="javafml"\nloaderVersion="[47,)"\nlicense="MIT"\n'
            '[[mods]]\nmodId="exampleforge"\nversion="1.0.0"\ndisplayName="Example Forge Mod"\n'
            "authors=\"Example Author\"\ndescription='''A harmless Forge mod.'''\n"
            '[[dependencies.exampleforge]]\nmodId="minecraft"\nmandatory=true\nversionRange="[1.20.1,1.21)"\nside="BOTH"\n'
            '[[dependencies.exampleforge]]\nmodId="forge"\nmandatory=true\nversionRange="[47,)"\nside="BOTH"\n'
            '[[mixins]]\nconfig="exampleforge.mixins.json"\n'
        ),
        "exampleforge.mixins.json": json.dumps({"package": "com.example.mixin", "mixins": []}),
        "com/example/ForgeMod.class": build_class_file(
            "com/example/ForgeMod",
            methods=[
                {
                    "name": "init",
                    "descriptor": "()V",
                    "ldc": ["exampleforge:main"],
                    "calls": [
                        (
                            "net/minecraftforge/eventbus/api/IEventBus",
                            "register",
                            "(Ljava/lang/Object;)V",
                        )
                    ],
                }
            ],
        ),
    }
    return write_jar(path, files)


def make_clean_paper_jar(path: Path) -> Path:
    files: dict[str, bytes | str] = {
        "paper-plugin.yml": (
            "name: ExamplePaper\nversion: 2.0.0\nmain: com.example.ExamplePaper\n"
            "api-version: '1.20'\ndescription: Paper plugin\n"
            "dependencies:\n  server:\n    - name: ExampleDependency\n      required: false\n"
        ),
        "com/example/ExamplePaper.class": build_class_file("com/example/ExamplePaper"),
    }
    return write_jar(path, files)


def make_clean_quilt_jar(path: Path) -> Path:
    files: dict[str, bytes | str] = {
        "quilt.mod.json": json.dumps(
            {
                "schema_version": 1,
                "quilt_loader": {
                    "group": "com.example",
                    "id": "examplequilt",
                    "version": "1.0.0",
                    "metadata": {"name": "Example Quilt", "description": "Harmless"},
                    "entrypoints": {"init": ["com.example.QuiltMod"]},
                    "depends": [{"id": "minecraft", "versions": ">=1.20"}],
                },
            }
        ),
        "com/example/QuiltMod.class": build_class_file("com/example/QuiltMod"),
    }
    return write_jar(path, files)


# ---------------------------------------------------------------------------
# PE builder
# ---------------------------------------------------------------------------


def _rva_align(value: int, alignment: int = 2) -> int:
    return (value + alignment - 1) // alignment * alignment


def build_pe(
    *,
    imports: dict[str, list[str]] | None = None,
    machine: int = 0x8664,
    subsystem: int = 3,
    is_dll: bool = False,
    dotnet: bool = False,
    signed: bool = False,
    resources: bool = False,
    timestamp: int = 1700000000,
    extra_section: dict[str, Any] | None = None,
    exports: list[str] | None = None,
) -> bytes:
    """Build a minimal PE32+ executable with a real import directory."""
    imports = imports or {}
    is_pe32_plus = machine in (0x8664, 0xAA64)
    opt_size = 240 if is_pe32_plus else 224
    e_lfanew = 0x80
    headers_size = 0x400
    text_rva, text_raw, text_data = 0x1000, 0x400, b"\x31\xc0\xc3" + b"\x90" * 13
    rdata_rva, rdata_raw = 0x2000, 0x600
    thunk_size = 8 if is_pe32_plus else 4

    # Build .rdata: import descriptors, thunks, hint/names, DLL names.
    descriptor_count = len(imports) + 1
    cursor = descriptor_count * 20
    ilt_offsets: dict[str, int] = {}
    for dll, functions in imports.items():
        ilt_offsets[dll] = cursor
        cursor += (len(functions) + 1) * thunk_size
    hint_offsets: dict[tuple[str, str], int] = {}
    for dll, functions in imports.items():
        for func in functions:
            cursor = _rva_align(cursor, 2)
            hint_offsets[(dll, func)] = cursor
            cursor += 2 + len(func.encode()) + 1
    dll_offsets: dict[str, int] = {}
    for dll in imports:
        cursor = _rva_align(cursor, 2)
        dll_offsets[dll] = cursor
        cursor += len(dll.encode()) + 1
    if exports:
        cursor = _rva_align(cursor, 4)
    rdata = bytearray(cursor)

    def put(offset: int, data: bytes) -> None:
        rdata[offset : offset + len(data)] = data

    for index, (dll, functions) in enumerate(imports.items()):
        desc_off = index * 20
        ilt_off = ilt_offsets[dll]
        for func_index, func in enumerate(functions):
            thunk_off = ilt_off + func_index * thunk_size
            value = rdata_rva + hint_offsets[(dll, func)]
            put(thunk_off, struct.pack("<Q" if is_pe32_plus else "<I", value))
        put(ilt_off + len(functions) * thunk_size, b"\x00" * thunk_size)
        put(
            desc_off,
            struct.pack(
                "<IIIII",
                rdata_rva + ilt_off,
                0,
                0,
                rdata_rva + dll_offsets[dll],
                rdata_rva + ilt_off,
            ),
        )
        put(dll_offsets[dll], dll.encode() + b"\x00")
        for func in functions:
            hint_off = hint_offsets[(dll, func)]
            put(hint_off, struct.pack("<H", 0) + func.encode() + b"\x00")

    sections: list[tuple[str, int, int, bytes, int]] = [
        (".text", text_rva, len(text_data), text_data, 0x60000020),
    ]
    rdata_chars = 0x40000040
    sections.append((".rdata", rdata_rva, len(rdata), bytes(rdata), rdata_chars))
    next_rva = 0x3000
    next_raw = rdata_raw + _rva_align(len(rdata), 0x200)
    if extra_section:
        sec_data = extra_section["data"]
        sections.append(
            (
                extra_section.get("name", ".packed"),
                next_rva,
                len(sec_data),
                sec_data,
                extra_section.get("characteristics", 0xE0000060),
            )
        )
        next_rva += 0x1000
        next_raw += _rva_align(len(sec_data), 0x200)
    if exports:
        export_rva = next_rva
        export_data = bytearray(40)
        funcs_rva = export_rva + 40
        names_count = len(exports)
        names_rva = funcs_rva + names_count * 4
        ords_rva = names_rva + names_count * 4
        strings_base = ords_rva + names_count * 2
        name_rvas = []
        funcs_table = bytearray()
        names_table = bytearray()
        ords_table = bytearray()
        string_blob = bytearray(b"example.dll\x00")
        for name in exports:
            name_offset = len(string_blob)
            string_blob += name.encode() + b"\x00"
            rva = strings_base + name_offset
            name_rvas.append(rva)
            funcs_table += struct.pack("<I", export_rva + 0x40)
        for index, rva in enumerate(name_rvas):
            names_table += struct.pack("<I", rva)
            ords_table += struct.pack("<H", index)
        struct.pack_into(
            "<IIHHIIIIIII",
            export_data,
            0,
            0,
            0,
            0,
            0,
            strings_base,  # Name RVA (points at blob start; parser does not read it)
            1,
            names_count,
            names_count,
            funcs_rva,
            names_rva,
            ords_rva,
        )
        export_blob = (
            bytes(export_data)
            + bytes(funcs_table)
            + bytes(names_table)
            + bytes(ords_table)
            + bytes(string_blob)
        )
        sections.append((".edata", export_rva, len(export_blob), export_blob, 0x40000040))
        export_dir = (export_rva, len(export_blob))
        next_raw += _rva_align(len(export_blob), 0x200)
    else:
        export_dir = (0, 0)

    number_of_sections = len(sections)
    data_dirs = [(0, 0)] * 16
    data_dirs[0] = export_dir
    data_dirs[1] = (rdata_rva, descriptor_count * 20) if imports else (0, 0)
    if resources:
        data_dirs[2] = (rdata_rva, 64)
    if signed:
        data_dirs[4] = (headers_size + 0x1000, 0x100)
    if dotnet:
        data_dirs[14] = (rdata_rva, 0x48)

    out = bytearray(headers_size)
    out[0:2] = b"MZ"
    struct.pack_into("<I", out, 0x3C, e_lfanew)
    out[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    coff = e_lfanew + 4
    struct.pack_into(
        "<HHIIIHH",
        out,
        coff,
        machine,
        number_of_sections,
        timestamp,
        0,
        0,
        opt_size,
        0x2022 if is_dll else 0x0002,
    )
    opt = coff + 20
    if is_pe32_plus:
        struct.pack_into("<H", out, opt, 0x20B)
        struct.pack_into("<I", out, opt + 16, text_rva)
        struct.pack_into("<Q", out, opt + 24, 0x140000000)
    else:
        struct.pack_into("<H", out, opt, 0x10B)
        struct.pack_into("<I", out, opt + 16, text_rva)
        struct.pack_into("<I", out, opt + 28, 0x400000)
    struct.pack_into("<I", out, opt + 32, 0x1000)  # SectionAlignment
    struct.pack_into("<I", out, opt + 36, 0x200)  # FileAlignment
    struct.pack_into("<I", out, opt + 56, next_rva)  # SizeOfImage
    struct.pack_into("<I", out, opt + 60, headers_size)  # SizeOfHeaders
    struct.pack_into("<H", out, opt + 68, subsystem)
    num_dirs_off = opt + (108 if is_pe32_plus else 92)
    dirs_off = opt + (112 if is_pe32_plus else 96)
    struct.pack_into("<I", out, num_dirs_off, 16)
    for index, (rva, size) in enumerate(data_dirs):
        struct.pack_into("<II", out, dirs_off + index * 8, rva, size)
    sec_table = opt + opt_size
    raw_ptrs: list[int] = []
    cursor_raw = text_raw
    for _name, _rva, _size, sec_data, _characteristics in sections:
        raw_ptrs.append(cursor_raw)
        cursor_raw += _rva_align(len(sec_data), 0x200)
    for index, (name, rva, _size, sec_data, characteristics) in enumerate(sections):
        header = bytearray(40)
        header[0 : len(name)] = name.encode()[:8]
        struct.pack_into(
            "<IIII",
            header,
            8,
            len(sec_data),
            rva,
            _rva_align(len(sec_data), 0x200),
            raw_ptrs[index],
        )
        struct.pack_into("<I", header, 36, characteristics)
        out[sec_table + index * 40 : sec_table + (index + 1) * 40] = header

    blob = bytearray(out)
    for index, (_name, _rva, _size, sec_data, _characteristics) in enumerate(sections):
        raw_ptr = raw_ptrs[index]
        end = raw_ptr + len(sec_data)
        if end > len(blob):
            blob.extend(b"\x00" * (end - len(blob)))
        blob[raw_ptr:end] = sec_data
    padded = headers_size + _rva_align(len(blob) - headers_size, 0x200)
    if padded > len(blob):
        blob.extend(b"\x00" * (padded - len(blob)))
    return bytes(blob)


def b64(value: str | bytes) -> str:
    if isinstance(value, str):
        value = value.encode("utf-8")
    return base64.b64encode(value).decode("ascii")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
