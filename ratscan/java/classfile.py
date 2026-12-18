"""A bounds-checked Java class-file parser and bytecode inspector.

Only static metadata is read. No class is loaded, linked or executed.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ratscan.context import ClassFormatError

ACC_PUBLIC = 0x0001
ACC_PRIVATE = 0x0002
ACC_PROTECTED = 0x0004
ACC_STATIC = 0x0008
ACC_FINAL = 0x0010
ACC_SYNCHRONIZED = 0x0020
ACC_NATIVE = 0x0100
ACC_ABSTRACT = 0x0400
ACC_SYNTHETIC = 0x1000

# Fixed instruction lengths indexed by opcode. 0 marks variable/invalid entries.
_OPCODE_LENGTH = [0] * 256
for _op in range(0x00, 0x10):
    _OPCODE_LENGTH[_op] = 1
_OPCODE_LENGTH[0x10] = 2
_OPCODE_LENGTH[0x11] = 3
_OPCODE_LENGTH[0x12] = 2
_OPCODE_LENGTH[0x13] = 3
_OPCODE_LENGTH[0x14] = 3
for _op in range(0x15, 0x1A):
    _OPCODE_LENGTH[_op] = 2
for _op in range(0x1A, 0x36):
    _OPCODE_LENGTH[_op] = 1
for _op in range(0x36, 0x3B):
    _OPCODE_LENGTH[_op] = 2
for _op in range(0x3B, 0x84):
    _OPCODE_LENGTH[_op] = 1
_OPCODE_LENGTH[0x84] = 3
for _op in range(0x85, 0x99):
    _OPCODE_LENGTH[_op] = 1
for _op in range(0x99, 0xA9):
    _OPCODE_LENGTH[_op] = 3
_OPCODE_LENGTH[0xA9] = 2
_OPCODE_LENGTH[0xAA] = -1  # tableswitch
_OPCODE_LENGTH[0xAB] = -1  # lookupswitch
for _op in range(0xAC, 0xB2):
    _OPCODE_LENGTH[_op] = 1
for _op in range(0xB2, 0xB9):
    _OPCODE_LENGTH[_op] = 3
_OPCODE_LENGTH[0xB9] = 5
_OPCODE_LENGTH[0xBA] = 5
_OPCODE_LENGTH[0xBB] = 3
_OPCODE_LENGTH[0xBC] = 2
_OPCODE_LENGTH[0xBD] = 3
_OPCODE_LENGTH[0xBE] = 1
_OPCODE_LENGTH[0xBF] = 1
_OPCODE_LENGTH[0xC0] = 3
_OPCODE_LENGTH[0xC1] = 3
_OPCODE_LENGTH[0xC2] = 1
_OPCODE_LENGTH[0xC3] = 1
_OPCODE_LENGTH[0xC4] = -1  # wide
_OPCODE_LENGTH[0xC5] = 4
_OPCODE_LENGTH[0xC6] = 3
_OPCODE_LENGTH[0xC7] = 3
_OPCODE_LENGTH[0xC8] = 5
_OPCODE_LENGTH[0xC9] = 5
_OPCODE_LENGTH[0xCA] = 1
_OPCODE_LENGTH[0xFE] = 1
_OPCODE_LENGTH[0xFF] = 1

_WIDE_SIMPLE = {0x15, 0x16, 0x17, 0x18, 0x19, 0x36, 0x37, 0x38, 0x39, 0x3A, 0xA9}
_MAX_ATTRIBUTE_BYTES = 64 * 1024 * 1024
_MAX_METHOD_INSNS = 200_000
_MAX_ITEMS_PER_METHOD = 2_000
_MAX_CLASS_MEMBERS = 10_000
_MAX_ATTRIBUTES = 4_096


@dataclass(frozen=True)
class MethodRef:
    owner: str
    name: str
    descriptor: str

    def dotted(self) -> str:
        return f"{self.owner}.{self.name}"


@dataclass(frozen=True)
class FieldRef:
    owner: str
    name: str
    descriptor: str


@dataclass
class MethodInfo:
    name: str
    descriptor: str
    access_flags: int = 0
    strings: list[str] = field(default_factory=list)
    class_refs: list[str] = field(default_factory=list)
    method_calls: list[MethodRef] = field(default_factory=list)
    field_refs: list[FieldRef] = field(default_factory=list)
    invokedynamic_calls: list[str] = field(default_factory=list)
    instruction_count: int = 0
    has_exception_handlers: bool = False
    bytecode_errors: list[str] = field(default_factory=list)
    has_code: bool = False

    @property
    def is_static(self) -> bool:
        return bool(self.access_flags & ACC_STATIC)

    @property
    def is_native(self) -> bool:
        return bool(self.access_flags & ACC_NATIVE)

    @property
    def is_abstract(self) -> bool:
        return bool(self.access_flags & ACC_ABSTRACT)

    @property
    def is_initializer(self) -> bool:
        return self.name in ("<clinit>", "<init>")

    @property
    def is_static_initializer(self) -> bool:
        return self.name == "<clinit>"


@dataclass
class FieldInfo:
    name: str
    descriptor: str
    access_flags: int = 0
    constant: str | None = None

    @property
    def is_static(self) -> bool:
        return bool(self.access_flags & ACC_STATIC)


@dataclass
class JavaClass:
    internal_name: str
    name: str
    super_name: str = ""
    interfaces: list[str] = field(default_factory=list)
    access_flags: int = 0
    minor_version: int = 0
    major_version: int = 0
    source_file: str | None = None
    fields: list[FieldInfo] = field(default_factory=list)
    methods: list[MethodInfo] = field(default_factory=list)
    string_constants: list[str] = field(default_factory=list)
    class_refs: list[str] = field(default_factory=list)
    method_refs: list[MethodRef] = field(default_factory=list)
    field_refs: list[FieldRef] = field(default_factory=list)
    invokedynamic_calls: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    parse_ok: bool = True

    @property
    def package(self) -> str:
        return self.internal_name.rpartition("/")[0]

    @property
    def simple_name(self) -> str:
        return self.internal_name.rpartition("/")[2]

    def method_by_name(self, name: str) -> list[MethodInfo]:
        return [method for method in self.methods if method.name == name]


class _Reader:
    __slots__ = ("data", "pos", "label")

    def __init__(self, data: bytes, label: str = "class") -> None:
        self.data = data
        self.pos = 0
        self.label = label

    def remaining(self) -> int:
        return len(self.data) - self.pos

    def read(self, count: int) -> bytes:
        if count < 0 or self.pos + count > len(self.data):
            raise ClassFormatError(
                f"{self.label}: truncated data (need {count} bytes at offset {self.pos})"
            )
        chunk = self.data[self.pos : self.pos + count]
        self.pos += count
        return chunk

    def u1(self) -> int:
        return self.read(1)[0]

    def u2(self) -> int:
        return int.from_bytes(self.read(2), "big")

    def u4(self) -> int:
        return int.from_bytes(self.read(4), "big")


def _decode_modified_utf8(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        # Java class files use modified UTF-8; decode leniently and keep printable text.
        text = raw.decode("utf-8", errors="replace")
        return text.replace("\x00", "")


def _utf8(cp: list[object], index: int) -> str:
    entry = _cp_entry(cp, index)
    if not (isinstance(entry, tuple) and entry[0] == "Utf8"):
        raise ClassFormatError(f"constant pool index {index} is not a Utf8 entry")
    return str(entry[1])


def _cp_entry(cp: list[object], index: int) -> object:
    if index <= 0 or index >= len(cp) or cp[index] is None:
        raise ClassFormatError(f"constant pool index {index} out of range")
    return cp[index]


def _class_name(cp: list[object], index: int) -> str:
    entry = _cp_entry(cp, index)
    if not (isinstance(entry, tuple) and entry[0] == "Class"):
        raise ClassFormatError(f"constant pool index {index} is not a Class entry")
    return _utf8(cp, entry[1])


def _internal_to_dotted(name: str) -> str:
    return name.replace("/", ".")


def _name_and_type(cp: list[object], index: int) -> tuple[str, str]:
    entry = _cp_entry(cp, index)
    if not (isinstance(entry, tuple) and entry[0] == "NameAndType"):
        raise ClassFormatError(f"constant pool index {index} is not a NameAndType entry")
    return _utf8(cp, entry[1]), _utf8(cp, entry[2])


def _member_ref(cp: list[object], index: int) -> tuple[str, str, str] | None:
    entry = _cp_entry(cp, index)
    if not isinstance(entry, tuple) or entry[0] not in (
        "Fieldref",
        "Methodref",
        "InterfaceMethodref",
    ):
        return None
    owner = _class_name(cp, entry[1])
    name, descriptor = _name_and_type(cp, entry[2])
    return owner, name, descriptor


def _read_constant_pool(reader: _Reader) -> list[object]:
    count = reader.u2()
    if count == 0:
        raise ClassFormatError(f"{reader.label}: empty constant pool")
    cp: list[object] = [None] * count
    index = 1
    while index < count:
        tag = reader.u1()
        if tag == 1:  # Utf8
            length = reader.u2()
            cp[index] = ("Utf8", _decode_modified_utf8(reader.read(length)))
        elif tag in (3, 4):  # Integer, Float
            cp[index] = ("Int" if tag == 3 else "Float", reader.read(4))
        elif tag in (5, 6):  # Long, Double (two slots)
            cp[index] = ("Long" if tag == 5 else "Double", reader.read(8))
            index += 1
            if index >= count:
                raise ClassFormatError(f"{reader.label}: long/double constant overflows pool")
        elif tag == 7:
            cp[index] = ("Class", reader.u2())
        elif tag == 8:
            cp[index] = ("String", reader.u2())
        elif tag in (9, 10, 11):
            cp[index] = (
                {9: "Fieldref", 10: "Methodref", 11: "InterfaceMethodref"}[tag],
                reader.u2(),
                reader.u2(),
            )
        elif tag == 12:
            cp[index] = ("NameAndType", reader.u2(), reader.u2())
        elif tag == 15:
            cp[index] = ("MethodHandle", reader.u1(), reader.u2())
        elif tag == 16:
            cp[index] = ("MethodType", reader.u2())
        elif tag in (17, 18):
            cp[index] = ("Dynamic" if tag == 17 else "InvokeDynamic", reader.u2(), reader.u2())
        elif tag == 19:
            cp[index] = ("Module", reader.u2())
        elif tag == 20:
            cp[index] = ("Package", reader.u2())
        else:
            raise ClassFormatError(f"{reader.label}: invalid constant pool tag {tag}")
        index += 1
    return cp


def _read_attributes(reader: _Reader, cp: list[object]) -> list[tuple[str, bytes]]:
    count = reader.u2()
    if count > _MAX_ATTRIBUTES:
        raise ClassFormatError(f"{reader.label}: too many attributes ({count})")
    attributes: list[tuple[str, bytes]] = []
    for _ in range(count):
        name = _utf8(cp, reader.u2())
        length = reader.u4()
        if length > _MAX_ATTRIBUTE_BYTES or length > reader.remaining():
            raise ClassFormatError(
                f"{reader.label}: attribute {name!r} length {length} exceeds available data"
            )
        attributes.append((name, reader.read(length)))
    return attributes


def _resolve_constant(cp: list[object], index: int) -> str | None:
    entry = _cp_entry(cp, index)
    if not isinstance(entry, tuple):
        return None
    if entry[0] == "String":
        return _utf8(cp, entry[1])
    if entry[0] == "Int":
        return str(int.from_bytes(entry[1], "big", signed=True))
    if entry[0] == "Long":
        return str(int.from_bytes(entry[1], "big", signed=True))
    if entry[0] == "Float":
        return repr(entry[1])
    return None


def _walk_code(code: bytes, cp: list[object], method: MethodInfo) -> None:
    pos = 0
    length = len(code)
    instructions = 0
    while pos < length:
        if instructions >= _MAX_METHOD_INSNS:
            method.bytecode_errors.append("instruction limit reached")
            return
        opcode = code[pos]
        if opcode == 0xAA:  # tableswitch
            pad = (4 - ((pos + 1) % 4)) % 4
            base = pos + 1 + pad
            if base + 12 > length:
                method.bytecode_errors.append("truncated tableswitch")
                return
            low = int.from_bytes(code[base + 4 : base + 8], "big", signed=True)
            high = int.from_bytes(code[base + 8 : base + 12], "big", signed=True)
            count = high - low + 1
            if count < 0 or count > 65536:
                method.bytecode_errors.append("invalid tableswitch bounds")
                return
            size = 1 + pad + 12 + 4 * count
            if pos + size > length:
                method.bytecode_errors.append("truncated tableswitch table")
                return
            pos += size
            instructions += 1
            continue
        if opcode == 0xAB:  # lookupswitch
            pad = (4 - ((pos + 1) % 4)) % 4
            base = pos + 1 + pad
            if base + 8 > length:
                method.bytecode_errors.append("truncated lookupswitch")
                return
            npairs = int.from_bytes(code[base + 4 : base + 8], "big", signed=True)
            if npairs < 0 or npairs > 65536:
                method.bytecode_errors.append("invalid lookupswitch count")
                return
            size = 1 + pad + 8 + 8 * npairs
            if pos + size > length:
                method.bytecode_errors.append("truncated lookupswitch table")
                return
            pos += size
            instructions += 1
            continue
        if opcode == 0xC4:  # wide
            if pos + 1 >= length:
                method.bytecode_errors.append("truncated wide instruction")
                return
            sub = code[pos + 1]
            if sub == 0x84:
                size = 6
            elif sub in _WIDE_SIMPLE:
                size = 4
            else:
                method.bytecode_errors.append(f"invalid wide sub-opcode 0x{sub:02x}")
                return
            if pos + size > length:
                method.bytecode_errors.append("truncated wide instruction")
                return
            pos += size
            instructions += 1
            continue
        size = _OPCODE_LENGTH[opcode]
        if size <= 0:
            method.bytecode_errors.append(f"invalid opcode 0x{opcode:02x}")
            return
        if pos + size > length:
            method.bytecode_errors.append(f"truncated opcode 0x{opcode:02x}")
            return
        try:
            _collect_instruction(opcode, code, pos, cp, method)
        except ClassFormatError as exc:
            method.bytecode_errors.append(str(exc))
        pos += size
        instructions += 1
    method.instruction_count = instructions


def _collect_instruction(
    opcode: int, code: bytes, pos: int, cp: list[object], method: MethodInfo
) -> None:
    if opcode in (0x12, 0x13):
        index = code[pos + 1] if opcode == 0x12 else int.from_bytes(code[pos + 1 : pos + 3], "big")
        entry = _cp_entry(cp, index)
        if isinstance(entry, tuple):
            if entry[0] == "String" and len(method.strings) < _MAX_ITEMS_PER_METHOD:
                method.strings.append(_utf8(cp, entry[1]))
            elif entry[0] == "Class" and len(method.class_refs) < _MAX_ITEMS_PER_METHOD:
                method.class_refs.append(_class_name(cp, index))
        return
    if opcode in (0xB6, 0xB7, 0xB8, 0xB9):
        index = int.from_bytes(code[pos + 1 : pos + 3], "big")
        resolved = _member_ref(cp, index)
        if resolved and len(method.method_calls) < _MAX_ITEMS_PER_METHOD:
            method.method_calls.append(MethodRef(*resolved))
        return
    if opcode == 0xBA:
        index = int.from_bytes(code[pos + 1 : pos + 3], "big")
        entry = _cp_entry(cp, index)
        if isinstance(entry, tuple) and entry[0] in ("InvokeDynamic", "Dynamic"):
            name, _ = _name_and_type(cp, entry[2])
            if len(method.invokedynamic_calls) < _MAX_ITEMS_PER_METHOD:
                method.invokedynamic_calls.append(name)
        return
    if opcode in (0xB2, 0xB3, 0xB4, 0xB5):
        index = int.from_bytes(code[pos + 1 : pos + 3], "big")
        resolved = _member_ref(cp, index)
        if resolved and len(method.field_refs) < _MAX_ITEMS_PER_METHOD:
            method.field_refs.append(FieldRef(*resolved))
        return
    if opcode in (0xBB, 0xBD, 0xC0, 0xC1, 0xC5):
        index = int.from_bytes(code[pos + 1 : pos + 3], "big")
        name = _class_name(cp, index)
        if len(method.class_refs) < _MAX_ITEMS_PER_METHOD:
            method.class_refs.append(name)


def _read_code_attribute(payload: bytes, cp: list[object], method: MethodInfo, label: str) -> None:
    reader = _Reader(payload, label)
    if len(payload) < 8:
        raise ClassFormatError(f"{label}: truncated Code attribute")
    reader.u2()  # max_stack
    reader.u2()  # max_locals
    code_length = reader.u4()
    if code_length > 2_000_000 or code_length > reader.remaining():
        raise ClassFormatError(f"{label}: invalid bytecode length {code_length}")
    code = reader.read(code_length)
    method.has_code = True
    exception_count = reader.u2()
    if exception_count * 8 > reader.remaining():
        raise ClassFormatError(f"{label}: truncated exception table")
    method.has_exception_handlers = exception_count > 0
    reader.read(exception_count * 8)
    nested = _read_attributes(reader, cp)
    for name, _ in nested:
        if name == "StackMapTable":
            pass  # deliberately not parsed; not needed for static indicators
    _walk_code(code, cp, method)


def _parse_method(reader: _Reader, cp: list[object], label: str) -> MethodInfo:
    access_flags = reader.u2()
    name = _utf8(cp, reader.u2())
    descriptor = _utf8(cp, reader.u2())
    method = MethodInfo(name=name, descriptor=descriptor, access_flags=access_flags)
    attributes = _read_attributes(reader, cp)
    for attr_name, payload in attributes:
        if attr_name == "Code":
            try:
                _read_code_attribute(payload, cp, method, f"{label}::{name}")
            except ClassFormatError as exc:
                method.bytecode_errors.append(str(exc))
    return method


def _parse_field(reader: _Reader, cp: list[object]) -> FieldInfo:
    access_flags = reader.u2()
    name = _utf8(cp, reader.u2())
    descriptor = _utf8(cp, reader.u2())
    field_info = FieldInfo(name=name, descriptor=descriptor, access_flags=access_flags)
    attributes = _read_attributes(reader, cp)
    for attr_name, payload in attributes:
        if attr_name == "ConstantValue" and len(payload) == 2:
            index = int.from_bytes(payload, "big")
            try:
                field_info.constant = _resolve_constant(cp, index)
            except ClassFormatError:
                field_info.constant = None
    return field_info


def parse_class(data: bytes, *, label: str = "class", max_size: int | None = None) -> JavaClass:
    """Parse raw class bytes. Raises ClassFormatError for malformed input."""
    if max_size is not None and len(data) > max_size:
        raise ClassFormatError(f"{label}: class file exceeds size limit ({len(data)} bytes)")
    if len(data) < 10:
        raise ClassFormatError(f"{label}: file too small to be a Java class")
    reader = _Reader(data, label)
    magic = reader.read(4)
    if magic != b"\xca\xfe\xba\xbe":
        raise ClassFormatError(f"{label}: bad magic number {magic[:4].hex()}")
    minor = reader.u2()
    major = reader.u2()
    cp = _read_constant_pool(reader)
    access_flags = reader.u2()
    this_index = reader.u2()
    super_index = reader.u2()
    internal_name = _class_name(cp, this_index)
    super_name = _class_name(cp, super_index) if super_index else ""
    interfaces: list[str] = []
    interface_count = reader.u2()
    if interface_count * 2 > reader.remaining():
        raise ClassFormatError(f"{label}: truncated interface table")
    for _ in range(interface_count):
        interfaces.append(_class_name(cp, reader.u2()))
    fields: list[FieldInfo] = []
    field_count = reader.u2()
    if field_count > _MAX_CLASS_MEMBERS:
        raise ClassFormatError(f"{label}: too many fields ({field_count})")
    for _ in range(field_count):
        fields.append(_parse_field(reader, cp))
    methods: list[MethodInfo] = []
    method_count = reader.u2()
    if method_count > _MAX_CLASS_MEMBERS:
        raise ClassFormatError(f"{label}: too many methods ({method_count})")
    for _ in range(method_count):
        methods.append(_parse_method(reader, cp, label))
    class_attributes = _read_attributes(reader, cp)
    source_file: str | None = None
    for attr_name, payload in class_attributes:
        if attr_name == "SourceFile" and len(payload) == 2:
            try:
                source_file = _utf8(cp, int.from_bytes(payload, "big"))
            except ClassFormatError:
                source_file = None
    if reader.remaining() != 0:
        raise ClassFormatError(
            f"{label}: {reader.remaining()} trailing bytes after class structure"
        )

    strings: list[str] = []
    seen_strings: set[str] = set()
    class_refs: list[str] = []
    seen_classes: set[str] = set()
    method_refs: list[MethodRef] = []
    seen_methods: set[MethodRef] = set()
    field_refs: list[FieldRef] = []
    seen_fields: set[FieldRef] = set()
    invokedynamic: list[str] = []
    for index, entry in enumerate(cp):
        if not isinstance(entry, tuple):
            continue
        try:
            if entry[0] == "String":
                value = _utf8(cp, entry[1])
                if value not in seen_strings:
                    seen_strings.add(value)
                    strings.append(value)
            elif entry[0] == "Class":
                name = _class_name(cp, index)
                if name not in seen_classes:
                    seen_classes.add(name)
                    class_refs.append(name)
            elif entry[0] in ("Methodref", "InterfaceMethodref"):
                resolved = _member_ref(cp, index)
                if resolved:
                    ref = MethodRef(*resolved)
                    if ref not in seen_methods:
                        seen_methods.add(ref)
                        method_refs.append(ref)
            elif entry[0] == "Fieldref":
                resolved = _member_ref(cp, index)
                if resolved:
                    ref = FieldRef(*resolved)
                    if ref not in seen_fields:
                        seen_fields.add(ref)
                        field_refs.append(ref)
            elif entry[0] in ("InvokeDynamic", "Dynamic"):
                name, _ = _name_and_type(cp, entry[2])
                if name not in invokedynamic:
                    invokedynamic.append(name)
        except ClassFormatError:
            continue
    for field_info in fields:
        if field_info.constant is not None and field_info.constant not in seen_strings:
            seen_strings.add(field_info.constant)
            strings.append(field_info.constant)

    result = JavaClass(
        internal_name=internal_name,
        name=_internal_to_dotted(internal_name),
        super_name=_internal_to_dotted(super_name),
        interfaces=[_internal_to_dotted(item) for item in interfaces],
        access_flags=access_flags,
        minor_version=minor,
        major_version=major,
        source_file=source_file,
        fields=fields,
        methods=methods,
        string_constants=strings,
        class_refs=class_refs,
        method_refs=method_refs,
        field_refs=field_refs,
        invokedynamic_calls=invokedynamic,
    )
    for method in methods:
        for message in method.bytecode_errors:
            if message not in result.warnings:
                result.warnings.append(message)
    return result
