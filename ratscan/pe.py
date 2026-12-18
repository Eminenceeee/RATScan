"""Static Windows PE (Portable Executable) parser and analyzer.

Pure Python, bounds-checked and read-only: headers, sections, imports,
exports, resources directory presence, signature presence, entropy, overlay
and embedded strings. Unsupported formats and malformed files are reported
safely; scanned binaries are never executed.
"""

from __future__ import annotations

import datetime as _dt
import math
import struct
from typing import Any

from ratscan.context import AnalysisContext
from ratscan.stringextract import extract_strings
from ratscan.textscan import classify_string_value

MAX_PE_PARSE_BYTES = 64 * 1024 * 1024
MAX_STRING_SCAN_BYTES = 16 * 1024 * 1024
MAX_SECTIONS = 96
MAX_IMPORT_DESCRIPTORS = 512
MAX_IMPORTS = 8_000
MAX_EXPORTS = 4_000
MAX_DELAY_DESCRIPTORS = 256
MAX_IMPORT_THUNK_ATTEMPTS = 16_000
MAX_EMBEDDED_PE_CANDIDATES = 1_024
MAX_ENTROPY_SAMPLE_BYTES = 1024 * 1024
MAX_ENTROPY_TOTAL_BYTES = 8 * 1024 * 1024
MAX_CSTR = 256

MACHINE_NAMES = {
    0x014C: "x86",
    0x8664: "x64",
    0x01C0: "ARM",
    0x01C4: "ARMNT",
    0xAA64: "ARM64",
    0x0200: "IA64",
    0x0EBC: "EBC",
}
SUBSYSTEMS = {
    1: "Native",
    2: "Windows GUI",
    3: "Windows Console",
    5: "OS/2 Console",
    7: "POSIX Console",
    9: "Windows CE GUI",
    10: "EFI Application",
    11: "EFI Boot Service Driver",
    12: "EFI Runtime Driver",
    13: "EFI ROM",
    14: "Xbox",
    16: "Windows Boot Application",
}

API_CATEGORIES: dict[str, tuple[str, ...]] = {
    "injection": (
        "virtualallocex",
        "virtualprotectex",
        "writeprocessmemory",
        "readprocessmemory",
        "createremotethread",
        "createremotethreadex",
        "ntcreatethreadex",
        "rtlcreateuserthread",
        "queueuserapc",
        "ntwritevirtualmemory",
        "ntreadvirtualmemory",
        "ntallocatevirtualmemory",
        "ntprotectvirtualmemory",
        "ntmapviewofsection",
        "ntunmapviewofsection",
        "zwunmapviewofsection",
        "resumethread",
        "setthreadcontext",
        "openprocess",
    ),
    "credential": (
        "credreada",
        "credreadw",
        "credenumeratea",
        "credenumeratew",
        "lsaretrieveprivatedata",
        "lsaopenpolicy",
        "cryptunprotectdata",
        "minidumpwritedump",
        "vaultenumeratevaults",
        "vaultopenvault",
        "vaultgetitem",
        "vaultenumerateitems",
    ),
    "download": (
        "urldownloadtofilea",
        "urldownloadtofilew",
        "urldownloadtocachefilea",
        "urldownloadtocachefilew",
        "internetopenurla",
        "internetopenurlw",
        "ftpgetfilea",
        "ftpgetfilew",
    ),
    "network": (
        "wsastartup",
        "socket",
        "connect",
        "bind",
        "listen",
        "send",
        "sendto",
        "recv",
        "recvfrom",
        "wsasend",
        "wsarecv",
        "internetopena",
        "internetopenw",
        "internetconnecta",
        "internetconnectw",
        "internetsetoptiona",
        "internetsetoptionw",
        "internetreadfile",
        "internetopenurla",
        "internetopenurlw",
        "internetopenurl",
        "httpopenrequesta",
        "httpopenrequestw",
        "httpsendrequesta",
        "httpsendrequestw",
        "winhttpopen",
        "winhttpconnect",
        "winhttpopenrequest",
        "winhttpsendrequest",
        "winhttpreceiversponse",
        "winhttpreaddata",
        "winhttpwritedata",
        "urldownloadtofilea",
        "urldownloadtofilew",
        "urldownloadtocachefilea",
        "urldownloadtocachefilew",
        "getaddrinfo",
        "gethostbyname",
        "inet_addr",
        "wsasocketw",
        "wsasocketa",
    ),
    "process_create": (
        "createprocessa",
        "createprocessw",
        "createprocessasusera",
        "createprocessasuserw",
        "createprocesswithlogonw",
        "createprocesswithtokenw",
        "winexec",
        "shellexecutea",
        "shellexecutew",
        "shellexecuteexa",
        "shellexecuteexw",
        "system",
        "_popen",
        "popen",
        "execve",
        "execl",
        "execvp",
        "createprocessinternalw",
    ),
    "persistence": (
        "regsetvalueexa",
        "regsetvalueexw",
        "regsetkeyvaluea",
        "regsetkeyvaluew",
        "regcreatekeyexa",
        "regcreatekeyexw",
        "regcreatekeya",
        "regcreatekeyw",
        "regsetvaluea",
        "regsetvaluew",
        "createservicea",
        "createservicew",
        "changeserviceconfiga",
        "changeserviceconfigw",
    ),
    "dynamic_resolve": (
        "getprocaddress",
        "loadlibrarya",
        "loadlibraryw",
        "loadlibraryexa",
        "loadlibraryexw",
        "ldrloaddll",
        "ldrgetprocedureaddress",
        "getmodulehandlea",
        "getmodulehandlew",
        "freelibrary",
        "virtualprotect",
        "virtualalloc",
        "virtualallocex",
    ),
    "keylog": (
        "setwindowshookexa",
        "setwindowshookexw",
        "getasynckeystate",
        "getkeystate",
        "getkeyboardstate",
        "getforegroundwindow",
        "getwindowtexta",
        "getwindowtextw",
        "mapvirtualkeya",
        "mapvirtualkeyw",
        "registerrawinputdevices",
    ),
    "evasion": (
        "isdebuggerpresent",
        "checkremotedebuggerpresent",
        "ntqueryinformationprocess",
        "zwqueryinformationprocess",
        "outputdebugstringa",
        "outputdebugstringw",
        "getsysteminfo",
        "getnativesysteminfo",
        "getversionexa",
        "getversionexw",
        "globalmemorystatusex",
        "createtoolhelp32snapshot",
        "process32first",
        "process32next",
        "process32firstw",
        "process32nextw",
        "enumprocesses",
        "getadaptersinfo",
        "getsystemfirmwaretable",
        "ntquerysysteminformation",
        "findwindowa",
        "findwindoww",
        "blockinput",
        "ntsetinformationthread",
        "setunhandledexceptionfilter",
        "addvectoredexceptionhandler",
        "getlastinputinfo",
        "getcomputernamea",
        "getcomputernamew",
        "getusernamea",
        "getusernamew",
        "sleep",
        "sleepex",
        "queryperformancecounter",
        "gettickcount",
        "gettickcount64",
        "iswow64process",
    ),
    "crypto": (
        "cryptencrypt",
        "cryptdecrypt",
        "cryptacquirecontexta",
        "cryptacquirecontextw",
        "cryptgenkey",
        "cryptderivekey",
        "cryptimportkey",
        "bcryptencrypt",
        "bcryptdecrypt",
        "bcryptgeneratesymmetrickey",
        "bcryptopenalgorithmprovider",
    ),
    "registry": (
        "regopenkeyexa",
        "regopenkeyexw",
        "regqueryvalueexa",
        "regqueryvalueexw",
        "regclosekey",
        "regenumkeyexa",
        "regenumkeyexw",
        "regenumvaluea",
        "regenumvaluew",
        "regopenkeya",
        "regopenkeyw",
    ),
    "service": (
        "openscmanagera",
        "openscmanagerw",
        "createservicea",
        "createservicew",
        "openservicea",
        "openservicew",
        "startservicea",
        "startservicew",
        "controlservice",
        "changeserviceconfiga",
        "changeserviceconfigw",
        "deleteservice",
    ),
    "privilege": (
        "adjusttokenprivileges",
        "openprocesstoken",
        "lookupprivilegevaluea",
        "lookupprivilegevaluew",
        "impersonateloggedonuser",
        "duplicatetokenex",
        "settokeninformation",
    ),
    "clipboard": (
        "getclipboarddata",
        "openclipboard",
        "emptyclipboard",
        "setclipboarddata",
    ),
    "screen": (
        "bitblt",
        "getdc",
        "createdca",
        "createdcw",
        "printwindow",
        "getwindowdc",
        "getdesktopwindow",
    ),
}
_FUNC_TO_CATEGORIES: dict[str, list[str]] = {}
for _category, _names in API_CATEGORIES.items():
    for _api_name in _names:
        _FUNC_TO_CATEGORIES.setdefault(_api_name, []).append(_category)


class PEParseError(ValueError):
    """Raised for structurally invalid PE files."""


def _entropy(data: Any) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    length = len(data)
    entropy = 0.0
    for count in counts:
        if count:
            p = count / length
            entropy -= p * math.log2(p)
    return round(entropy, 3)


def _cstr(data: bytes, offset: int, max_len: int = MAX_CSTR) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset, min(len(data), offset + max_len))
    if end == -1:
        end = min(len(data), offset + max_len)
    raw = data[offset:end]
    return "".join(chr(b) if 32 <= b < 127 else "?" for b in raw)


def _u16(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 2 > len(data):
        raise PEParseError(f"truncated 16-bit field at offset {offset}")
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 4 > len(data):
        raise PEParseError(f"truncated 32-bit field at offset {offset}")
    return struct.unpack_from("<I", data, offset)[0]


def _u64(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 8 > len(data):
        raise PEParseError(f"truncated 64-bit field at offset {offset}")
    return struct.unpack_from("<Q", data, offset)[0]


def _rva_to_offset(
    rva: int, sections: list[dict[str, Any]], size_of_headers: int, data_len: int
) -> int | None:
    if rva <= 0:
        return None
    if rva < size_of_headers and rva < data_len:
        return rva
    for section in sections:
        start = section["virtual_address"]
        span = max(section["virtual_size"], section["raw_size"])
        if start <= rva < start + span:
            delta = rva - start
            if delta >= section["raw_size"]:
                return None
            offset = section["raw_pointer"] + delta
            if offset < data_len:
                return offset
            return None
    return None


def parse_pe(data: bytes) -> dict[str, Any]:
    """Parse PE headers, sections, imports and exports. Never executes code."""
    warnings: list[str] = []
    if len(data) < 64:
        raise PEParseError("file is too small to contain a DOS header")
    if data[:2] != b"MZ":
        raise PEParseError("missing MZ signature")
    e_lfanew = _u32(data, 0x3C)
    if e_lfanew < 0x40 or e_lfanew + 24 > len(data):
        raise PEParseError(f"invalid PE header offset 0x{e_lfanew:x}")
    if data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise PEParseError("missing PE signature")
    coff = e_lfanew + 4
    machine = _u16(data, coff)
    number_of_sections = _u16(data, coff + 2)
    timestamp = _u32(data, coff + 4)
    size_of_optional = _u16(data, coff + 16)
    characteristics = _u16(data, coff + 18)
    opt = coff + 20
    if size_of_optional < 2 or opt + size_of_optional > len(data):
        raise PEParseError("optional header is missing or truncated")
    magic = _u16(data, opt)
    if magic == 0x10B:
        is_pe32_plus = False
        image_base = _u32(data, opt + 28) if size_of_optional >= 32 else 0
        data_dirs_offset = opt + 96
        num_dirs_offset = opt + 92
    elif magic == 0x20B:
        is_pe32_plus = True
        image_base = _u64(data, opt + 24) if size_of_optional >= 32 else 0
        data_dirs_offset = opt + 112
        num_dirs_offset = opt + 108
    else:
        raise PEParseError(f"unsupported optional header magic 0x{magic:x}")
    entry_point = _u32(data, opt + 16) if size_of_optional >= 20 else 0
    size_of_headers = _u32(data, opt + 60) if size_of_optional >= 64 else 0
    subsystem = _u16(data, opt + 68) if size_of_optional >= 70 else 0
    dll_characteristics = _u16(data, opt + 70) if size_of_optional >= 72 else 0

    data_directories: list[tuple[int, int]] = []
    if size_of_optional >= (num_dirs_offset - opt) + 4:
        num_dirs = min(_u32(data, num_dirs_offset), 16)
        for index in range(num_dirs):
            entry_off = data_dirs_offset + index * 8
            if entry_off + 8 > opt + size_of_optional or entry_off + 8 > len(data):
                break
            data_directories.append((_u32(data, entry_off), _u32(data, entry_off + 4)))

    def directory(index: int) -> tuple[int, int]:
        if 0 <= index < len(data_directories):
            return data_directories[index]
        return (0, 0)

    sections: list[dict[str, Any]] = []
    section_table = opt + size_of_optional
    entropy_budget = MAX_ENTROPY_TOTAL_BYTES
    entropy_budget_hit = False
    data_view = memoryview(data)
    declared_sections = min(number_of_sections, MAX_SECTIONS)
    if number_of_sections > MAX_SECTIONS:
        warnings.append(
            f"Section count {number_of_sections} exceeds parser limit; extra sections skipped."
        )
    for index in range(declared_sections):
        off = section_table + index * 40
        if off + 40 > len(data):
            warnings.append("Section table is truncated.")
            break
        raw_name = data[off : off + 8].split(b"\x00", 1)[0]
        name = "".join(chr(b) if 32 <= b < 127 else "?" for b in raw_name)[:8]
        virtual_size = _u32(data, off + 8)
        virtual_address = _u32(data, off + 12)
        raw_size = _u32(data, off + 16)
        raw_pointer = _u32(data, off + 20)
        sec_characteristics = _u32(data, off + 36)
        available_len = 0
        if raw_size and raw_pointer < len(data):
            available_len = min(raw_size, len(data) - raw_pointer)
            if available_len < raw_size:
                warnings.append(f"Section {name!r} raw data is truncated.")
        sample_len = min(available_len, MAX_ENTROPY_SAMPLE_BYTES, entropy_budget)
        if sample_len > 0:
            entitle = _entropy(data_view[raw_pointer : raw_pointer + sample_len])
            entropy_budget -= sample_len
        else:
            entitle = 0.0
        if available_len and sample_len == 0 and not entropy_budget_hit:
            entropy_budget_hit = True
            warnings.append(
                "Section entropy sampling limit reached; remaining sections were not sampled."
            )
        executable = bool(sec_characteristics & 0x20000000)
        readable = bool(sec_characteristics & 0x40000000)
        writable = bool(sec_characteristics & 0x80000000)
        permissions = (
            ("R" if readable else "-") + ("W" if writable else "-") + ("X" if executable else "-")
        )
        sections.append(
            {
                "name": name,
                "virtual_address": virtual_address,
                "virtual_size": virtual_size,
                "raw_pointer": raw_pointer,
                "raw_size": raw_size,
                "characteristics": sec_characteristics,
                "permissions": permissions,
                "entropy": entitle,
                "executable": executable,
                "writable": writable,
                "data_available": available_len,
            }
        )

    imports: dict[str, list[str]] = {}
    import_count = 0
    import_rva, import_size = directory(1)
    if import_rva:
        try:
            _parse_imports(
                data,
                import_rva,
                import_size,
                sections,
                size_of_headers,
                is_pe32_plus,
                imports,
                warnings,
            )
            import_count = sum(len(v) for v in imports.values())
        except PEParseError as exc:
            warnings.append(f"Import directory could not be fully parsed: {exc}")
    delay_rva, delay_size = directory(13)
    delay_imports: dict[str, list[str]] = {}
    if delay_rva:
        try:
            _parse_delay_imports(
                data,
                delay_rva,
                delay_size,
                sections,
                size_of_headers,
                is_pe32_plus,
                delay_imports,
                warnings,
            )
        except PEParseError as exc:
            warnings.append(f"Delay-import directory could not be fully parsed: {exc}")
    for dll, functions in delay_imports.items():
        target = imports.setdefault(dll, [])
        for func in functions:
            if func not in target:
                target.append(func)
    import_count = sum(len(v) for v in imports.values())

    exports: list[str] = []
    export_rva, export_size = directory(0)
    if export_rva:
        try:
            exports = _parse_exports(
                data, export_rva, export_size, sections, size_of_headers, warnings
            )
        except PEParseError as exc:
            warnings.append(f"Export directory could not be parsed: {exc}")

    resource_rva, resource_size = directory(2)
    security_offset, security_size = directory(4)
    clr_rva, clr_size = directory(14)
    overlay_size = 0
    raw_end = max(
        (
            section["raw_pointer"] + section["raw_size"]
            for section in sections
            if section["raw_pointer"] < len(data)
        ),
        default=0,
    )
    overlay_size = max(0, len(data) - raw_end) if raw_end else 0

    timestamp_iso = ""
    if timestamp:
        try:
            timestamp_iso = _dt.datetime.fromtimestamp(timestamp, tz=_dt.UTC).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            )
        except (OverflowError, OSError, ValueError):
            timestamp_iso = ""

    return {
        "machine": machine,
        "machine_name": MACHINE_NAMES.get(machine, f"unknown (0x{machine:x})"),
        "is_pe32_plus": is_pe32_plus,
        "is_dll": bool(characteristics & 0x2000),
        "is_system": bool(characteristics & 0x1000),
        "driver": subsystem == 1,
        "subsystem": subsystem,
        "subsystem_name": SUBSYSTEMS.get(subsystem, f"unknown ({subsystem})"),
        "characteristics": characteristics,
        "dll_characteristics": dll_characteristics,
        "timestamp": timestamp,
        "timestamp_iso": timestamp_iso,
        "image_base": image_base,
        "entry_point_rva": entry_point,
        "size_of_headers": size_of_headers,
        "sections": sections,
        "imports": imports,
        "import_count": import_count,
        "exports": exports,
        "export_count": len(exports),
        "overlay_size": overlay_size,
        "has_resources": bool(resource_rva),
        "resource_rva": resource_rva,
        "resource_size": resource_size,
        "authenticode_offset": security_offset,
        "authenticode_size": security_size,
        "signed": bool(security_offset and security_size),
        "dotnet": bool(clr_rva and clr_size),
        "warnings": warnings,
        "truncated": len(data) >= MAX_PE_PARSE_BYTES,
    }


def _parse_imports(
    data: bytes,
    import_rva: int,
    import_size: int,
    sections: list[dict[str, Any]],
    size_of_headers: int,
    is_pe32_plus: bool,
    imports: dict[str, list[str]],
    warnings: list[str],
) -> None:
    offset = _rva_to_offset(import_rva, sections, size_of_headers, len(data))
    if offset is None:
        raise PEParseError("import directory RVA does not map to file data")
    thunk_size = 8 if is_pe32_plus else 4
    ordinal_flag = (1 << 63) if is_pe32_plus else (1 << 31)
    total = 0
    attempts = 0
    for descriptor_index in range(MAX_IMPORT_DESCRIPTORS):
        desc = offset + descriptor_index * 20
        if desc + 20 > len(data):
            warnings.append("Import descriptor table is truncated.")
            break
        original_first_thunk = _u32(data, desc)
        name_rva = _u32(data, desc + 12)
        first_thunk = _u32(data, desc + 16)
        if original_first_thunk == 0 and name_rva == 0 and first_thunk == 0:
            break
        name_offset = _rva_to_offset(name_rva, sections, size_of_headers, len(data))
        dll = _cstr(data, name_offset).lower() if name_offset is not None else ""
        if not dll:
            continue
        bucket = imports.setdefault(dll, [])
        thunk_rva = original_first_thunk or first_thunk
        thunk_offset = _rva_to_offset(thunk_rva, sections, size_of_headers, len(data))
        if thunk_offset is None:
            warnings.append(f"Import thunk table for {dll} cannot be mapped.")
            continue
        thunk_index = 0
        while True:
            if total >= MAX_IMPORTS or attempts >= MAX_IMPORT_THUNK_ATTEMPTS:
                warnings.append("Import count limit reached.")
                return
            entry_offset = thunk_offset + thunk_index * thunk_size
            if entry_offset + thunk_size > len(data):
                break
            value = _u64(data, entry_offset) if is_pe32_plus else _u32(data, entry_offset)
            if value == 0:
                break
            attempts += 1
            thunk_index += 1
            if value & ordinal_flag:
                function = f"ord_{value & 0xFFFF}"
            else:
                hint_offset = _rva_to_offset(
                    value & 0x7FFFFFFF if not is_pe32_plus else value,
                    sections,
                    size_of_headers,
                    len(data),
                )
                if hint_offset is None or hint_offset + 2 > len(data):
                    continue
                function = _cstr(data, hint_offset + 2)
                if not function:
                    continue
            if function not in bucket:
                bucket.append(function)
            total += 1


def _parse_delay_imports(
    data: bytes,
    delay_rva: int,
    delay_size: int,
    sections: list[dict[str, Any]],
    size_of_headers: int,
    is_pe32_plus: bool,
    delay_imports: dict[str, list[str]],
    warnings: list[str],
) -> None:
    offset = _rva_to_offset(delay_rva, sections, size_of_headers, len(data))
    if offset is None:
        return
    thunk_size = 8 if is_pe32_plus else 4
    ordinal_flag = (1 << 63) if is_pe32_plus else (1 << 31)
    attempts = 0
    for index in range(MAX_DELAY_DESCRIPTORS):
        desc = offset + index * 32
        if desc + 32 > len(data):
            break
        attributes = _u32(data, desc)
        name_rva = _u32(data, desc + 4)
        int_rva = _u32(data, desc + 16)
        if name_rva == 0 and int_rva == 0:
            break
        name_offset = _rva_to_offset(name_rva, sections, size_of_headers, len(data))
        dll = _cstr(data, name_offset).lower() if name_offset is not None else ""
        if not dll:
            continue
        bucket = delay_imports.setdefault(dll, [])
        thunk_offset = _rva_to_offset(int_rva, sections, size_of_headers, len(data))
        if thunk_offset is None:
            continue
        thunk_index = 0
        while True:
            if attempts >= MAX_IMPORT_THUNK_ATTEMPTS:
                warnings.append("Delay-import thunk limit reached.")
                return
            entry_offset = thunk_offset + thunk_index * thunk_size
            if entry_offset + thunk_size > len(data):
                break
            value = _u64(data, entry_offset) if is_pe32_plus else _u32(data, entry_offset)
            if value == 0:
                break
            attempts += 1
            thunk_index += 1
            if value & ordinal_flag:
                function = f"ord_{value & 0xFFFF}"
            else:
                value_rva = value if (attributes & 1) == 0 else value & 0x7FFFFFFF
                hint_offset = _rva_to_offset(value_rva, sections, size_of_headers, len(data))
                if hint_offset is None:
                    continue
                function = _cstr(data, hint_offset + 2)
                if not function:
                    continue
            if function not in bucket:
                bucket.append(function)


def _parse_exports(
    data: bytes,
    export_rva: int,
    export_size: int,
    sections: list[dict[str, Any]],
    size_of_headers: int,
    warnings: list[str],
) -> list[str]:
    offset = _rva_to_offset(export_rva, sections, size_of_headers, len(data))
    if offset is None or offset + 40 > len(data):
        return []
    number_of_names = min(_u32(data, offset + 24), MAX_EXPORTS)
    names_rva = _u32(data, offset + 32)
    names_offset = _rva_to_offset(names_rva, sections, size_of_headers, len(data))
    if names_offset is None:
        return []
    exports: list[str] = []
    for index in range(number_of_names):
        entry = names_offset + index * 4
        if entry + 4 > len(data):
            warnings.append("Export name table is truncated.")
            break
        name_rva = _u32(data, entry)
        name_offset = _rva_to_offset(name_rva, sections, size_of_headers, len(data))
        if name_offset is None:
            continue
        name = _cstr(data, name_offset)
        if name:
            exports.append(name)
    return exports


def _iter_import_functions(imports: dict[str, list[str]]):
    for dll, functions in imports.items():
        for function in functions:
            yield dll, function


def api_categories_for(function_name: str) -> list[str]:
    lowered = function_name.lower()
    categories = list(_FUNC_TO_CATEGORIES.get(lowered, ()))
    if lowered.startswith("ord_"):
        return categories
    return categories


def _find_embedded_pe(data: bytes, limit: int = 5) -> list[int]:
    offsets: list[int] = []
    start = 2
    candidates = 0
    while len(offsets) < limit and candidates < MAX_EMBEDDED_PE_CANDIDATES:
        found = data.find(b"MZ", start)
        if found == -1 or found + 64 > len(data):
            break
        candidates += 1
        try:
            lfanew = _u32(data, found + 0x3C)
        except PEParseError:
            break
        if (
            0 <= lfanew < 4096
            and found + lfanew + 4 <= len(data)
            and data[found + lfanew : found + lfanew + 4] == b"PE\x00\x00"
        ):
            offsets.append(found)
            start = found + 0x40
        else:
            start = found + 2
    return offsets


def analyze_pe(data: bytes, label: str, ctx: AnalysisContext) -> dict[str, Any]:
    """Run static analysis on PE bytes and emit signals into ``ctx``."""
    ctx.add_analyzer("pe")
    ctx.add_capability("Windows PE parsing (headers, sections, imports, exports, entropy, strings)")
    limits = ctx.limits
    parse_data = data[:MAX_PE_PARSE_BYTES]
    truncated = len(data) > len(parse_data)
    try:
        info = parse_pe(parse_data)
    except PEParseError as exc:
        ctx.add_signal(
            "pe.malformed",
            label,
            entry=label,
            source="pe",
            detail=str(exc)[:240],
        )
        ctx.add_limitation(f"PE structure could not be fully parsed: {exc}")
        ctx.raise_coverage("partial")
        # Still perform a bounded raw string scan of the bytes.
        _scan_pe_strings(parse_data, label, ctx, limits)
        return {"parse_error": str(exc), "warnings": []}

    if truncated:
        info["truncated"] = True
        info["warnings"].append(
            f"PE file exceeds {MAX_PE_PARSE_BYTES // (1024 * 1024)} MiB parse window; trailing data not inspected."
        )
        ctx.add_limitation(
            "PE file was larger than the parser window; trailing bytes were not inspected."
        )
        ctx.raise_coverage("partial")

    for dll, function in _iter_import_functions(info["imports"]):
        ctx.add_signal(
            "pe.import",
            function,
            entry=label,
            source="pe",
            detail=f"Imported from {dll}",
        )
        for category in api_categories_for(function):
            ctx.add_signal(
                f"pe.api.{category}",
                function,
                entry=label,
                source="pe",
                detail=f"{dll}:{function}",
            )
    for section in info["sections"]:
        if section["entropy"] >= 7.2 and section["data_available"] >= 4096:
            ctx.add_signal(
                "pe.high_entropy_section",
                section["name"],
                entry=label,
                source="pe",
                detail=f"Section {section['name']!r} entropy {section['entropy']}",
            )
        if section["executable"] and section["writable"] and section["data_available"] > 0:
            ctx.add_signal(
                "pe.wx_section",
                section["name"],
                entry=label,
                source="pe",
                detail=f"Section {section['name']!r} is writable and executable ({section['permissions']})",
            )
    if info["overlay_size"] >= 4096:
        ctx.add_signal(
            "pe.overlay",
            str(info["overlay_size"]),
            entry=label,
            source="pe",
            detail=f"{info['overlay_size']} bytes of overlay data after the last section",
        )
    if info["signed"]:
        ctx.add_capability(
            "PE Authenticode signature table present (not cryptographically verified)"
        )
    for offset in _find_embedded_pe(parse_data):
        ctx.add_signal(
            "pe.embedded_executable",
            f"offset 0x{offset:x}",
            entry=label,
            source="pe",
            detail="Embedded PE header found inside the executable",
        )
    if info["dotnet"]:
        ctx.add_limitation(
            "This is a managed .NET assembly. IL method-body analysis is not implemented; only PE structure and strings were inspected."
        )
        ctx.raise_coverage("partial")

    _scan_pe_strings(parse_data, label, ctx, limits)

    if info["warnings"]:
        for warning in info["warnings"][:5]:
            ctx.add_limitation(f"PE parser: {warning}")
        ctx.raise_coverage("partial")
    if not info["dotnet"] and not truncated:
        ctx.raise_coverage("full")
    ctx.add_capability("PE string and indicator extraction")
    if any(
        section["entropy"] >= 7.2 and section["data_available"] >= 4096
        for section in info["sections"]
    ):
        ctx.add_capability("PE section entropy analysis")
    ctx.metadata["pe"] = info
    ctx.add_limitation(
        "PE analysis is static. Imported APIs show capability only, not proof of behaviour; packed or dynamically resolved APIs may be hidden."
    )
    return info


def _scan_pe_strings(data: bytes, label: str, ctx: AnalysisContext, limits: Any) -> None:
    scan_data = data[:MAX_STRING_SCAN_BYTES]
    if len(data) > MAX_STRING_SCAN_BYTES:
        ctx.add_limitation(
            f"String extraction inspected only the first {MAX_STRING_SCAN_BYTES // (1024 * 1024)} MiB of the file."
        )
        ctx.raise_coverage("partial")
    strings = extract_strings(scan_data, limit=min(limits.max_strings, 20_000))
    for value in strings:
        ctx.check_deadline()
        classify_string_value(value, label, ctx, "pe")
        if "requireAdministrator" in value or "highestAvailable" in value:
            ctx.add_signal(
                "pe.manifest_admin",
                "requireAdministrator" if "requireAdministrator" in value else "highestAvailable",
                entry=label,
                source="pe",
                detail="Embedded manifest requests elevated privileges",
            )
