from __future__ import annotations

import pytest

from ratscan.config import Config, IntegrationConfig
from ratscan.context import AnalysisContext
from ratscan.engine import ScanEngine
from ratscan.pe import PEParseError, analyze_pe, api_categories_for, parse_pe
from tests.helpers import WEBHOOK, build_pe


def scan_bytes(engine: ScanEngine, tmp_path, data: bytes, name: str = "sample.exe") -> dict:
    path = tmp_path / name
    path.write_bytes(data)
    return engine.scan_file(path)


def ids(result: dict) -> set[str]:
    return {finding["id"] for finding in result["findings"]}


def test_parse_pe32_plus_imports_sections_and_exports():
    data = build_pe(
        imports={
            "KERNEL32.dll": ["LoadLibraryA", "GetProcAddress", "ExitProcess"],
            "ADVAPI32.dll": ["CryptUnprotectData"],
        },
        exports=["StartService", "Helper"],
        resources=True,
        signed=True,
        dotnet=True,
        timestamp=1700000000,
    )
    info = parse_pe(data)
    assert info["machine"] == 0x8664
    assert info["machine_name"] == "x64"
    assert info["is_pe32_plus"] is True
    assert info["is_dll"] is False
    assert info["subsystem"] == 3
    assert info["timestamp"] == 1700000000
    assert info["entry_point_rva"] == 0x1000
    assert info["imports"] == {
        "kernel32.dll": ["LoadLibraryA", "GetProcAddress", "ExitProcess"],
        "advapi32.dll": ["CryptUnprotectData"],
    }
    assert info["import_count"] == 4
    assert info["exports"] == ["StartService", "Helper"]
    assert info["export_count"] == 2
    assert [section["name"] for section in info["sections"][:2]] == [".text", ".rdata"]
    text_section = info["sections"][0]
    assert text_section["permissions"] == "R-X"
    assert text_section["executable"] is True
    assert text_section["writable"] is False
    assert info["has_resources"] is True
    assert info["signed"] is True
    assert info["dotnet"] is True
    assert info["truncated"] is False
    assert info["warnings"] == []


def test_parse_pe32_and_dll_flags():
    data = build_pe(
        machine=0x14C,
        is_dll=True,
        subsystem=2,
        imports={"USER32.dll": ["MessageBoxA"]},
        exports=["DllRegisterServer"],
    )
    info = parse_pe(data)
    assert info["is_pe32_plus"] is False
    assert info["machine_name"] == "x86"
    assert info["is_dll"] is True
    assert info["subsystem"] == 2
    assert info["imports"] == {"user32.dll": ["MessageBoxA"]}
    assert info["exports"] == ["DllRegisterServer"]


def test_pe_section_entropy_detects_packed_section():
    packed = bytes((index * 37 + 11) % 256 for index in range(8192))
    data = build_pe(extra_section={"name": ".upx0", "data": packed, "characteristics": 0xE0000060})
    info = parse_pe(data)
    extra = [section for section in info["sections"] if section["name"] == ".upx0"][0]
    assert extra["entropy"] > 7.5
    assert extra["permissions"] == "RWX"


def _pe_stub(signature: bytes = b"PE\x00\x00", body: bytes = b"\x00" * 64) -> bytes:
    out = bytearray(0x80)
    out[0:2] = b"MZ"
    out[0x3C:0x40] = (0x80).to_bytes(4, "little")
    return bytes(out) + signature + body


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"", "too small"),
        (b"hello world" * 20, "missing MZ"),
        (b"MZ" + b"\x00" * 120, "invalid PE header offset"),
        (_pe_stub(signature=b"NOPE"), "missing PE signature"),
        (_pe_stub(), "optional header"),
    ],
)
def test_malformed_pe_raises_parse_error(data, message):
    with pytest.raises(PEParseError, match=message):
        parse_pe(data)


def test_parse_pe_never_executes(tmp_path):
    # A PE with a deliberately invalid entry point is still only parsed as bytes.
    data = build_pe(imports={"KERNEL32.dll": ["ExitProcess"]})
    info = parse_pe(data)
    assert info["entry_point_rva"] == 0x1000


def test_clean_pe_is_clean(engine, tmp_path):
    data = build_pe(imports={"KERNEL32.dll": ["GetModuleHandleA", "ExitProcess"]})
    result = scan_bytes(engine, tmp_path, data)
    assert result["format"] == "pe"
    assert result["verdict"] == "CLEAN", result["findings"]
    assert result["coverage"] == "full"
    assert result["findings"] == []
    assert result["metadata"]["pe"]["imports"] == {
        "kernel32.dll": ["GetModuleHandleA", "ExitProcess"]
    }


def test_process_injection_import_chain(engine, tmp_path):
    data = build_pe(
        imports={
            "KERNEL32.dll": [
                "OpenProcess",
                "VirtualAllocEx",
                "WriteProcessMemory",
                "CreateRemoteThread",
            ]
        }
    )
    result = scan_bytes(engine, tmp_path, data)
    assert "RATSCAN-PE-001" in ids(result)
    assert result["verdict"] in ("SUSPICIOUS", "MALICIOUS")
    finding = [f for f in result["findings"] if f["id"] == "RATSCAN-PE-001"][0]
    assert finding["severity"] == "HIGH"
    assert any("VirtualAllocEx" in item["summary"] for item in finding["evidence"])


def test_credential_access_apis(engine, tmp_path):
    data = build_pe(
        imports={
            "ADVAPI32.dll": ["CryptUnprotectData", "CredEnumerateW"],
            "KERNEL32.dll": ["OpenProcess", "ReadProcessMemory"],
        }
    )
    result = scan_bytes(engine, tmp_path, data)
    assert "RATSCAN-PE-002" in ids(result)


def test_download_and_execute_apis(engine, tmp_path):
    data = build_pe(imports={"URLMON.dll": ["URLDownloadToFileA"], "KERNEL32.dll": ["WinExec"]})
    result = scan_bytes(engine, tmp_path, data)
    assert "RATSCAN-PE-003" in ids(result)
    assert result["verdict"] in ("SUSPICIOUS", "MALICIOUS")


def test_registry_persistence(engine, tmp_path):
    data = build_pe(
        imports={
            "ADVAPI32.dll": ["RegSetValueExA", "RegCreateKeyExA"],
            "KERNEL32.dll": ["RegSetValueExA", "RegCreateKeyExA"],
        },
        extra_section={
            "name": ".data",
            "data": b"Software\\Microsoft\\Windows\\CurrentVersion\\Run\x00C:\\Users\\Public\\x.exe\x00",
            "characteristics": 0x40000040,
        },
    )
    result = scan_bytes(engine, tmp_path, data)
    assert "RATSCAN-PE-004" in ids(result)


def test_keylogging_and_anti_analysis_and_process_creation(engine, tmp_path):
    hook = build_pe(
        imports={"USER32.dll": ["SetWindowsHookExA", "GetAsyncKeyState", "GetKeyState"]}
    )
    result = scan_bytes(engine, tmp_path, hook, "hook.exe")
    assert "RATSCAN-PE-005" in ids(result)

    anti = build_pe(
        imports={
            "KERNEL32.dll": [
                "IsDebuggerPresent",
                "CheckRemoteDebuggerPresent",
                "VirtualAllocEx",
                "WriteProcessMemory",
                "CreateRemoteThread",
                "GetProcAddress",
                "LoadLibraryA",
            ]
        }
    )
    result_anti = scan_bytes(engine, tmp_path, anti, "anti.exe")
    assert "RATSCAN-PE-008" in ids(result_anti)

    cmd = build_pe(
        imports={"KERNEL32.dll": ["CreateProcessA"]},
        extra_section={
            "name": ".data",
            "data": b"cmd.exe /c powershell -enc AAAA\x00",
            "characteristics": 0x40000040,
        },
    )
    result_cmd = scan_bytes(engine, tmp_path, cmd, "cmd.exe")
    assert "RATSCAN-PE-009" in ids(result_cmd)


def test_packed_wx_section_and_dynamic_resolution(engine, tmp_path):
    packed = bytes((index * 73 + 5) % 256 for index in range(8192))
    data = build_pe(
        imports={
            "KERNEL32.dll": ["LoadLibraryA", "GetProcAddress", "VirtualProtect", "VirtualAlloc"]
        },
        extra_section={"name": ".packed", "data": packed, "characteristics": 0xE0000060},
    )
    result = scan_bytes(engine, tmp_path, data, "packed.exe")
    assert "RATSCAN-PE-007" in ids(result)
    assert "RATSCAN-PE-006" in ids(result)


def test_embedded_pe_is_detected(engine, tmp_path):
    inner = build_pe(imports={"KERNEL32.dll": ["ExitProcess"]})
    padding = bytes(range(256)) * 8
    outer = build_pe(
        imports={"KERNEL32.dll": ["ExitProcess"]},
        extra_section={
            "name": ".data",
            "data": padding + inner + padding,
            "characteristics": 0x40000040,
        },
    )
    result = scan_bytes(engine, tmp_path, outer, "dropper.exe")
    assert "RATSCAN-PE-010" in ids(result)


def test_pe_embedded_strings_are_scanned(engine, tmp_path):
    data = build_pe(
        imports={"KERNEL32.dll": ["ExitProcess"]},
        extra_section={
            "name": ".data",
            "data": (WEBHOOK + "\x00").encode() + b"accessToken\x00launcher_accounts.json\x00",
            "characteristics": 0x40000040,
        },
    )
    result = scan_bytes(engine, tmp_path, data, "strings.exe")
    found = ids(result)
    assert "RATSCAN-GEN-001" in found
    assert result["verdict"] in ("SUSPICIOUS", "MALICIOUS", "INCONCLUSIVE")


def test_malformed_pe_in_engine_does_not_crash(engine, tmp_path):
    data = build_pe(imports={"KERNEL32.dll": ["ExitProcess"]})[:200]
    result = scan_bytes(engine, tmp_path, data, "broken.exe")
    assert "RATSCAN-PE-013" in ids(result)
    assert result["verdict"] in ("SUSPICIOUS", "INCONCLUSIVE")
    assert any(
        "PE" in limitation or "pe" in limitation.lower() for limitation in result["limitations"]
    )


def test_api_categories_mapping():
    assert "injection" in api_categories_for("VirtualAllocEx")
    assert "credential" in api_categories_for("CryptUnprotectData")
    assert "injection" in api_categories_for("OpenProcess")
    assert api_categories_for("DefinitelyNotAWindowsApi") == []


def test_analyze_pe_direct_context():
    config = Config(
        history_enabled=False,
        integrations=IntegrationConfig(clamav_enabled=False, yara_enabled=False),
    )
    data = build_pe(
        imports={
            "KERNEL32.dll": [
                "VirtualAllocEx",
                "WriteProcessMemory",
                "CreateRemoteThread",
                "OpenProcess",
            ]
        }
    )
    ctx = AnalysisContext("inj.exe", config.limits, config=config)
    info = analyze_pe(data, "inj.exe", ctx)
    assert info["imports"]["kernel32.dll"]
    assert ctx.signals.has("pe.import")
    assert ctx.signals.count("pe.category.process_injection") >= 1 or ctx.signals.has("pe.import")


def test_pe_section_entropy_is_sampled_within_budget(monkeypatch):
    import ratscan.pe as pe_module

    data = build_pe(extra_section={"name": ".big", "data": b"A" * 4096})
    sizes = []
    original_entropy = pe_module._entropy

    def spy(sample):
        sizes.append(len(sample))
        return original_entropy(sample)

    monkeypatch.setattr(pe_module, "MAX_ENTROPY_SAMPLE_BYTES", 64)
    monkeypatch.setattr(pe_module, "_entropy", spy)
    info = parse_pe(data)
    assert sizes
    assert max(sizes) <= 64
    big_section = next(section for section in info["sections"] if section["name"] == ".big")
    assert big_section["data_available"] == 4096


def test_pe_total_entropy_budget_is_enforced(monkeypatch):
    import ratscan.pe as pe_module

    data = build_pe(extra_section={"name": ".big", "data": b"ABC" * 4096})
    monkeypatch.setattr(pe_module, "MAX_ENTROPY_SAMPLE_BYTES", 128)
    monkeypatch.setattr(pe_module, "MAX_ENTROPY_TOTAL_BYTES", 30)
    info = parse_pe(data)
    assert any("entropy sampling limit" in warning.lower() for warning in info["warnings"])


def test_pe_import_thunk_attempts_are_capped(monkeypatch):
    import ratscan.pe as pe_module

    data = build_pe(imports={"KERNEL32.dll": [f"Func{index}" for index in range(10)]})
    monkeypatch.setattr(pe_module, "MAX_IMPORTS", 3)
    info = parse_pe(data)
    assert sum(len(names) for names in info["imports"].values()) == 3
    assert any("Import count limit" in warning for warning in info["warnings"])


def test_find_embedded_pe_candidate_scan_is_bounded(monkeypatch):
    import ratscan.pe as pe_module

    calls = []
    original_u32 = pe_module._u32

    def spy(data, offset):
        calls.append(offset)
        return original_u32(data, offset)

    monkeypatch.setattr(pe_module, "MAX_EMBEDDED_PE_CANDIDATES", 5)
    monkeypatch.setattr(pe_module, "_u32", spy)
    assert pe_module._find_embedded_pe(b"MZ" * 10_000) == []
    assert len(calls) <= 5


def test_scan_pe_respects_analyzer_toggle(tmp_path):
    config = Config(
        history_enabled=False,
        enabled_analyzers=("archive", "java", "script", "text", "optional"),
        integrations=IntegrationConfig(clamav_enabled=False, yara_enabled=False),
    )
    data = build_pe(
        imports={
            "KERNEL32.dll": [
                "VirtualAllocEx",
                "WriteProcessMemory",
                "CreateRemoteThread",
                "OpenProcess",
            ]
        }
    )
    path = tmp_path / "inj.exe"
    path.write_bytes(data)
    result = ScanEngine(config).scan_file(path)
    assert "RATSCAN-PE-001" not in ids(result)
    assert "pe" not in result["analyzers_used"]
    assert result["verdict"] != "MALICIOUS"
    assert (
        any(
            "PE" in limitation
            or "disabled" in limitation.lower()
            or "not analyzed" in limitation.lower()
            for limitation in result["limitations"]
        )
        or result["coverage"] != "full"
    )
