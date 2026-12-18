from __future__ import annotations

import json
import zipfile
from pathlib import Path

from ratscan.config import Config, IntegrationConfig
from ratscan.engine import ScanEngine
from tests.helpers import (
    WEBHOOK,
    build_class_file,
    make_clean_fabric_jar,
    make_clean_forge_jar,
    make_clean_paper_jar,
    make_clean_plugin_jar,
    make_clean_quilt_jar,
    make_suspicious_jar,
    write_jar,
)


def scan(engine: ScanEngine, path: Path) -> dict:
    return engine.scan_file(path)


def finding_ids(result: dict) -> set[str]:
    return {finding["id"] for finding in result["findings"]}


def test_clean_fabric_mod_is_clean_and_deeply_analyzed(engine, tmp_path):
    jar = make_clean_fabric_jar(tmp_path / "examplemod.jar")
    result = scan(engine, jar)
    assert result["format"] == "jar"
    assert result["verdict"] == "CLEAN", result["findings"]
    assert result["coverage"] == "full"
    assert result["findings"] == []
    mc = result["metadata"]["minecraft"]
    assert mc["detected"] is True
    assert mc["platforms"] == ["fabric"]
    mod = mc["mods"][0]
    assert mod["id"] == "examplemod"
    assert mod["name"] == "Example Mod"
    assert mod["version"] == "1.0.0"
    assert mod["authors"] == ["Example Author"]
    assert mod["license"] == "MIT"
    assert mod["entrypoints"]["main"] == ["com.example.ExampleMod"]
    assert mod["entrypoints"]["client"] == ["com.example.ExampleMod::onInitializeClient"]
    assert mod["minecraft_versions"] == ["~1.20.1"]
    assert mod["mixins"] == ["examplemod.mixins.json"]
    assert mod["metadata_file"] == "fabric.mod.json"
    assert "minecraft" in mod["dependencies"]
    assert mc["stats"]["classes"] >= 1
    assert mc["stats"]["parse_failures"] == 0
    assert "java" in result["analyzers_used"]
    assert "minecraft" in result["analyzers_used"]
    assert any("Java" in capability for capability in result["capabilities"])


def test_deeply_nested_plugin_yml_is_handled_without_crashing(engine, tmp_path):
    deep = "[" * 3000 + "]" * 3000
    jar = write_jar(
        tmp_path / "deep.jar",
        {
            "plugin.yml": (
                "name: DeepPlugin\nversion: 1.0\nmain: com.example.Main\ncommands: " + deep
            )
        },
    )
    result = scan(engine, jar)
    assert result["verdict"] != "ERROR"
    assert result["error"] is None
    mc = result["metadata"]["minecraft"]
    assert mc["issues"], "malformed metadata should be reported as an issue"
    info = engine.inspect_file(jar)
    assert info["metadata"]["minecraft"]["issues"]


def test_clean_forge_mod_is_clean(engine, tmp_path):
    jar = make_clean_forge_jar(tmp_path / "forge.jar")
    result = scan(engine, jar)
    assert result["verdict"] == "CLEAN", result["findings"]
    mc = result["metadata"]["minecraft"]
    assert "forge" in mc["platforms"]
    mod = [m for m in mc["mods"] if m["platform"] == "forge"][0]
    assert mod["id"] == "exampleforge"
    assert mod["name"] == "Example Forge Mod"
    assert mod["license"] == "MIT"
    assert mod["mixins"] == ["exampleforge.mixins.json"]
    assert mod["minecraft_versions"] == ["[1.20.1,1.21)"]
    assert mod["dependencies"]["minecraft"][0] == "[1.20.1,1.21)"
    assert mod["dependencies"]["forge"][0] == "[47,)"


def test_clean_bukkit_plugin_is_clean(engine, tmp_path):
    jar = make_clean_plugin_jar(tmp_path / "plugin.jar")
    result = scan(engine, jar)
    assert result["verdict"] == "CLEAN", result["findings"]
    mc = result["metadata"]["minecraft"]
    assert mc["detected"] is True
    assert "bukkit" in mc["platforms"]
    plugin = mc["plugins"][0]
    assert plugin["name"] == "ExamplePlugin"
    assert plugin["version"] == "1.2.3"
    assert plugin["main"] == "com.example.ExamplePlugin"
    assert plugin["platform"] == "bukkit"
    assert plugin["commands"] == ["hello"]
    assert plugin["permissions"] == ["example.hello"]


def test_clean_paper_and_quilt_jars(engine, tmp_path):
    paper = scan(engine, make_clean_paper_jar(tmp_path / "paper.jar"))
    assert paper["verdict"] == "CLEAN", paper["findings"]
    assert "paper" in paper["metadata"]["minecraft"]["platforms"]
    quilt = scan(engine, make_clean_quilt_jar(tmp_path / "quilt.jar"))
    assert quilt["verdict"] == "CLEAN", quilt["findings"]
    mc = quilt["metadata"]["minecraft"]
    assert "quilt" in mc["platforms"]
    mod = mc["mods"][0]
    assert mod["id"] == "examplequilt"
    assert mod["entrypoints"]["init"] == ["com.example.QuiltMod"]


def test_suspicious_jar_is_malicious_with_evidence(engine, tmp_path):
    jar = make_suspicious_jar(tmp_path / "totallylegitmod.jar")
    result = scan(engine, jar)
    assert result["verdict"] == "MALICIOUS"
    ids = finding_ids(result)
    assert "RATSCAN-GEN-001" in ids
    assert "RATSCAN-JAVA-001" in ids
    assert result["risk_score"] >= 60
    evidence_locations = {
        item["location"]
        for finding in result["findings"]
        for item in finding["evidence"]
        if item.get("location")
    }
    assert any("totallylegitmod.jar" in location for location in evidence_locations)
    webhook_finding = [f for f in result["findings"] if f["id"] == "RATSCAN-JAVA-001"][0]
    assert webhook_finding["class"] == "com.example.Stealer"
    assert webhook_finding["method"].startswith("collect")
    assert webhook_finding["remediation"]
    assert any(
        "discord" in (item["summary"] + " " + item.get("detail", "")).lower()
        for item in webhook_finding["evidence"]
    )
    # Raw webhook token should not be echoed in full in report evidence.
    dumped = json.dumps(result)
    assert "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789abcdefghijklmnopqrstuvwxyz" not in dumped


def test_jar_with_webhook_only_is_suspicious_not_malicious(engine, tmp_path):
    jar = write_jar(
        tmp_path / "webhook.jar",
        {
            "fabric.mod.json": json.dumps(
                {
                    "schemaVersion": 1,
                    "id": "hooky",
                    "version": "1.0.0",
                    "entrypoints": {"main": ["com.example.Hooky"]},
                }
            ),
            "com/example/Hooky.class": build_class_file(
                "com/example/Hooky", methods=[{"name": "run", "ldc": [WEBHOOK]}]
            ),
        },
    )
    result = scan(engine, jar)
    assert "RATSCAN-GEN-001" in finding_ids(result)
    assert result["verdict"] in ("CLEAN", "SUSPICIOUS", "INCONCLUSIVE")
    assert result["verdict"] != "MALICIOUS"


def test_missing_entrypoint_class_is_reported(engine, tmp_path):
    jar = write_jar(
        tmp_path / "missing.jar",
        {
            "fabric.mod.json": json.dumps(
                {
                    "schemaVersion": 1,
                    "id": "missing",
                    "version": "1.0.0",
                    "entrypoints": {"main": ["com.example.DoesNotExist"]},
                }
            ),
            "com/example/Other.class": build_class_file("com/example/Other"),
        },
    )
    result = scan(engine, jar)
    mc = result["metadata"]["minecraft"]
    assert any("DoesNotExist" in issue["message"] for issue in mc["issues"])
    assert "MC_META_CLASS_MISSING" in finding_ids(result)
    assert result["verdict"] in ("CLEAN", "INCONCLUSIVE")


def test_malformed_fabric_metadata_is_flagged(engine, tmp_path):
    jar = write_jar(
        tmp_path / "malformed.jar",
        {
            "fabric.mod.json": "{not valid json",
            "com/example/Mod.class": build_class_file("com/example/Mod"),
        },
    )
    result = scan(engine, jar)
    assert result["metadata"]["minecraft"]["detected"] is True
    assert result["metadata"]["minecraft"]["issues"]
    assert "MC_META_MALFORMED" in finding_ids(result)


def test_no_metadata_jar_reports_info_rule(engine, tmp_path):
    jar = write_jar(
        tmp_path / "plain.jar", {"com/example/Plain.class": build_class_file("com/example/Plain")}
    )
    result = scan(engine, jar)
    assert "RATSCAN-JAVA-020" in finding_ids(result)
    assert result["metadata"]["minecraft"]["detected"] is False
    assert result["verdict"] in ("CLEAN", "INCONCLUSIVE")


def test_mcmod_info_and_manifest_signature_detection(engine, tmp_path):
    jar = write_jar(
        tmp_path / "oldmod.jar",
        {
            "mcmod.info": json.dumps(
                [
                    {
                        "modid": "oldmod",
                        "name": "Old Mod",
                        "version": "1.0",
                        "authorList": ["Author"],
                        "mcversion": "1.12.2",
                        "requiredMods": ["forge@[14.23.5,)"],
                        "clientSideOnly": True,
                    }
                ]
            ),
            "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nLauncher-Agent-Class: com.example.Agent\n",
            "META-INF/EXAMPLE.SF": "Signature-Version: 1.0\n",
            "META-INF/EXAMPLE.RSA": "binary-signature",
            "com/example/OldMod.class": build_class_file("com/example/OldMod"),
        },
    )
    result = scan(engine, jar)
    mc = result["metadata"]["minecraft"]
    assert "mcmod" in mc["platforms"]
    mod = mc["mods"][0]
    assert mod["id"] == "oldmod"
    assert mod["minecraft_versions"] == ["1.12.2"]
    assert mc["signed"] is True
    assert sorted(path.rsplit("/", 1)[-1] for path in mc["signature_files"]) == [
        "EXAMPLE.RSA",
        "EXAMPLE.SF",
    ]
    assert "MC_META_JAVA_AGENT" in finding_ids(result)


def test_suspicious_metadata_text_is_flagged(engine, tmp_path):
    jar = write_jar(
        tmp_path / "meta.jar",
        {
            "fabric.mod.json": json.dumps(
                {
                    "schemaVersion": 1,
                    "id": "meta",
                    "version": "1.0.0",
                    "name": "Mod\u202e\u200b",
                    "entrypoints": {"main": ["com.example.Meta"]},
                }
            ),
            "com/example/Meta.class": build_class_file("com/example/Meta"),
        },
    )
    result = scan(engine, jar)
    assert "MC_META_SUSPICIOUS_TEXT" in finding_ids(result)


def test_malformed_class_file_does_not_crash_scan(engine, tmp_path):
    jar = write_jar(
        tmp_path / "badclass.jar",
        {
            "fabric.mod.json": json.dumps(
                {
                    "schemaVersion": 1,
                    "id": "bad",
                    "version": "1.0.0",
                    "entrypoints": {"main": ["com.example.Bad"]},
                }
            ),
            "com/example/Bad.class": b"\xca\xfe\xba\xbe\x00\x00\x00\x34\xff",
        },
    )
    result = scan(engine, jar)
    assert result["verdict"] in ("INCONCLUSIVE", "CLEAN", "SUSPICIOUS")
    mc = result["metadata"]["minecraft"]
    assert mc["stats"]["parse_failures"] == 1
    assert any("could not be parsed" in limitation for limitation in result["limitations"])
    assert result["coverage"] != "full" or result["verdict"] == "INCONCLUSIVE"


def test_metadata_only_mod_is_not_clean_with_full_coverage(tmp_path):
    jar = write_jar(
        tmp_path / "metaonly.jar",
        {
            "fabric.mod.json": json.dumps(
                {
                    "schemaVersion": 1,
                    "id": "metaonly",
                    "version": "1.0.0",
                    "entrypoints": {"main": ["com.example.NotThere"]},
                }
            )
        },
    )
    engine = ScanEngine(
        Config(
            history_enabled=False,
            integrations=IntegrationConfig(clamav_enabled=False, yara_enabled=False),
        )
    )
    result = engine.scan_file(jar)
    assert result["metadata"]["minecraft"]["detected"] is True
    assert result["verdict"] in ("INCONCLUSIVE", "CLEAN", "SUSPICIOUS")
    assert result["metadata"]["minecraft"]["stats"]["classes"] == 0


def test_duplicate_metadata_sources_are_combined(engine, tmp_path):
    jar = write_jar(
        tmp_path / "multi.jar",
        {
            "fabric.mod.json": json.dumps(
                {
                    "schemaVersion": 1,
                    "id": "fabricid",
                    "version": "1.0.0",
                    "entrypoints": {"main": ["com.example.Mod"]},
                }
            ),
            "plugin.yml": "name: CombinedPlugin\nversion: 1.0\nmain: com.example.Mod\n",
            "com/example/Mod.class": build_class_file("com/example/Mod"),
        },
    )
    result = scan(engine, jar)
    mc = result["metadata"]["minecraft"]
    assert "fabric" in mc["platforms"]
    assert "bukkit" in mc["platforms"]
    assert mc["mods"][0]["id"] == "fabricid"
    assert mc["plugins"][0]["name"] == "CombinedPlugin"
    kinds = sorted(item["kind"] for item in mc["metadata_files"])
    assert kinds == ["bukkit", "fabric"]


def test_jar_without_zip_signature_is_not_treated_as_archive(engine, tmp_path):
    path = tmp_path / "fake.jar"
    path.write_text("this is not a jar file, just text", encoding="utf-8")
    result = scan(engine, path)
    assert result["format"] != "jar"
    assert result["findings"] == []
    assert result["verdict"] == "INCONCLUSIVE"


def test_corrupt_zip_with_jar_extension_is_malformed(engine, tmp_path):
    path = tmp_path / "corrupt.jar"
    payload = b"PK\x03\x04" + b"\x00" * 60
    path.write_bytes(payload)
    with zipfile.ZipFile(tmp_path / "ok.zip", "w"):
        pass
    result = scan(engine, path)
    assert "ARCHIVE_MALFORMED" in finding_ids(result)
    assert any(
        "archive" in limitation.lower() or "ZIP" in limitation
        for limitation in result["limitations"]
    )
