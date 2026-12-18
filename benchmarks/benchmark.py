"""Micro-benchmark for RATScan scan throughput on synthetic fixtures.

Run from the repository root:

    python benchmarks/benchmark.py --iterations 10

The fixtures are synthetic and generated in a temporary directory. The script
never downloads or executes anything. Requires the test helper builders
(``tests/helpers.py``), which are part of the repository.
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import tempfile
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ratscan.config import Config, IntegrationConfig  # noqa: E402
from ratscan.engine import ScanEngine  # noqa: E402
from tests.helpers import build_class_file, build_pe, make_clean_fabric_jar, make_suspicious_jar  # noqa: E402


def make_large_jar(path: Path, classes: int = 400) -> Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(
            "fabric.mod.json",
            json.dumps(
                {
                    "schemaVersion": 1,
                    "id": "benchmod",
                    "version": "1.0.0",
                    "entrypoints": {"main": ["com.example.Bench0"]},
                }
            ),
        )
        for index in range(classes):
            archive.writestr(
                f"com/example/Bench{index}.class",
                build_class_file(
                    f"com/example/Bench{index}",
                    methods=[
                        {
                            "name": "run",
                            "descriptor": "()V",
                            "ldc": [f"value-{index}", "example:key"],
                            "calls": [
                                (
                                    "java/util/Objects",
                                    "requireNonNull",
                                    "(Ljava/lang/Object;)Ljava/lang/Object;",
                                )
                            ],
                        }
                    ],
                ),
            )
    return path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iterations", type=int, default=10)
    args = parser.parse_args()
    if args.iterations < 1:
        parser.error("--iterations must be at least 1")

    config = Config(
        history_enabled=False,
        integrations=IntegrationConfig(clamav_enabled=False, yara_enabled=False),
    )
    engine = ScanEngine(config)
    with tempfile.TemporaryDirectory(prefix="ratscan-bench-") as tmp:
        root = Path(tmp)
        fixtures = {
            "clean text (5 KB)": (root / "note.txt", None),
            "clean Fabric JAR": (make_clean_fabric_jar(root / "clean.jar"), None),
            "suspicious JAR (synthetic)": (make_suspicious_jar(root / "suspicious.jar"), None),
            "large JAR (400 classes)": (make_large_jar(root / "large.jar"), None),
            "PE executable (synthetic)": (
                root / "sample.exe",
                build_pe(
                    imports={
                        "KERNEL32.dll": [
                            "VirtualAllocEx",
                            "WriteProcessMemory",
                            "CreateRemoteThread",
                            "OpenProcess",
                        ]
                    }
                ),
            ),
        }
        (root / "note.txt").write_text("Example configuration notes. " * 200, encoding="utf-8")

        results = []
        for label, (path, payload) in fixtures.items():
            if payload is not None:
                path.write_bytes(payload)
            for _ in range(2):
                engine.scan_file(path)  # warm-up (imports, caches)
            timings: list[float] = []
            last = None
            for _ in range(args.iterations):
                start = time.perf_counter()
                last = engine.scan_file(path)
                timings.append((time.perf_counter() - start) * 1000)
            results.append(
                {
                    "fixture": label,
                    "size_bytes": path.stat().st_size,
                    "iterations": args.iterations,
                    "median_ms": round(statistics.median(timings), 2),
                    "mean_ms": round(statistics.mean(timings), 2),
                    "min_ms": round(min(timings), 2),
                    "max_ms": round(max(timings), 2),
                    "verdict": last["verdict"],
                    "findings": len(last["findings"]),
                }
            )
        print(json.dumps({"python": sys.version.split()[0], "fixtures": results}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
