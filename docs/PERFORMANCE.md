# Performance

RATScan is a pure-Python static scanner with no runtime dependencies. Scanning is CPU-bound and dominated by archive decompression, Java class parsing and regex text scanning. This page records the measurements taken during the 1.0.0 development cycle.

## How measurements were taken

- Script: `benchmarks/benchmark.py --iterations 5`
- Command: `.venv/bin/python benchmarks/benchmark.py --iterations 5`
- Engine: direct `ScanEngine.scan_file` calls (not CLI startup or report rendering)
- Configuration: default limits, history disabled, YARA and ClamAV disabled
- Environment: Linux cloud VM, Python 3.12.3. No CPU pinning, no warm filesystem cache control beyond 2 warm-up scans per fixture.
- Fixtures: synthetic files created by the benchmark in a temporary directory using the test helpers.

Reproduce with:

```bash
python benchmarks/benchmark.py --iterations 10
```

## Results (2026-12-18)

| Fixture | Size | Median | Mean | Min | Max | Verdict | Findings |
| --- | ---: | ---: | ---: | ---: | ---: | --- | ---: |
| Clean text (5 KB) | 5,800 B | 3.73 ms | 3.74 ms | 3.71 ms | 3.77 ms | INCONCLUSIVE | 0 |
| Clean Fabric JAR | 1,527 B | 1.28 ms | 1.28 ms | 1.26 ms | 1.29 ms | CLEAN | 0 |
| Suspicious JAR (synthetic) | 899 B | 1.12 ms | 1.13 ms | 1.11 ms | 1.16 ms | MALICIOUS | 11 |
| Large JAR (400 classes) | 138,678 B | 56.89 ms | 55.33 ms | 41.84 ms | 63.33 ms | CLEAN | 0 |
| PE executable (synthetic) | 2,048 B | 0.61 ms | 0.63 ms | 0.58 ms | 0.72 ms | SUSPICIOUS | 1 |

Raw benchmark output (Python 3.12.3):

```json
{
  "python": "3.12.3",
  "fixtures": [
    {"fixture": "clean text (5 KB)", "size_bytes": 5800, "iterations": 5, "median_ms": 3.73, "mean_ms": 3.74, "min_ms": 3.71, "max_ms": 3.77, "verdict": "INCONCLUSIVE", "findings": 0},
    {"fixture": "clean Fabric JAR", "size_bytes": 1527, "iterations": 5, "median_ms": 1.28, "mean_ms": 1.28, "min_ms": 1.26, "max_ms": 1.29, "verdict": "CLEAN", "findings": 0},
    {"fixture": "suspicious JAR (synthetic)", "size_bytes": 899, "iterations": 5, "median_ms": 1.12, "mean_ms": 1.13, "min_ms": 1.11, "max_ms": 1.16, "verdict": "MALICIOUS", "findings": 11},
    {"fixture": "large JAR (400 classes)", "size_bytes": 138678, "iterations": 5, "median_ms": 56.89, "mean_ms": 55.33, "min_ms": 41.84, "max_ms": 63.33, "verdict": "CLEAN", "findings": 0},
    {"fixture": "PE executable (synthetic)", "size_bytes": 2048, "iterations": 5, "median_ms": 0.61, "mean_ms": 0.63, "min_ms": 0.58, "max_ms": 0.72, "verdict": "SUSPICIOUS", "findings": 1}
  ]
}
```

## Observations

- Small JARs and PE files finish in about 1 ms in-process. CLI startup (Python interpreter plus imports) is larger than scan time for tiny files; it was not measured separately in this run.
- A 400-class synthetic JAR (about 140 KB compressed) takes roughly 55–60 ms, or about 0.14 ms per class. Class parsing and signal recording dominate.
- The clean text fixture is slower than the small JAR because bounded text scanning runs URL/keyword regexes and encoded-blob checks over 5 KB.
- All numbers are in-process medians of 5 runs on a shared cloud VM. They show order of magnitude, not guaranteed performance on other hardware.

## Resource safety

Performance is bounded by design:

- `timeout_seconds` (default 60 s, ceiling 600 s) stops analysis and marks coverage incomplete.
- Optional engines have a 64 MiB input cap; ClamAV has a timeout capped at 120 s (or the remaining scan time).
- Archive limits: `max_archive_entries` (5,000), `max_member_uncompressed` (100 MiB), `max_total_uncompressed` (500 MiB), `max_compression_ratio` (250), `max_nesting_depth` (3).
- Java limits: `max_class_files` (4,000), `max_class_size` (8 MiB).
- Entry analysis cap: `max_entry_analysis_size` (64 MiB); text scan cap: `max_text_scan_bytes` (5 MiB); string cap: `max_strings` (20,000).
- Signals are capped at 20,000 per scan; evidence per finding is capped.
- Directory scans can use `--jobs N` (1–32). Multi-threaded scanning uses a thread-safe worker pool; single-file scans run on the calling thread.

## Not measured

- CLI startup time, JSON/HTML report rendering for very large collections, SQLite history throughput, parallel directory scans, YARA/ClamAV overhead, and real-world modpack or installer corpora.
- Memory peak usage. Archive members are streamed in chunks, but class files and bounded entry buffers are held in memory per active file.
- Comparisons with other scanners. No comparative claims are made.
