# Architecture

RATScan is a local-first static analysis pipeline. It reads a file as bytes, routes it through format-specific analyzers, collects evidence as signals, evaluates declarative rules, scores the findings and returns one consistent result dictionary. The CLI, reports, history, Python API and a future desktop frontend are thin layers over that engine.

## Pipeline

1. **Target resolution** (`engine.scan_targets`): expands files and directories, applies exclude patterns, returns `ERROR` results for missing or unreadable targets and never lets one file stop a collection scan.
2. **File intake** (`engine.scan_file`): validates the regular file, enforces `max_file_size`, calculates streaming SHA-256, checks local threat intelligence by hash and detects the file type from magic bytes and extension (`formats.detect_file_type`).
3. **Analysis context** (`context.AnalysisContext`): holds limits, deadline, signals, metadata, limitations, capabilities, analyzers used, coverage state and the Java collection. Signals are deduplicated and bounded by `SignalStore`.
4. **Dispatch** (`engine._dispatch_root`):
   - ZIP/JAR family → `archive.analyze_archive` streams members in memory and calls `_handle_member` or `_on_nested`.
   - Java class → `java.analyzer.ingest_class_bytes`.
   - PE → `pe.analyze_pe` (up to `MAX_PE_PARSE_BYTES`; larger files get string scanning only).
   - Script → `scripts.analyze_script`.
   - GZIP → bounded decompression to a temporary in-memory buffer with nested inspection.
   - Text/unknown → bounded text scan (`textscan.scan_text_blob`).
   - Each enabled analyzer is gated by `config.enabled_analyzers`.
5. **Metadata finalisation** (`java.analyzer.finalize`): parses collected Minecraft metadata files, checks declared classes/resources against the archive inventory, detects signature files and runs the obfuscation assessment.
6. **Rule evaluation** (`rules.Rule.to_finding`): each selected rule evaluates its declarative condition against the signal store. Rule execution errors become limitations, not crashes.
7. **Optional engines** (`integrations.run_optional_engines`): YARA and ClamAV run only when enabled and available; their status is recorded per scan.
8. **Scoring and verdict** (`verdict.score_findings`): assigns per-finding scores, computes the 0–100 risk score, verdict, confidence and coverage, sorts findings and builds `recommended_actions`.
9. **Persistence and output**: history stores the result JSON in SQLite; `reporting.build_report` wraps results in a collection report; JSON/HTML renderers produce output; the CLI maps verdicts to exit codes.

## Modules

| Module | Responsibility |
| --- | --- |
| `formats.py` | Magic-byte/extension detection, script language labels, format descriptions |
| `stringextract.py` | Bounded ASCII/UTF-16 string extraction |
| `textscan.py` | URL extraction and classification, keyword patterns, Base64/hex blob inspection, URL redaction |
| `archive.py` | ZIP/JAR central-directory preflight, bounded inspection, streaming member reads, safety and resource checks |
| `java/classfile.py` | Bounds-checked class-file parser and bytecode instruction walker |
| `java/analyzer.py` | API classification, signal creation per class/method, finalisation |
| `java/metadata.py` | Metadata kind detection, YAML subset parser, metadata parsing and validation |
| `java/obfuscation.py` | Heuristic obfuscation scoring (never a verdict by itself) |
| `pe.py` | PE32/PE32+ parsing, imports, delay imports, exports, entropy, embedded PE detection and indicators |
| `scripts.py` | Python AST analysis and pattern analysis for PowerShell, JavaScript, Batch, Shell, VBScript |
| `rules.py` | Rule schema, validation, condition evaluator, rule loading and self-tests |
| `intel.py` | Local known-bad domains, IPs and SHA-256 hashes with source tracking |
| `verdict.py` | Scoring, verdict, confidence and recommended actions |
| `engine.py` | Orchestration, result records, caching, history hooks, scan helpers |
| `history.py` | SQLite schema and queries |
| `reporting.py` | Report building, JSON and HTML rendering, file output |
| `updater.py` | Signature pack verification, validation and atomic install |
| `integrations.py` | Optional YARA and ClamAV integration and engine status |
| `config.py` | Limits, configuration schema, validation, paths and fingerprint |
| `api.py` | Public JSON-serialisable Python API |
| `cli.py` | Argument parser, commands, terminal rendering and exit codes |
| `scanner.py` | Legacy 0.1.0 compatibility module, unchanged |

## Trust boundaries

Every scanned file, archive member name, metadata field, script, and downloaded or local rule pack is untrusted input.

- **No execution**: scanned files are opened for reading only. Python source is parsed with `ast`, never imported. Java classes are data structures, never loaded into a JVM. Packed or native code is never run.
- **No extraction**: archive members are streamed in memory under a per-member read limit. Nothing is written to disk from a scanned archive. Before `zipfile` opens an archive, a bounded preflight reads only the end-of-central-directory/Zip64 records using the same selection rules as `zipfile` and checks the declared entry count, central-directory size and offsets against the configured limits and the file bounds, so an attacker-declared huge central directory is never materialised. A lying EOCD that declares a small count still cannot make `zipfile` parse more than the bounded central-directory byte cap, and `run()` truncates entries at `max_archive_entries`.
- **Bounds everywhere**: every parser validates offsets, lengths, counts and buffer sizes. Class files, PE files, YAML, TOML and JSON parsing are wrapped so a malformed input produces a finding, limitation or `ERROR` result instead of an uncaught exception.
- **Isolation per member**: analyzer exceptions inside archives are caught, recorded as a limitation and do not fail the whole scan. A per-file deadline (`timeout_seconds`) is checked in loops and raises `ScanTimeout`, which becomes a limitation plus incomplete coverage.
- **Limits cannot be silently disabled**: `Limits` is a frozen dataclass; `config.py` validates minimums and hard ceilings for every limit.
- **Secrets in evidence**: webhook and bot tokens are redacted before they enter a signal; evidence contains short excerpts, not complete files.
- **Updates**: pack files must be `rules/<name>.json` or `intel.json`; paths are checked for traversal, Windows reserved names, duplicates and total size; hashes must match the manifest; rules are parsed and self-tested before an atomic staged replacement of `data_dir()/rules`; URL updates require HTTPS and the manifest SHA-256. Redirects are followed manually, only to HTTPS URLs on public addresses; each hostname is resolved once, all addresses must be public, and the connection is pinned to a validated IP while TLS verifies the original hostname.
- **Optional engines**: ClamAV uses a fixed argv, `shell=False`, `stdin=DEVNULL`, timeout and input size cap; an optional `--database=<path>` comes from `integrations.clamav_database`. YARA rules are loaded only from the configured directory, with a cap of 512 rule files. A detection is only created from an engine that actually executed.
- **History**: SQLite queries use parameters; stored data is the result JSON and metadata, not file contents; cache validity requires matching hash, scanner version, rules version, configuration fingerprint and optional-engine fingerprints and never reuses `ERROR`.

## Coverage model

`AnalysisContext` tracks three booleans: deep analysis performed, some analysis performed, and analysis incomplete. Coverage is derived as:

| Coverage | Condition | Typical case |
| --- | --- | --- |
| `full` | deep analysis and not incomplete | Clean JAR with parsed classes, complete script, parsed PE |
| `partial` | deep analysis with incomplete flags, or basic analysis with incomplete flags | JAR with skipped/encrypted/oversized members, class parse failures, ClamAV error, truncated archive, timeout |
| `basic` | some analysis only | Plain text/unknown files, metadata-only mods |
| `none` | nothing analyzed | File over `max_file_size` |

`CLEAN` is only possible with `full` coverage. See [SCORING.md](SCORING.md).

## Result schema

Every scan returns a flat JSON-serialisable dictionary. Report schema version `1.0` includes:

`schema_version`, `scan_id`, `timestamp`, `scanner_version`, `rules_version`, `config_fingerprint`, `name`, `path`, `size_bytes`, `sha256`, `format`, `type`, `verdict`, `risk_score`, `confidence`, `coverage`, `findings`, `severity_breakdown`, `analyzers_used`, `capabilities`, `engines`, `limitations`, `recommended_actions`, `duration_ms`, `metadata`, `error`, `from_cache`.

Each finding contains `id`, `name`, `category`, `severity`, `confidence`, `explanation`, `remediation`, `evidence` (list of `summary`, `location`, `detail`, `kind`), `location`, `class`, `method`, `score`, `tags` and `source`.

Collection reports produced by `reporting.build_report` contain `tool`, `version`, `report_type`, `schema_version`, `generated_at`, `scanned_paths`, `options`, `summary` and `results`.

## History and cache

- Database: `data_dir()/history.db`, or `history.database` in configuration, or `RATSCAN_HISTORY_DB`.
- Each scanned file is saved as a row with metadata, findings summary, the full result JSON, the user-facing `config_fingerprint` and a separate `cache_key`.
- The cache state is computed fresh for each scan (`ScanEngine._compute_cache_state`). It covers the analysis configuration, the full selected rule definitions, the loaded threat-intelligence store (domains, IPs, hashes, version and sources) and optional-engine inputs:
  - YARA: enabled/availability state, `yara-python` version (package metadata or module version; unknown version disables caching), and the sorted `.yar`/`.yara` rule file names and full contents, including files referenced by YARA `include` directives that resolve inside the rules directory (up to 512 files). Includes outside the directory, unresolved includes or unquoted include directives make the fingerprint unreliable.
  - ClamAV: enabled state, executable path and identity (size and modification time), the configured or auto-discovered database path, and the recognised database files' names, sizes, modification times and full streamed SHA-256 content hashes. Auto-discovery only succeeds when exactly one candidate database directory exists; zero or multiple candidates makes the fingerprint unreliable.
- If an enabled engine's inputs cannot be fingerprinted reliably (for example unreadable or more than 512 YARA rule files, an unknown YARA version, or a missing, unreadable, empty or ambiguous ClamAV database), `_compute_cache_state` returns no key. Cache lookup is skipped, the live result is saved under a unique `unavailable:<random>` key and no later scan can reuse it.
- `find_valid_scan` matches SHA-256, scanner version, rules version, configuration fingerprint, `cache_key` and `verdict != 'ERROR'`, newest first.
- Cached results keep their original `scan_id`, get `from_cache: true` and keep `cached_scan_id`.

## Extension points

- **New file type**: add a `FileType` branch in `formats.py`, an analyzer function that adds signals/limitations through `AnalysisContext`, and a dispatch branch in `engine.py`. Add `DETECTION_ENGINE.md` documentation and tests.
- **New detection rules**: add JSON documents to a rule file (built-in or an update pack). No code changes are required for combinations of existing signals.
- **Optional engine**: add an `EngineReport` in `integrations.py`, respect availability/enabled checks, record use only after execution and cap input size and time.

## Desktop readiness

Scanning logic is independent of the CLI. `ratscan/api.py` exposes JSON-serialisable functions, the CLI supports `--json`, and results use a versioned schema. See [DESKTOP_INTEGRATION.md](DESKTOP_INTEGRATION.md).
