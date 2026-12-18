# Usage

RATScan is a command-line application and a Python library. All analysis is static and local. Scanned files are never executed, imported or uploaded.

## Quick reference

```bash
ratscan scan suspicious.jar
ratscan scan ./mods/
ratscan scan ./plugins/ --recursive
ratscan scan suspicious.exe
ratscan scan ./downloads/ --recursive
ratscan scan suspicious.jar --json
ratscan scan suspicious.jar --html report.html
ratscan scan suspicious.jar --verbose
ratscan info suspicious.jar
ratscan history
ratscan rules list
ratscan rules update --from ./rule-pack
ratscan version
```

Global option: `--config PATH` (also accepted by subcommands as `--config PATH`).

## Commands

### `ratscan scan TARGET [TARGET ...]`

| Option | Description |
| --- | --- |
| `-r`, `--recursive` | Recurse into subdirectories of directory targets |
| `--json` | Print the full JSON collection report to stdout |
| `-o`, `--output FILE` | Write a report. Format comes from `--format` or the `.json`/`.html` suffix |
| `--format {json,html}` | Report format for `--output` |
| `--html FILE` | Write an HTML report to `FILE` (can be combined with `--output`) |
| `-v`, `--verbose` | Print findings, evidence, capabilities, limitations, engines and next steps for each file |
| `-q`, `--quiet` | Print one tab-separated line per file: `VERDICT`, name, risk |
| `--no-color` | Disable ANSI colours |
| `--exclude PATTERN` | Exclude files matching a glob pattern (repeatable; added to config exclusions) |
| `--max-file-size SIZE` | Override maximum file size, for example `100M`, `512K`, `1G` or bytes |
| `--max-archive-entries N` | Override maximum archive entries |
| `--timeout SECONDS` | Override per-file time limit |
| `--jobs N` | Parallel worker count for multi-file scans (1–32) |
| `--no-history` | Do not read or write local scan history |
| `--use-cache` | Reuse a stored result when file hash, scanner version, rules version, configuration, rule definitions, loaded threat intelligence and optional-engine inputs all match |

Human output prints a header, one result line per file, a scan summary, and a reminder that static analysis cannot guarantee a clean file is safe. Default exclusions include `.git/**`, `node_modules/**`, `__pycache__/**`, `*.tmp` and `*.log` (see `[exclusions]`).

Exit codes: `0` no threats, `1` any `SUSPICIOUS`/`MALICIOUS` result, `2` usage/config error, report write failure or an `ERROR` result without a threat.

### `ratscan info FILE [--json]`

Shows SHA-256, size, detected type and format facts/metadata (for example Minecraft metadata, archive statistics, PE headers) without running rules, producing a verdict or writing history.

### `ratscan history [list|search|show|export|rescan|clear]`

- `ratscan history` or `history list [--limit N] [--search TEXT] [--verdict V] [--json] [--no-color]`
- `ratscan history search TEXT [--limit N] [--json]`
- `ratscan history show SCAN_ID [--json]`
- `ratscan history export SCAN_ID -o FILE [--format json|html]`
- `ratscan history rescan SCAN_ID [-v]` — scans the original path again (writes a new result; the path must still exist)
- `ratscan history clear --yes` — deletes all local history (refuses without `--yes`)

History is stored in SQLite at `<data dir>/history.db` by default. It stores result JSON and metadata, never copies of scanned files. A cached result (`--use-cache`) is reused only if SHA-256, scanner version, rules version, configuration fingerprint and the engine cache key (selected rule definitions, loaded threat intelligence, YARA library version and rule file contents, ClamAV executable identity and signature database file hashes) all match, and `ERROR` results are never reused. If an enabled engine's fingerprint cannot be read reliably, cache reuse is disabled for that scan. History limits: `--limit` between 1 and 10,000.

### `ratscan rules [list|validate|update]`

- `ratscan rules list [--json] [--no-color] [--config PATH]` — lists active rules after allow/deny lists from configuration.
- `ratscan rules validate [PATH]` — validates rule files (default: built-in pack) and runs all rule self-tests. Exit code `1` on validation errors.
- `ratscan rules update --from SOURCE [--sha256 HEX] [--config PATH]` — installs a verified pack from a local directory or HTTPS manifest URL. URL sources require the manifest SHA-256. See [DETECTION_ENGINE.md](DETECTION_ENGINE.md#verified-rule-updates).

### `ratscan config [show|path] [--json]`

- `show` prints the effective validated configuration as JSON, including the configuration fingerprint.
- `path` prints the config file path (or "none"), data directory and history database path.

### `ratscan engines [--json]`

Shows optional engine availability and enablement (`yara`, `clamav`), including the configured ClamAV database path. Nothing is executed or downloaded.

### `ratscan version [--json]`

Shows RATScan version, Python version, platform, rule pack version, rule count, data directory and history database path.

## Configuration

RATScan loads configuration in this order:

1. `--config PATH` (explicit; a missing or invalid file is an error, exit code 2)
2. `RATSCAN_CONFIG` environment variable
3. `ratscan.toml` in the current working directory
4. `<data dir>/ratscan.toml`

All keys are optional. Unknown sections, unknown keys, wrong types and out-of-range limits are rejected with a clear error. Limits have minimum values and hard safety ceilings; they cannot be silently disabled. Enabled analyzers must contain at least one known analyzer.

```toml
[limits]
max_file_size = 536870912              # bytes, default 512 MiB
max_archive_entries = 5000
max_member_uncompressed = 104857600    # 100 MiB
max_total_uncompressed = 524288000     # 500 MiB
max_compression_ratio = 250.0
max_nesting_depth = 3                  # 0-5
max_class_files = 4000
max_class_size = 8388608
max_entry_analysis_size = 67108864
max_nested_archive_bytes = 67108864
max_strings = 20000
max_text_scan_bytes = 5242880
timeout_seconds = 60.0

[analysis]
enabled_analyzers = ["archive", "java", "pe", "script", "text", "optional"]
jobs = 0                               # 0 = automatic (up to 4)

[detection]
enabled_rules = []                     # empty = all rules
disabled_rules = ["RATSCAN-PE-010"]

[exclusions]
patterns = [".git/**", "node_modules/**", "__pycache__/**", "*.tmp", "*.log"]

[reports]
directory = "ratscan-reports"          # reserved for default report placement

[history]
enabled = true
database = ""                          # empty = <data dir>/history.db

[logging]
level = "WARNING"                      # DEBUG, INFO, WARNING, ERROR, CRITICAL

[updates]
rules_source = ""                      # optional extra local rules directory
intel_source = ""                      # optional local intel JSON path

[integrations]
clamav_enabled = true
clamav_path = ""                       # empty = find clamscan on PATH
clamav_database = ""                   # empty = auto-discover; otherwise --database=<path>
yara_enabled = true
yara_rules_dir = ""                    # required for YARA to run
```

The configuration fingerprint hashes only settings that can change analysis results: limits, enabled analyzers, enabled/disabled rules and integration enablement. Presentation and history settings do not change the fingerprint.

### Environment variables

| Variable | Effect |
| --- | --- |
| `RATSCAN_HOME` | Overrides the data directory (history, installed rules/intel) |
| `RATSCAN_CONFIG` | Default configuration file path |
| `RATSCAN_HISTORY_DB` | Overrides the history database path when `[history] database` is empty |

## Reports

- `--json` prints a collection report (schema `1.0`) with `tool`, `version`, `report_type`, `schema_version`, `generated_at`, `scanned_paths`, `options`, `summary` and `results`.
- `--html report.html` or `-o report.html` writes a standalone dark-themed HTML report with overall verdict, counts, severity cards, per-file facts, recommended actions, findings with evidence and remediation, capabilities, limitations, optional engine table, Minecraft/PE/archive technical sections and raw metadata in a collapsible block.
- Both formats include scanner version, rules version, timestamps, SHA-256, verdict, risk score, findings, severity breakdown, confidence, capabilities and limitations.
- Discord webhook and Telegram bot tokens are redacted to `[redacted]`. Reports can still contain file paths and short excerpts of suspicious strings; review before sharing.

## Optional engines

```bash
ratscan engines
ratscan scan mod.jar --verbose
```

- YARA runs only when `yara-python` is installed, `integrations.yara_enabled` is true, `enabled_analyzers` includes `optional`, and `integrations.yara_rules_dir` points at `.yar`/`.yara` files (up to 512 rule files). Files up to 64 MiB are scanned. The YARA library version and rule contents are part of the cache key.
- ClamAV runs only for the root file when `clamscan` is found, `integrations.clamav_enabled` is true and `optional` is enabled. It is not run on archive members. Errors from ClamAV mark coverage incomplete and add a limitation. Set `integrations.clamav_database` to pass `--database=<path>`; when empty, RATScan auto-discovers common ClamAV database directories for cache fingerprinting. The executable identity and database files are part of the cache key; if the database cannot be fingerprinted, cache reuse is disabled.

## Python API

```python
from ratscan import api

result = api.scan_path("suspicious.jar")
print(result["verdict"], result["risk_score"])

report = api.scan_paths(["mods/"], recursive=True)
html = api.report_to_html(report)
```

See [DESKTOP_INTEGRATION.md](DESKTOP_INTEGRATION.md) for the API reference and JSON schema notes.
