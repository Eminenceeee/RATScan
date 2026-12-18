# Desktop Integration

RATScan's analysis core is UI-independent. A desktop application (for example Tauri + React, as described in the project plan, or another shell) should call the core through the CLI with `--json` or through the Python API in `ratscan/api.py`. No desktop application code exists yet; this document defines the contract for building one.

## Integration options

### 1. CLI as a sidecar (recommended for a non-Python frontend)

Bundle a frozen RATScan executable or invoke `python -m ratscan` and call commands with `--json`:

- `ratscan scan <paths...> --json [--recursive] [--exclude PATTERN] [--timeout S] [--max-file-size SIZE] [--jobs N] [--use-cache] [--no-history] [--config PATH]`
- `ratscan info <file> --json`
- `ratscan history --json [--limit N] [--search TEXT] [--verdict V]`
- `ratscan history show <scan_id> --json`
- `ratscan history export <scan_id> -o out.html|out.json [--format html|json]`
- `ratscan rules list --json`
- `ratscan rules validate [PATH]`
- `ratscan rules update --from SOURCE [--sha256 HEX]`
- `ratscan engines --json`
- `ratscan version --json`

Stdout contains only data in `--json` mode; errors go to stderr. Exit codes are `0` (no threat), `1` (suspicious/malicious found — still a successful scan, parse the JSON), `2` (usage/configuration error, scan error without threat, or report failure). A frontend must parse JSON for exit code `0` and `1` before treating output as an error.

### 2. Embedded Python API

```python
from ratscan import api

report = api.scan_paths(["C:/mods"], recursive=True, save_history=True)
# report is a JSON-serialisable collection report (schema 1.0)
html = api.report_to_html(report)
json_text = api.report_to_json(report)
```

Functions:

| Function | Returns |
| --- | --- |
| `scan_path(path, *, config=None, use_cache=False, save_history=False)` | Single result dictionary; raises `FileNotFoundError`/`ValueError` for invalid paths |
| `scan_paths(paths, *, recursive=False, config=None, use_cache=False, save_history=False, jobs=None)` | Collection report dictionary |
| `inspect_path(path, *, config=None)` | File facts/metadata dictionary without verdict |
| `list_rules_report(*, config=None)` | Rule pack version, active rules and warnings |
| `version_info(*, config=None)` | App, API, Python, platform, schema, rules, paths |
| `history_overview(*, limit=20, config=None, search=None)` | List of history summary dictionaries |
| `load_config_for_api(path=None)` | Validated `Config`; raises `ConfigError` |
| `report_to_json(report)` / `report_to_html(report)` | Serialised report strings |

API functions never print to stdout/stderr and never call `sys.exit`. `ratscan.api.API_VERSION` is `"1.0"`.

For progress reporting inside Python, use `ScanEngine.scan_targets(..., progress=callback)`; the callback receives `(done, total, result)` from worker threads and must be thread-safe. The CLI uses this for a progress line on interactive terminals.

## Data contracts

- **Result schema**: `ratscan.engine.REPORT_SCHEMA_VERSION` / `reporting.REPORT_SCHEMA_VERSION` = `"1.0"`. Fields are documented in [ARCHITECTURE.md](ARCHITECTURE.md#result-schema).
- **Collection report**: `tool`, `version`, `report_type`, `schema_version`, `generated_at`, `scanned_paths`, `options`, `summary`, `results`. The summary includes counts per verdict, total/highest risk, finding count, overall verdict/duration and static-analysis disclaimer.
- **Verdicts**: `CLEAN`, `SUSPICIOUS`, `MALICIOUS`, `INCONCLUSIVE`, `ERROR`.
- **Severities**: `INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`.
- **Coverage**: `full`, `partial`, `basic`, `none`.
- **Engines**: list of `{name, available, enabled, used, detail, findings}`.
- **Errors**: `error` is `null` or a short message; `ERROR` results have `verdict: "ERROR"` and are never cached.
- **Caching**: a cached result has `from_cache: true` and keeps its original `scan_id`; `cached_scan_id` matches that `scan_id`.

Treat schema changes as versioned. Consumers should check `schema_version` and tolerate unknown fields.

## Suggested desktop architecture

1. **Shell**: Tauri (Rust) window with a React/TypeScript UI; the RATScan core ships as a sidecar executable or a bundled Python runtime, or the shell invokes an installed `ratscan` command.
2. **UI state**: call `scan --json` per batch, render verdict badges, risk meter, findings with evidence, capabilities, limitations and recommended actions. Use the same HTML report for an "Open full report" view if desired.
3. **Drag and drop**: pass dropped file/folder paths to `scan`; folders require `--recursive` and exclusion controls.
4. **History**: read `history --json`, `history show`, and `history export`; `rescan` re-reads the original path and appends a new entry.
5. **Rules and engines**: show `rules list`, `engines`, and `version` in a settings/diagnostics view; rule updates must remain explicit user actions with hash verification.
6. **Security**: never execute scanned files, never render untrusted HTML from scanned files directly in the app webview, and keep report content escaped.

## Packaging notes (future work)

- A standalone Windows build can freeze the CLI (for example with PyInstaller) and include `ratscan/builtin` as data. The built-in rule pack loads through package resources, so frozen builds must include `builtin/*.json` and `builtin/rules/*.json`.
- No desktop app, sidecar binary or installer has been built yet. This is a roadmap item. See [ROADMAP.md](ROADMAP.md).
