# RATScan 1.0.0 Release Notes

**Release date:** 2026-12-18
**Status:** Beta, first public release preparation. Local-only static malware inspection for Minecraft mods, plugins and other files.

## Highlights

- **Complete scanner architecture**: file intake and format detection → analyzers → signals → declarative rules → explainable scoring → JSON/HTML reports, history and API.
- **Minecraft-first analysis**: Fabric, Quilt, Forge, NeoForge, Bukkit, Spigot and Paper metadata plus a pure-Python Java class-file analyzer. No JVM needed.
- **70 built-in rules** (`RATSCAN-*`, pack version `2026.12.1`) across archive safety, Minecraft metadata, Java, generic indicators, PE and scripts.
- **Windows PE static analysis**: headers, sections, entropy, imports, delay imports, exports, resources, overlay and embedded PE detection.
- **Safe scripts and archives**: bounded streaming archive inspection with no extraction; Python AST analysis without importing; PowerShell encoded-command decoding.
- **Local SQLite history** with search, show, export, rescan, clear and safe cache reuse.
- **Verified rule updates** from a local directory or HTTPS URL with manifest SHA-256 pinning, schema validation, rule self-tests and staged install.
- **Optional YARA and ClamAV** with transparent engine availability/usage reporting.
- **Secret redaction** for Discord webhook and Telegram bot tokens.
- **Zero runtime dependencies**; Python 3.11+.

## Upgrade notes

- Version 1.0.0 replaces the 0.1.0 metadata-only milestone. The legacy `ratscan/scanner.py` module and its three tests are kept unchanged for backward compatibility; new code should use `ratscan.engine.ScanEngine`, the `ratscan` CLI or `ratscan.api`.
- Configuration defaults: history enabled, optional engines enabled when available, data stored in the per-user data directory (override with `RATSCAN_HOME`).
- Rule updates are never automatic. The built-in intel store is empty; no malware database is bundled.

## Installation

PyPI publication has **not** been done yet. Install from source or a built wheel:

```bash
python -m pip install build
python -m build
python -m pip install dist/ratscan-1.0.0-py3-none-any.whl
ratscan version
```

Or from a checkout: `python -m pip install .` (or `-e ".[dev]"` for development). See [INSTALLATION.md](INSTALLATION.md).

## Verification performed for this release

- `pytest`: 407 passed (synthetic fixtures only; no real malware).
- `ruff check .` and `ruff format --check .`: clean.
- Wheel and sdist built with `python -m build`; wheel installed into a fresh virtual environment; CLI commands and scans run outside the source tree (see test log summary in the release report).
- Benchmark run on five synthetic fixtures; results in [PERFORMANCE.md](PERFORMANCE.md).

## Not verified / known gaps

- Windows, macOS and Python 3.11/3.13 were not executed in the development environment (Linux, Python 3.12.3). CI workflows are configured for these platforms; run them before tagging a public release.
- CI workflows and dependency-audit workflow were not triggered during development (no push).
- YARA and ClamAV integrations were tested with mocks and (where applicable) availability checks; real `yara-python`/`clamscan` binaries were not available in the test environment.
- PyPI publication, standalone Windows executables and the desktop application have not been built.
- Accuracy, false-positive rate and real-world performance have not been measured on a labelled corpus.

## Full change list

See [CHANGELOG.md](../CHANGELOG.md).
