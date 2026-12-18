# Changelog

All notable changes to RATScan are documented in this file. The project follows a `MAJOR.MINOR.PATCH` version scheme for the application and a date-based `YYYY.MM.N` version for the built-in rule pack.

## [1.0.0] — 2026-12-18

First public release preparation. See [docs/RELEASE_NOTES_1.0.0.md](docs/RELEASE_NOTES_1.0.0.md) for details.

### Added

- Modular scan engine (`ratscan/engine.py`) with file-type routing, coverage tracking, limitations, capabilities, per-file timeouts and isolated error handling.
- Safe archive analyzer: streaming ZIP/JAR inspection in memory with entry, size, ratio, nesting, symlink, encryption, duplicate-name and path-traversal protections. Nested archives are inspected up to a configurable depth.
- Minecraft metadata analysis for `fabric.mod.json`, `quilt.mod.json`, `mcmod.info`, `META-INF/mods.toml` (Forge and NeoForge), `plugin.yml`, `paper-plugin.yml` and `META-INF/MANIFEST.MF`. Extracts mod/plugin identity, entrypoints, dependencies, commands, permissions, mixins and signature files; reports missing or malformed metadata.
- Java class-file parser and analyzer: constant pool, fields, methods, bytecode API call extraction, string constants, invokedynamic, reflection, native methods, static initializers, API classification, obfuscation assessment. No JVM required.
- Windows PE analyzer: DOS/PE headers, architecture, sections, permissions, entropy, imports, delay imports, exports, resources, overlay, embedded PE detection, API category signals, import/string indicators and Authenticode presence.
- Script analysis for Python (AST), PowerShell, JavaScript, Batch, Shell and VBScript. PowerShell `-enc` Base64 payloads are decoded and inspected.
- Declarative detection rule engine with schema validation, self-tests, correlation scopes (`method`, `class`, `entry`, `file`) and 70 built-in rules (pack version `2026.12.1`) across archive, Minecraft, Java, generic, PE and script categories.
- Local threat-intelligence store with domain/IP/SHA-256 matching. Empty by default; loads a local `intel.json` from the installed pack or `RATSCAN_HOME`.
- Explainable scoring and verdict system: `CLEAN`, `SUSPICIOUS`, `MALICIOUS`, `INCONCLUSIVE`, `ERROR`; risk score 0–100; per-finding scores; recommended actions.
- Secret redaction for Discord webhook and Telegram bot tokens in evidence.
- Local SQLite scan history with search, show, export, rescan, clear and context-aware cache reuse.
- TOML configuration with validation and hard safety ceilings.
- Verified signature pack updater from local directories or HTTPS URLs with manifest SHA-256 pinning, schema validation, rule self-tests and atomic staged install.
- Optional YARA (`yara-python`) and ClamAV (`clamscan`) engines. They are disabled or skipped when absent and report availability, enablement, use and details per scan.
- Command-line application: `scan`, `info`, `history`, `rules`, `config`, `engines`, `version`, with JSON and HTML reports, recursive scanning, exclusions, quiet/verbose modes, progress indicator and exit codes 0/1/2.
- Standalone branded HTML reports and JSON reports (schema 1.0).
- Stable Python API (`ratscan/api.py`) for future desktop integration.
- 285 synthetic tests covering analyzers, rules, scoring, archive safety, reports, CLI, API, history, updater, integrations and malformed inputs.
- Documentation set: README, architecture, installation, usage, detection engine, scoring, limitations, performance, desktop integration, roadmap, release notes, security policy, contribution guide, code of conduct.
- Benchmarks: `benchmarks/benchmark.py`.
- Packaging metadata (`pyproject.toml`), console entry point, optional extras.

### Changed

- Project version raised to `1.0.0`. The original `ratscan/scanner.py` module is kept unchanged for backward compatibility with the initial tests.
- README rewritten for the v1.0.0 feature set.
- Test workflow expanded to a Python 3.11–3.13 matrix on Ubuntu, Windows and macOS, plus packaging checks. Release and dependency-audit workflows added.

### Verification notes

- Verified on Linux (Ubuntu-based VM) with Python 3.12.3: tests, Ruff, wheel build and clean-venv install and CLI runs.
- Windows and macOS runtime behaviour and Python 3.11/3.13 were not executed locally; they are covered by the CI matrix configuration.
- PyPI publication has not been performed.

## [0.1.0] — initial repository state

- Initial static inspection package: file metadata, SHA-256, format identification and basic ZIP central-directory inspection.
- Basic CLI, three tests, architecture notes and security/contribution policies.
