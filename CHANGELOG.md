# Changelog

All notable changes to RATScan are documented in this file. The project follows a `MAJOR.MINOR.PATCH` version scheme for the application and a date-based `YYYY.MM.N` version for the built-in rule pack.

## [Unreleased]

Security hardening and validation pass before the 1.0.0 merge.

### Security

- Archive inspection now validates the ZIP end-of-central-directory and Zip64 records with bounded seeks before `zipfile.ZipFile` is constructed. EOCD and Zip64 record selection mirrors `zipfile._EndRecData`/`_EndRecData64` exactly (including always honouring a valid Zip64 locator and using the same search window), so crafted parser differentials cannot make preflight validate different metadata than `zipfile` parses. Declared entry counts above `max_archive_entries`, oversized central directories (capped at `min(64 MiB, entries * 512 + 64 KiB)`), out-of-bounds offsets, multi-disk archives, corrupt Zip64 records, Zip64 sentinels without a locator and truncated archives are rejected or reported as malformed before the central directory is materialised. Nested archives use the same preflight; the legacy `scanner.inspect_zip` path shares it.
- Rule updater now handles redirects manually (limit 5, 45 s total, 20 s per hop). Every hop must be HTTPS; HTTP downgrades, embedded credentials, control characters, redirect loops and non-public destinations are refused. Hostnames are resolved once, all resolved addresses must be public (localhost, private, loopback, link-local, CGNAT, multicast, reserved, unspecified and IPv4-mapped private IPv6 are blocked), and connections dial the validated IP address while TLS still verifies the original hostname, preventing DNS rebinding. The connected peer address is checked again. Non-200 responses and over-limit bodies are rejected. The overall 45 s deadline is enforced during response reads by reading bounded chunks with socket timeouts capped to the remaining time.
- Updater pack handling rejects Windows reserved rule file names and invalid characters, duplicate manifest paths, packs whose total size exceeds 32 MiB, manifest or rule files reached through symlinks that escape the local source directory, and deeply nested JSON (reported as `UpdateError` instead of `RecursionError`).
- Cache reuse now computes a fresh cache state on every scan. It covers the YARA library version, sorted rule file names and their full contents, including files referenced by YARA `include` directives inside the rules directory (includes outside the directory or unresolved makes the fingerprint unreliable), and the ClamAV executable identity plus configured or auto-discovered signature database files (names, sizes, modification times and full streamed content hashes for every file). Auto-discovery must find exactly one candidate database directory; zero or multiple candidates makes the fingerprint unreliable. If an enabled engine's fingerprint cannot be read reliably (unreadable rule files, unknown YARA library version, unreadable or too many YARA rule files, missing/unreadable/empty/ambiguous ClamAV database), cache reuse is disabled and the scan is saved under a unique non-reusable key.
- Codebase review hardening: bounded PE section entropy sampling and total entropy budget, import/delay-import thunk attempt caps, embedded PE candidate cap, class-file field/method/attribute count caps, Python AST string collection cap, robust ClamAV output decoding and metadata error handling, prefix-correct JAR signature file detection, CLI size parsing overflow handling, and rule validation caps for condition depth, condition node count, regex length, tests and evidence keys.

### Added

- `integrations.clamav_database` configuration option; when set, ClamAV runs with `--database=<path>` and the cache fingerprints that database.
- Regression tests for malformed archives, extreme central directories, Zip64 and multi-disk edge cases, redirect attacks, private-network destinations, DNS pinning, updater path handling and YARA/ClamAV cache invalidation.
- Test suite expanded from 285 to 407 tests.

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
