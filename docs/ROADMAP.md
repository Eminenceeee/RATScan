# Roadmap

RATScan follows a local-first, explainable, safety-first design. This roadmap separates what is implemented and verified in 1.0.0 from planned work.

## Released in 1.0.0 (implemented and tested locally on Linux, Python 3.12)

- [x] Safe file intake, format detection, SHA-256 and JSON result schema
- [x] Bounded archive inspection and safety signals (ZIP/JAR, nested archives, GZIP)
- [x] Minecraft metadata analysis (Fabric, Quilt, Forge, NeoForge, Bukkit, Spigot, Paper, manifest)
- [x] Java class-file parser and API/string/capability indicators
- [x] Correlation rule engine with 70 built-in rules and self-tests
- [x] Explainable scoring, verdicts, coverage and recommended actions
- [x] Windows PE static analysis
- [x] Script and text analysis (Python AST, PowerShell, JavaScript, Batch, Shell, VBScript)
- [x] Local threat-intelligence loading (empty by default)
- [x] Verified rule updates from local directory or HTTPS with manifest hash
- [x] Local SQLite history, search, export, rescan and safe cache reuse
- [x] TOML configuration with validated limits and hard ceilings
- [x] Optional YARA and ClamAV engines with explicit engine status
- [x] CLI (`scan`, `info`, `history`, `rules`, `config`, `engines`, `version`)
- [x] JSON and branded HTML reports with secret redaction
- [x] Python API for future frontends
- [x] 285 synthetic tests, Ruff checks, benchmarks, documentation set
- [x] Packaging metadata, wheel build, clean-venv install verification
- [x] CI matrix, release workflow and dependency-audit workflow configuration

## Planned after 1.0.0

### Distribution

- [ ] Publish the package to PyPI (trusted publishing from the release workflow).
- [ ] Build and sign standalone Windows binaries and an installer.
- [ ] Run and verify the CI matrix on Windows, macOS and Python 3.11/3.13; record results.
- [ ] Publish a signed rule-pack feed with documented provenance and rollback.

### Desktop application

- [ ] Build the Tauri + React desktop frontend on the API/CLI contract in [DESKTOP_INTEGRATION.md](DESKTOP_INTEGRATION.md).
- [ ] Drag-and-drop scanning, history browser, rule/engine diagnostics, report export.
- [ ] Bundle the scanner as a sidecar with the built-in rule pack.

### Detection depth

- [ ] Deeper Java analysis: lightweight data-flow for string decoding, reflection target resolution, deobfuscation helpers.
- [ ] .NET metadata and IL inspection (method bodies, resources, obfuscation indicators).
- [ ] Additional archive formats (TAR, GZIP variants, 7z/RAR via safe bounded readers) and MSI internals.
- [ ] ELF headers/imports and more document formats (PDF, Office) with safe parsers.
- [ ] Broader rule pack and a curated, documented, opt-in intelligence format.
- [ ] Tune false positives against a labelled benign/malicious corpus of real-world files.

### Platform and quality

- [ ] Real-world performance and memory benchmarks on large modpacks and installers.
- [ ] Fuzzing of parsers (class file, PE, ZIP, YAML subset, rules).
- [ ] Accessibility review for HTML reports and the desktop UI.
- [ ] Localization of the CLI and UI strings.
- [ ] Plugin interface for community analyzers and rule packs.
- [ ] Optional, explicit opt-in online reputation lookup (never enabled by default, never uploads samples without consent).

## Out of scope

- Executing or detonating scanned files.
- Automatic sample upload or cloud-only scanning.
- Real-time filesystem protection.
- Shipping or linking warez, cheat loaders or real malware samples.
