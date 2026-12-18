# RATScan

**Detect threats. Protect your game.**

RATScan is an open-source, local-first static malware scanner. It is built for Minecraft players, server owners and community moderators who want to inspect suspicious mods, plugins and other files before they run them. It also inspects Windows executables, scripts, archives and unknown files with safe, bounded static analysis.

RATScan never executes, imports or loads scanned files. It never uploads files and never downloads detection content on its own.

> **Project status: v1.0.0 (Beta, first public release preparation).**
> RATScan is a static analysis tool. It cannot prove that a file is safe. A `CLEAN` result means that no configured indicator matched after deep analysis of the file. It is not a replacement for an up-to-date antivirus product or a sandbox.

## Features

- **Minecraft mod and plugin analysis**: reads Fabric, Quilt, Forge, NeoForge, Bukkit, Spigot and Paper metadata (`fabric.mod.json`, `quilt.mod.json`, `mcmod.info`, `META-INF/mods.toml`, `plugin.yml`, `paper-plugin.yml`, `META-INF/MANIFEST.MF`). Records mod ID, version, authors, entrypoints, dependencies, commands, permissions, mixins and signature files.
- **Java class-file analysis**: a bounds-checked parser that reads the constant pool, fields, methods, bytecode API calls, string constants, invokedynamic and reflection usage without loading any class. No JVM is needed.
- **Correlation rules**: 70 built-in rules correlate static evidence by class, method, entry or file. A single suspicious string does not make a file malicious.
- **Windows PE analysis**: parses DOS/PE headers, architecture, sections, permissions, entropy, imports, exports, delay imports, resources, overlay and embedded PE files. Import-based indicators are shown as capabilities, not as proof of behaviour.
- **Script analysis**: Python (AST, never imported), PowerShell (including Base64 `-enc` payload decoding), JavaScript, Batch, Shell and VBScript.
- **Safe archive handling**: validates the ZIP central directory with a bounded preflight before opening the archive, then streams ZIP/JAR members in memory with limits on entries, member size, total size, compression ratio, nesting depth, encrypted and symbolic-link members, path traversal, absolute paths and Windows drive paths.
- **Explainable verdicts**: `CLEAN`, `SUSPICIOUS`, `MALICIOUS`, `INCONCLUSIVE`, `ERROR`, with a 0–100 risk score, evidence, severity breakdown, confidence, capabilities, limitations and recommended actions. See [docs/SCORING.md](docs/SCORING.md).
- **CLI and reports**: human-readable output, JSON reports, standalone HTML reports with RATScan branding, quiet and verbose modes, automation-friendly exit codes.
- **Local scan history**: SQLite history with search, show, export, rescan and safe cache reuse. Cached results are reused only when the file hash, scanner version, rules version, analysis configuration, rule definitions, loaded threat intelligence and optional-engine inputs (YARA version/rule contents, ClamAV executable and signature database files) are unchanged and the previous result was not an error; cache reuse is disabled when an enabled engine's inputs cannot be fingerprinted.
- **Configuration**: TOML configuration with validated limits, hard safety ceilings, analyzer toggles, rule allow/deny lists, exclusions and optional engine settings.
- **Verified rule updates**: install a local or HTTPS signature pack only when you run `ratscan rules update`. Files are SHA-256 verified, parsed, self-tested and staged before they replace the current pack. URL updates also require the manifest SHA-256; redirects are allowed only over HTTPS to public addresses with DNS pinning against rebinding. No automatic downloads.
- **Optional engines**: YARA (`pip install "ratscan[yara]"`) and a local `clamscan` executable. RATScan works fully without them, reports exactly which engines were available, enabled and used, and never reports a detection from an engine that did not run.
- **Python API**: a stable, UI-independent API for a future desktop frontend. See [docs/DESKTOP_INTEGRATION.md](docs/DESKTOP_INTEGRATION.md).
- **Zero runtime dependencies**: Python standard library only. No external tools are required.

## Supported file types

| Family | Formats | Analysis |
| --- | --- | --- |
| Minecraft / Java | JAR, CLASS, Fabric, Quilt, Forge, NeoForge, Bukkit, Spigot, Paper | Metadata parsing, class-file parsing, API and string indicators, correlation rules, obfuscation assessment |
| Archives | ZIP, JAR, nested ZIP/JAR, GZIP | Bounded streaming inspection, safety signals, nested archive traversal up to the configured depth |
| Windows | EXE, DLL, MSI and other PE files | PE header, section, import, export, resource, overlay and string analysis |
| Scripts | Python, JavaScript, PowerShell, Batch, Shell, VBScript | AST analysis for Python, pattern analysis for others, string and URL inspection |
| Other | Text and unknown files | Bounded text indicator scan and SHA-256. Unknown files are reported as `INCONCLUSIVE`, never `CLEAN`. |

Other formats (for example ELF, PDF or Office documents) are identified and inspected as raw bytes/strings at a basic level, or reported as `INCONCLUSIVE`. They are not deeply analyzed.

## Installation

Requires **Python 3.11 or newer**. RATScan has no runtime dependencies.

> **PyPI:** `pip install ratscan` is the intended future installation command. The package has **not** been published to PyPI yet. Use one of the methods below.

### From a source checkout (verified)

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS:
source .venv/bin/activate

python -m pip install -e ".[dev]"   # development: tests, Ruff, build
# or, for normal use:
python -m pip install .
ratscan scan suspicious.jar
```

### From a built wheel

```bash
python -m pip install build
python -m build
python -m pip install dist/ratscan-1.0.0-py3-none-any.whl
```

### Optional engines

```bash
python -m pip install "ratscan[yara]"   # optional YARA support (yara-python)
# Optional ClamAV: install ClamAV and make sure `clamscan` is on PATH,
# or set integrations.clamav_path in your configuration.
```

See [docs/INSTALLATION.md](docs/INSTALLATION.md) for details, configuration examples and platform notes.

## Usage

```bash
ratscan scan suspicious.jar
ratscan scan ./mods/
ratscan scan ./plugins/ --recursive
ratscan scan suspicious.exe
ratscan scan suspicious.jar --json
ratscan scan suspicious.jar --html report.html
ratscan scan suspicious.jar --verbose
ratscan info suspicious.jar
ratscan history
ratscan rules list
ratscan rules update --from ./my-rule-pack
ratscan version
```

More commands and examples: [docs/USAGE.md](docs/USAGE.md).

### Example output

Scanning a clean Fabric mod:

```text
$ ratscan scan examplemod.jar --no-color
RATScan 1.0.0 - static malware inspection
[CLEAN]        examplemod.jar  risk 0/100  0 finding(s)  3 ms

Scan summary
  Files analyzed : 1
  CLEAN          : 1
  SUSPICIOUS     : 0
  MALICIOUS      : 0
  INCONCLUSIVE   : 0
  ERROR          : 0
  Total findings : 0
  Highest risk   : 0/100
  Overall verdict: [CLEAN]
  Total duration : 3 ms
  Static analysis cannot guarantee that a CLEAN file is safe.
```

Scanning a synthetic suspicious mod (example output shortened):

```text
$ ratscan scan totallylegitmod.jar --verbose --no-color
RATScan 1.0.0 - static malware inspection
[MALICIOUS]    totallylegitmod.jar  risk 100/100  11 finding(s)  4 ms
    Type        : JAR archive (Java / Minecraft mod or plugin) [jar]
    Size        : 899 bytes
    SHA-256     : ba5c42c2f5f29463afee8b7eafaafba598b0d27f668bf77f8583c3d07add13ad
    Verdict     : MALICIOUS (risk 100/100, confidence HIGH, coverage full)
    CRITICAL Credential data with suspicious exfiltration channel [RATSCAN-GEN-002] confidence HIGH score 40.0
             - url.discord_webhook: https://discord.com/api/webhooks/123456789012345678/[redacted] @ totallylegitmod.jar!com/example/Stealer.class | com.example.Stealer | collect()V
             - string.mc_session: launcher_accounts.json @ totallylegitmod.jar!com/example/Stealer.class ...
             Action: Do not run this file. Quarantine it, and if it was run, rotate your Minecraft/Microsoft session, ...
    CRITICAL Minecraft session token access with exfiltration endpoint [RATSCAN-JAVA-002] confidence HIGH score 40.0
    HIGH     Discord token theft indicators [RATSCAN-JAVA-004] confidence HIGH score 22.0
    HIGH     Command execution combined with network or dynamic code loading [RATSCAN-JAVA-009] confidence HIGH score 22.0
    ...
```

Secrets such as Discord webhook tokens and Telegram bot tokens are shortened to `[redacted]` in reports and evidence.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | No threat was found (`CLEAN`, `INCONCLUSIVE`, or no files scanned) |
| `1` | At least one file is `SUSPICIOUS` or `MALICIOUS` |
| `2` | Usage error, configuration error, `ERROR` result, or report write failure |

## Verdicts

| Verdict | Meaning |
| --- | --- |
| `CLEAN` | Deep analysis completed (`coverage: full`) and no rule produced a suspicious or malicious result. Not proof of safety. |
| `SUSPICIOUS` | At least one medium-or-higher finding, or risk score ≥ 8. Treat as untrusted until reviewed. |
| `MALICIOUS` | A confirmed critical finding, or risk score ≥ 60. Do not run the file. |
| `INCONCLUSIVE` | The analysis was not complete enough for a clean result (basic text scan, metadata-only, skipped members, disabled analyzers, limits reached). |
| `ERROR` | The file could not be read or analyzed. Never cached or reused. |

## Repository layout

```text
ratscan/
  engine.py          scan orchestration, results, history/cache hooks
  formats.py         magic-byte and extension based file type detection
  archive.py         bounded ZIP/JAR inspection
  java/              class-file parser, Minecraft metadata, obfuscation assessment
  pe.py              PE parser and static PE indicators
  scripts.py         Python AST and script pattern analysis
  textscan.py        URLs, keywords, encoded content classification
  rules.py           rule schema, condition evaluator, self-tests
  intel.py           local threat-intelligence store (empty by default)
  verdict.py         scoring and verdict logic
  reporting.py       JSON and HTML reports
  history.py         SQLite scan history
  updater.py         verified signature pack updates
  integrations.py    optional YARA and ClamAV engines
  api.py             UI-independent Python API
  cli.py             command-line interface
  builtin/           built-in rule pack and empty intel store
tests/               407 synthetic tests (no real malware)
docs/                architecture, usage, detection engine, scoring, limitations, ...
benchmarks/          micro-benchmark script
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full design.

## Security model

- Scanned files, archive names, metadata values and rule packs are untrusted input.
- RATScan never executes scanned files, never imports scanned Python modules, never loads scanned native libraries, and never extracts archives to disk.
- All parsers have explicit bounds and resource limits. A malformed file produces findings, limitations or an `ERROR` result; it does not stop a directory scan.
- Configuration limits have hard ceilings and can never be silently disabled.
- History stores result JSON and file metadata, not copies of scanned files.
- Rule updates are explicit, integrity-checked and self-tested before installation.
- The only network access is an explicit `ratscan rules update` with an HTTPS URL; it requires the manifest SHA-256 and never runs update scripts.
- Optional ClamAV is run with a fixed argument list, `shell=False`, a timeout and an input size limit.

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Known limitations

- Static analysis cannot see code that is decrypted or downloaded at runtime.
- Import-based PE indicators show capability, not intent. Some legitimate software (installers, game launchers, admin tools) uses similar APIs.
- The built-in rules are a curated starting set, not a global malware database. Threat intelligence is empty by default.
- No JVM bytecode verification or control-flow/data-flow analysis is performed.
- JAR signatures are recorded but not cryptographically verified.
- .NET IL and MSI internals are not analyzed in depth.
- Performance and accuracy have been verified on Linux with Python 3.12 only. Windows and macOS support is designed for and covered by CI configuration, but was not run on those platforms during this development cycle.

Full list: [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## Development

```bash
python -m pip install -e ".[dev]"
pytest
ruff check .
ruff format --check .
python benchmarks/benchmark.py
```

Current test suite: 407 tests, all using synthetic fixtures. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Installation](docs/INSTALLATION.md)
- [Usage](docs/USAGE.md)
- [Detection engine and rule format](docs/DETECTION_ENGINE.md)
- [Scoring and verdicts](docs/SCORING.md)
- [Limitations](docs/LIMITATIONS.md)
- [Performance](docs/PERFORMANCE.md)
- [Desktop integration](docs/DESKTOP_INTEGRATION.md)
- [Roadmap](docs/ROADMAP.md)
- [Changelog](CHANGELOG.md) and [1.0.0 release notes](docs/RELEASE_NOTES_1.0.0.md)

## License

Apache-2.0. See [LICENSE](LICENSE).
