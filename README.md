# RATScan

**Detect threats. Protect your game.**

RATScan is an open-source, local-first malware inspection project focused on Minecraft mods and the wider gaming ecosystem. The goal is to help players, server owners, and community moderators inspect suspicious files before running them.

> **Project status: early development.** RATScan is not yet a replacement for a mature antivirus product. A clean result means only that the current checks did not find a known indicator; it is not proof that a file is safe.

## Planned capabilities

- Inspect Minecraft Java mods and plugins (`.jar`) and common archives.
- Identify Windows executable formats such as PE files (`.exe`, `.dll`, `.sys`).
- Calculate SHA-256 hashes and record file metadata.
- Scan individual files or bounded directories without following symbolic links.
- Run YARA rules and integrate established scanners where available.
- Explain findings with evidence and confidence rather than relying on a single opaque score.
- Keep scanning local by default; any future cloud reputation lookup or sample upload must be explicit opt-in.

## Safety principles

1. **Never execute a file being scanned.** Initial analysis is static.
2. Treat archives and file contents as untrusted input. Enforce size, nesting, and path limits.
3. Do not label files “safe” merely because no signature matched.
4. Do not upload user files without clear, informed consent.
5. Keep private malware samples and personal scan data out of this repository.

## Development

Requires Python 3.11 or newer. CI tests Python 3.11, 3.12, and 3.13.

```bash
python -m venv .venv
# Windows:
.venv\\Scripts\\activate
# macOS/Linux:
source .venv/bin/activate

python -m pip install -e ".[dev]"
ratscan --version
ratscan scan path/to/suspicious-file.jar
# Optional: return exit code 1 when a suspicious indicator is found
ratscan scan path/to/suspicious-file.jar --fail-on-suspicious
# Scan a Minecraft mods folder and its subfolders
ratscan scan path/to/mods --recursive --output scan-report.json
# Skip common cache and archive folders
ratscan scan path/to/mods --recursive --exclude 'cache/*' --exclude '*.bak'
# Strict automation: return nonzero for inconclusive results
ratscan scan path/to/mods --recursive --fail-on-inconclusive
```

For a source checkout without installing the CLI:

```bash
python -m ratscan scan path/to/file
```

See [docs/CLI.md](docs/CLI.md) for command options and exit codes, and
[docs/REPORT_FORMAT.md](docs/REPORT_FORMAT.md) for the JSON report structure.

## What RATScan inspects today

The current scanner records basic file facts and SHA-256 hashes, then applies bounded, static metadata checks where supported:

- **ZIP/JAR archives:** central-directory paths, duplicate and unsafe paths, symbolic links, encrypted entries, compression-ratio indicators, and configured resource limits.
- **JAR metadata:** a manifest read capped at 64 KiB and a filename-only inventory of up to 50 `.class` paths.
- **Standalone Java classes:** a read capped at 1 MiB to report selected class-file header and constant-pool metadata. This is partial inspection, not complete class-file validation.
- **Windows PE files:** bounded PE32 and PE32+ header and section metadata, plus imported DLL names and imported function names or ordinals. Malformed or truncated import data is reported as a warning; this is metadata inspection, not execution or full binary validation.

RATScan does not execute scanned files, load Java classes, or extract archive members. Detection engines and deeper format analyzers remain future work. Unsupported or insufficiently inspected files stay **inconclusive**, never automatically clean. See [docs/REPORT_FORMAT.md](docs/REPORT_FORMAT.md) for the report fields and limitations.

## Roadmap

- [x] Public project repository and safety-first project policy
- [x] Core CLI and hashing
- [x] Safe archive metadata inspection with resource limits
- [x] Java JAR manifest and bounded class inventory
- [x] Standalone Java class-file header metadata inspection
- [x] Windows PE header, section, and import metadata inspection
- [ ] YARA rule integration
- [ ] ClamAV integration
- [x] Structured JSON reports\n- [ ] HTML reports
- [ ] Desktop application

## Archive inspection notes

See [docs/ARCHIVE_SAFETY.md](docs/ARCHIVE_SAFETY.md) for current ZIP path checks, resource limits, regression coverage, and known parser-level limitations.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). Contributions to detection rules should include benign test cases and explain the evidence behind each rule.

## License

Apache-2.0. See [LICENSE](LICENSE).
