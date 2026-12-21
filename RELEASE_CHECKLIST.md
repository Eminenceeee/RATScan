# RATScan release checklist

RATScan is an early-stage static inspection tool. A release must not describe it
as a complete antivirus product or claim that a file is safe.

## Before publishing a release

- [ ] Run the full test suite on Python 3.11, 3.12 and 3.13.
- [ ] Run Ruff and resolve every reported issue.
- [ ] Build and install the package from a clean environment.
- [ ] Verify the installed `ratscan --version` and CLI help output.
- [ ] Test single-file and directory scans, including empty directories.
- [ ] Test malformed, encrypted, oversized and adversarial ZIP/JAR metadata.
- [ ] Confirm archive members are never extracted, loaded or executed.
- [ ] Confirm symlink inputs and report-output aliases are rejected.
- [ ] Review JSON output and exit codes against `docs/REPORT_FORMAT.md` and
  `docs/CLI.md`.
- [ ] Review dependency and license changes.
- [ ] Verify the README and security documentation describe current behavior,
  limitations and supported Python versions.
- [ ] Tag the exact commit that passed the release checks.

## Required product limitations

The current scanner performs file metadata, hashing, format identification and
ZIP central-directory checks. It does not currently provide comprehensive
malware signatures, YARA scanning, bytecode analysis, behavioral analysis or
sandboxing. A report with no findings is **INCONCLUSIVE**, not SAFE.

Do not publish claims that RATScan detects all RATs, proves a mod is clean, or
replaces endpoint protection. Do not automatically delete or quarantine files
based only on its current verdict.

## Release evidence

For each release, record the exact commit SHA, CI run URL, supported Python
versions tested, package artifact hashes and any known limitations. If any
required check is unavailable or fails, do not mark the release as verified.
