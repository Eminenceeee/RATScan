# RATScan CLI

RATScan's command-line interface performs a local static inspection and prints a JSON report.

## Commands

```bash
ratscan --version
ratscan scan path/to/file.jar
ratscan scan path/to/file.jar --output report.json
ratscan scan path/to/file.jar --fail-on-suspicious
ratscan scan path/to/mods --recursive --output report.json
ratscan scan path/to/mods --recursive --exclude '*.jar' --exclude 'cache/*'
ratscan scan path/to/mods --recursive --max-files 250
ratscan scan path/to/mods --recursive --output report.json --quiet
ratscan scan path/to/mods --recursive --fail-on-inconclusive
```

- `--version` prints the installed package version.
- `scan FILE` prints one report to standard output. Passing a directory scans its immediate regular files and emits a JSON array.
- `--recursive` includes nested directories and requires the scan target to be a directory. Symbolic links are not followed, and a directory scan is limited to 1,000 regular files.
- `--exclude GLOB` skips matching relative paths or basenames during directory scans. Patterns use case-sensitive shell-style glob matching; for example, `cache/*` matches files directly inside a `cache` directory, while `*.bak` skips matching basenames at any scanned depth. Repeat the option to add multiple patterns. Exclusions are applied before the file-count limit, so excluded files do not consume the scan allowance.
- `--max-files N` lowers the directory scan limit for a particular run; values must be between 1 and 1,000.
- `--quiet` suppresses standard output after a report file is successfully written; it requires `--output`.
- `--output PATH` atomically writes the same JSON report to a file. The parent directory must already exist; symbolic-link destinations and paths that would overwrite a scanned input are rejected.
- `--fail-on-suspicious` changes the exit status to `1` when any report verdict is `SUSPICIOUS`.
- `--fail-on-inconclusive` changes the exit status to `1` when any report is `INCONCLUSIVE` or a directory scan finds no files.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Scan completed, or version information was printed. |
| `1` | Scan completed and `--fail-on-suspicious` found a `SUSPICIOUS` result, or `--fail-on-inconclusive` found an inconclusive result or an empty directory. |
| `2` | Input validation, scan, or report-output error. |

An `INCONCLUSIVE` result is not proof that a file is safe. RATScan is an early-development static inspection tool, not a replacement for antivirus or sandboxing.

## Automation

Use `--fail-on-suspicious` when a script should stop on a detected suspicious indicator. Always preserve the JSON report as an artifact for review, and do not automatically delete or quarantine files based only on the current early-development verdict.
