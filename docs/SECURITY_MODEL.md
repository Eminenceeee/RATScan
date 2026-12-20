# RATScan security model

RATScan is a local, static triage utility for files commonly shared in Minecraft
communities. Its core safety rule is that scanned content is data only: the
scanner does not execute, import, launch, or extract scanned files.

## Trust boundaries

- Input paths and archive metadata are untrusted.
- ZIP member names are normalized before path checks and collision checks.
- ZIP inspection reads central-directory metadata only; it does not decompress
  members.
- File hashes are streamed from one open handle. A scan is rejected if the
  file's size or timestamps change during hashing.
- Direct file scans and directory scans reject or skip symbolic links.
- Directory scans have a hard upper bound of 1,000 regular files and may use a
  lower per-run limit.
- Report output is written to a temporary file and atomically replaced. A
  symbolic-link destination or an output path that aliases a scanned input is
  rejected.

## Verdict policy

- `INCONCLUSIVE` means the current static checks did not establish a suspicious
  condition. It does not mean the file is safe.
- `SUSPICIOUS` means one or more configured metadata indicators were found.
- RATScan does not currently produce a `SAFE` verdict.

## Known limitations

RATScan does not perform behavioral analysis, inspect Java bytecode, decompress
archive members, or provide a comprehensive malware-signature database. ZIP
central-directory parsing itself occurs before member-count limits can be
applied. Compression-ratio and path checks are triage heuristics, not proof of
malicious intent.

Do not use RATScan as a replacement for endpoint protection, sandboxing, or
careful handling of untrusted files. Review findings before taking action.
