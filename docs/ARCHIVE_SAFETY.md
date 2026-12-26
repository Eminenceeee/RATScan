# Archive inspection safety

RATScan inspects ZIP/JAR central-directory metadata only. It does not extract,
launch, load, or execute archive members.

## Checks currently performed

- Member count is compared with `MAX_ARCHIVE_ENTRIES`.
- Declared uncompressed member sizes are compared with
  `MAX_MEMBER_UNCOMPRESSED`.
- The sum of inspected members' declared uncompressed sizes is compared with
  `MAX_TOTAL_UNCOMPRESSED`.
- Absolute member paths, Windows drive-prefixed paths, alternate data stream
  syntax, reserved Windows device names (including names with spaces before extensions, `CONIN# Archive inspection safety

RATScan inspects ZIP/JAR central-directory metadata only. It does not extract,
launch, load, or execute archive members.

## Checks currently performed

- Member count is compared with `MAX_ARCHIVE_ENTRIES`.
- Declared uncompressed member sizes are compared with
  `MAX_MEMBER_UNCOMPRESSED`.
- The sum of inspected members' declared uncompressed sizes is compared with
  `MAX_TOTAL_UNCOMPRESSED`.
- Absolute member paths, Windows drive-prefixed paths, alternate data stream
  syntax, , `CONOUT# Archive inspection safety

RATScan inspects ZIP/JAR central-directory metadata only. It does not extract,
launch, load, or execute archive members.

## Checks currently performed

- Member count is compared with `MAX_ARCHIVE_ENTRIES`.
- Declared uncompressed member sizes are compared with
  `MAX_MEMBER_UNCOMPRESSED`.
- The sum of inspected members' declared uncompressed sizes is compared with
  `MAX_TOTAL_UNCOMPRESSED`.
- Absolute member paths, Windows drive-prefixed paths, alternate data stream
  syntax, , and superscript-digit `COM`/`LPT` variants), trailing dots/spaces, and
  parent-directory components are reported as suspicious.
- Backslashes are normalized to forward slashes before path checks, so
  Windows-style traversal and UNC-like paths are not silently treated as
  ordinary relative paths.
- Duplicate member paths are compared after separator normalization and
  Windows-style case/trailing-dot normalization, then reported as a
  medium-severity suspicious indicator because extractors may resolve
  colliding names differently.
- Unix symbolic-link entries are identified from ZIP external attributes and
  reported because extractors may follow or materialize links differently.
- Encrypted members are listed with a warning. Their contents cannot be
  inspected without a password, so the overall verdict remains inconclusive
  unless another suspicious indicator is present.
- Members of at least 10 MiB with a declared compression ratio of 1,000:1 or
  greater are reported as a medium-severity heuristic. This is an indicator,
  not proof of a decompression attack.

## Important limitations

These checks are static metadata checks, not proof that an archive is
malicious or safe. ZIP metadata can be malformed or deliberately misleading.
RATScan currently does not decompress members, inspect bytecode, scan for
known malware signatures, or analyze runtime behavior. A file with no findings
must remain **INCONCLUSIVE**.

The entry-count limit bounds the number of members RATScan iterates after the
central directory has been read. It does not eliminate the cost of parsing a
hostile central directory. Do not use RATScan as a substitute for sandboxing,
endpoint protection, or cautious handling of untrusted files.

## Regression tests

The scanner tests include parent-directory traversal, Windows-style traversal,
absolute POSIX paths, drive-prefixed paths, UNC-like paths, Windows alternate data stream paths, reserved Windows device names, trailing
-dot/space names, malformed archives,
entry-count limits, per-member size limits, aggregate size limits, duplicate
member paths, symbolic-link entries, encrypted-member limitations, missing
inputs, directory inputs, and
CLI report-write failures. CI runs these tests
and Ruff on Python 3.11, 3.12, and 3.13.

When adding archive checks:

1. Never extract members as part of static inspection.
2. Add a regression test for each newly recognized path or metadata pattern.
3. Keep the verdict conservative: suspicious indicators may produce `SUSPICIOUS`;
   absence of indicators is not a clean bill of health.
4. Document resource limits and any remaining parser-level limitations.
