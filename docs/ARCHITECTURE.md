# Architecture

RATScan is built in small, reviewable layers with a conservative static-analysis boundary.

## Current pipeline

1. Expand the supplied path and validate that the target exists and is a regular file.
2. Read a small header to identify common file formats using magic bytes where supported.
3. Calculate SHA-256 incrementally in bounded chunks.
4. For ZIP/JAR containers, inspect central-directory metadata without extracting members, including bounded manifest metadata and a capped class-path inventory.
5. For standalone Java class files, parse bounded constant-pool and class-declaration metadata without loading or executing bytecode.
6. Check archive member paths for absolute paths, Windows drive prefixes, and parent-directory components after normalizing backslashes.
7. Enforce configured entry-count and declared uncompressed-size limits.
8. Emit a JSON report with an intentionally conservative `INCONCLUSIVE` verdict unless a concrete suspicious condition is found.

## Planned analyzers

- `java/`: deeper bytecode metadata and suspicious capability indicators; current support includes bounded JAR manifest/class inventory and standalone class headers.
- `windows/`: PE headers, imports, sections, and entropy metadata.
- `rules/`: versioned YARA rules with benign and suspicious test fixtures.
- `integrations/`: optional ClamAV and other established scanners.

## Trust boundaries

Every scanned file, archive member name, metadata field, and rule pack is untrusted input. Parsers must have explicit resource limits. Do not load classes, import scanned scripts, launch binaries, or extract archives to arbitrary paths during static scanning.

ZIP central-directory parsing itself still has a cost before the entry-count cap can be applied. Declared sizes are attacker-controlled metadata and are not proof of actual decompressed size. The current implementation does not decompress archive members, inspect bytecode, or establish that a file is safe.

## Testing and compatibility

The test suite covers supported magic-byte signatures, unsafe archive paths (including Windows-style paths), malformed archives, missing and non-file inputs, and CLI report output failures. CI runs the test and lint suite on supported Python versions.

Every parser change should include a regression fixture that is generated in a temporary test directory. Never commit live malware samples, credentials, or private scan reports.
