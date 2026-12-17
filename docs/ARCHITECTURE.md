# Architecture

RATScan is being built in small, reviewable layers.

## Current pipeline

1. Validate that the target exists and is a regular file.
2. Read a small header to identify common file formats.
3. Calculate SHA-256 in chunks.
4. For ZIP/JAR containers, inspect central-directory metadata only.
5. Emit a JSON report with an intentionally conservative INCONCLUSIVE verdict unless a concrete suspicious condition is found.

## Planned analyzers

- `archive/`: bounded archive inspection and safe member streaming.
- `java/`: JAR manifest, class inventory, bytecode metadata, and suspicious capability indicators.
- `windows/`: PE headers, imports, sections, and entropy metadata.
- `rules/`: versioned YARA rules with test fixtures.
- `integrations/`: optional ClamAV and other established scanners.

## Trust boundaries

Every scanned file, archive member name, metadata field, and rule pack is untrusted input. Parsers must have explicit resource limits. Do not load classes, import scanned scripts, launch binaries, or extract archives to arbitrary paths during static scanning.
