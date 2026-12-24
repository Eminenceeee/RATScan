# RATScan JSON report format

RATScan emits one JSON object when scanning a single file and a JSON array of those objects when scanning a directory. The report is intended for human review and simple automation; it is not a certification that a file is safe.

## Top-level fields

| Field | Type | Meaning |
| --- | --- | --- |
| `report_version` | string | Version of the JSON report contract; currently `1.0`. |
| `path` | string | Resolved path of the scanned file. |
| `name` | string | Basename of the scanned file. |
| `size_bytes` | integer | File size reported by the filesystem. |
| `sha256` | string | SHA-256 digest of the file bytes, calculated incrementally in chunks from one open file handle. The scan fails if size or timestamps change during hashing. |
| `format` | string | Best-effort format identification. Extension-only results are explicitly marked unverified. |
| `verdict` | string | `INCONCLUSIVE` by default; `SUSPICIOUS` when a configured indicator is found. |
| `findings` | array | Structured indicators with an ID, severity, description, and evidence. |
| `notes` | array | Scope and interpretation caveats. |
| `archive` | object | Present when a ZIP/JAR signature is identified. Contains central-directory metadata checks. |
| `pe` | object | Present when a Windows PE/DOS signature is identified. Contains bounded PE header, section, data-directory, and import metadata. |

## Verdict interpretation

- `INCONCLUSIVE`: current checks did not establish a suspicious condition. This is not a clean bill of health.
- `SUSPICIOUS`: at least one configured indicator was found and should be reviewed.

The current implementation does not produce a `SAFE` verdict. It does not run files, load classes, decompress arbitrary members to disk, or perform behavioral analysis.

## Finding structure

Each finding includes:

- `id`: stable machine-readable identifier.
- `severity`: an initial triage level, not a probability.
- `description`: a human-readable explanation.
- `evidence`: the observed values that triggered the finding.

Consumers should tolerate additional fields in future report versions and should not treat an unknown finding ID as proof of safety.

## Archive object

The archive object reports whether a ZIP structure was recognized, the number of central-directory entries, suspicious and colliding member paths, symbolic-link entries, encrypted members, members with extreme declared compression ratios, whether configured metadata limits were exceeded, and any parser/limit warnings. Encrypted members are reported as an inspection limitation rather than automatically classified as malicious. High compression ratios are heuristic indicators and do not prove malicious intent.

RATScan does not extract archive members. Declared uncompressed sizes and paths are metadata supplied by the archive and must be treated as untrusted.

## JAR manifest metadata

When a ZIP archive contains `META-INF/MANIFEST.MF`, RATScan performs a bounded read of that manifest (maximum 64 KiB) and reports its main-section attributes under `archive.jar.manifest_attributes`. Continuation lines are unfolded according to the manifest format. This metadata is informational: a `Main-Class`, `Class-Path`, or multi-release declaration is not itself treated as malicious and does not change the verdict. Oversized or encrypted manifests are not read and produce a warning. No JAR classes are loaded or executed.

JAR class inventory is derived only from central-directory filenames. RATScan reports the total number of `.class` entries and at most 50 example paths; it does not read, parse, load, or execute class bytes. The inventory is informational and does not change the verdict.

## Java class-file metadata

Standalone Java `.class` files receive a bounded (1 MiB) partial structural inspection. RATScan reports the class-file version, access flags, declared class and superclass names, interface count, and field count when the available bytes contain the required constant-pool entries and class declaration. This is not full class-file validation: RATScan does not parse field or method bodies, enumerate methods, validate attributes, verify bytecode with a JVM, or execute code. A successful metadata parse must not be interpreted as proof that the complete class file is valid or safe. Malformed and truncated structures remain inconclusive.

## Windows PE metadata

Recognized Windows PE/DOS executables receive a bounded read of at most 1 MiB plus one byte to detect when the inspection buffer limit is exceeded. When the DOS header, PE signature, COFF header, optional header, and bounded section table are present, RATScan reports:

- `machine` and `machine_name`: the COFF machine value and a recognized architecture label when available.
- `timestamp`, `characteristics`, `optional_header_magic`, `pe32_plus`, and `subsystem`: selected COFF and optional-header values.
- `section_count`, `section_names`, and `sections`: bounded section metadata, including virtual/raw sizes and offsets plus selected characteristic flags.
- `data_directories`: non-empty data-directory entries with their names, addresses, sizes, and address type. The security directory uses a file offset; other listed directories use RVAs.
- `imports`: imported DLL names and up to 256 imported symbols per DLL. A symbol is represented by either a `name` or an `ordinal`.

The parser caps the section count at 96, import descriptors at 128, and symbols per DLL at 256. RVA lookups are resolved only through the parsed section table and must fit within the bounded input buffer. Invalid or truncated import names, descriptors, and lookup tables are reported in `pe.warnings`. A descriptor range without a null terminator, a directory size that is not a multiple of the 20-byte descriptor size, or a declared data-directory count that does not fit in the optional header also produces a warning. Incomplete imports must not be interpreted as an empty import table. The parser does not map, load, or execute the image.

This is metadata inspection only, not complete PE validation or a malware verdict. A structurally readable import table is not evidence that an executable is safe.
