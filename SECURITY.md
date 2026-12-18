# Security Policy

RATScan is a security tool that processes untrusted files. We take vulnerabilities in RATScan itself seriously.

## Supported versions

| Version | Supported |
| --- | --- |
| 1.0.x | Yes |
| < 1.0 | No |

## Reporting a vulnerability

Please do not report vulnerabilities by publishing exploit details in a public issue.

Use GitHub's private vulnerability reporting feature on the [RATScan repository](https://github.com/Eminenceeee/RATScan/security/advisories/new) if it is enabled. If it is not available, contact the repository owner through GitHub and ask for a private channel.

Include affected versions, impact, a safe reproduction (ideally a synthetic file or minimal script) and any suggested fix. Do not attach live malware samples, credentials, tokens or personal data to public issues or advisories.

## Scope

In scope:

- Execution of scanned files, imported scanned modules or loaded scanned native libraries.
- Archive handling: path traversal, extraction to disk, decompression bombs, symlink abuse, memory/CPU exhaustion.
- Parser crashes or hangs on malformed archives, Java class files, PE files, metadata, scripts or rules.
- Report injection (for example HTML/JS injection in HTML reports) or leakage of secrets such as webhook tokens.
- Unsafe subprocess use in optional engine integrations.
- Rule update integrity bypass, path traversal in signature packs, or automatic execution of downloaded content.
- SQLite history injection or unintended storage of file contents.

Out of scope for this project:

- Findings, false positives or false negatives in detection quality (please report as normal issues with synthetic reproductions).
- Risks from running RATScan's optional external engines (ClamAV, YARA) themselves.

## Security model and protections

- **No execution**: scanned files are only read as bytes. Python sources are parsed with `ast`, never imported. Java classes are parsed without a JVM. Packed or native code is never loaded.
- **No extraction**: archive members are streamed in memory under limits; nothing is written to disk from scanned archives.
- **Bounded analysis**: limits on file size, archive entries, member size, cumulative uncompressed bytes, compression ratio, nesting depth, per-entry analysis size, class count/size, string/scan buffers and per-file time. Limits have hard ceilings in `ratscan/config.py`.
- **Archive safety**: a bounded EOCD/Zip64 preflight mirrors `zipfile`'s own EOCD/Zip64 selection rules and checks declared entry counts, central-directory size and offsets before `zipfile` can materialise the central directory; nested archives use the same preflight. Member names are checked for parent traversal, absolute paths, drive paths, UNC paths and control characters; symbolic links and encrypted members are skipped and reported. Entropy sampling, import parsing and member/class/string counts are capped.
- **Secret redaction**: Discord webhook tokens and Telegram bot tokens are shortened to `[redacted]` in evidence and reports.
- **Reports**: HTML output escapes all untrusted values.
- **Rule updates**: explicit only, SHA-256 verified, schema-validated, self-tested and staged atomically. URL updates require the manifest SHA-256 and HTTPS. Redirects are handled manually: HTTP downgrades, credentials, control characters, loops, too many hops and non-public destinations (localhost, private, loopback, link-local, CGNAT, multicast, reserved, unspecified and IPv4-mapped private IPv6) are refused. Hostnames are resolved once, all resolved addresses must be public, and the TLS connection is pinned to the validated IP address while certificate and hostname verification still use the original hostname (DNS-rebinding defence); the connected peer is checked again. The 45 s overall deadline is enforced during response reads as well as between hops. Pack paths are restricted to `rules/<name>.json` and `intel.json` with traversal, reserved-name, duplicate, symlink-escape and total-size checks.
- **Optional engines**: ClamAV runs with a fixed argv, `shell=False`, timeout, stdin closed, an input size limit and an optional configured `--database=<path>`. YARA rules are capped at 512 files including `include`d files inside the rules directory; includes outside the directory disable cache reuse. YARA and ClamAV detections are only reported when the engine actually ran.
- **History**: local SQLite with parameterized queries; stores result JSON and metadata, never file copies. Cached results are invalidated by file hash, scanner version, rules version, analysis configuration fingerprint, the selected rule definitions, loaded threat intelligence and optional-engine inputs (YARA version and rule contents; ClamAV executable identity and signature database file hashes); `ERROR` results are never reused. When an enabled engine's fingerprint cannot be read reliably, cache reuse is disabled.
- **No unexpected network access**: scanning never uses the network. Only an explicit `ratscan rules update` with an HTTPS source performs a request.

## Safe use

- Scan untrusted files in a disposable environment when possible.
- Keep your operating system and security software updated.
- Do not treat an `INCONCLUSIVE` or no-match result as proof of safety.
- Treat scan reports as sensitive: they may contain file paths and short excerpts of suspicious strings. Review reports before sharing.
- Verify rule pack sources. RATScan verifies integrity against the manifest hash you provide; it cannot judge whether the pack author is trustworthy.

## Known limitations

See [docs/LIMITATIONS.md](docs/LIMITATIONS.md). Static analysis cannot detect threats that only appear at runtime, and import/string heuristics can produce false positives.
