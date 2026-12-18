# Limitations

RATScan is a static analysis tool. It reads bytes and metadata; it does not run code. This page lists what it cannot do and where results may be wrong. Do not treat any RATScan verdict as a guarantee.

## General

- **Static analysis only**: code that is decrypted, decoded, generated or downloaded at runtime is invisible. A `CLEAN` result means only that no configured rule matched in the bytes that were inspected.
- **Not an antivirus replacement**: there is no full malware database, no cloud reputation, no behavioural sandbox and no real-time protection. RATScan is a triage and review assistant.
- **Heuristics can be wrong both ways**: import names, strings, URLs and API calls show capability, not intent. Legitimate software (installers, launchers, admin tools, anti-cheat, obfuscated commercial code, mods with auto-update) can trip indicators. Malware can avoid all indicators.
- **Built-in rule pack scope**: 70 curated rules and an empty threat-intelligence store. Rules are a starting set, not a comprehensive detection library.
- **No unpacking**: UPX or other packed executables are reported by entropy/import/string heuristics only. RATScan does not unpack them.
- **No emulation or disassembly**: Java bytecode is scanned instruction-by-instruction for API references and constants; PE files are parsed for headers, imports, exports, resources and strings. There is no control-flow or data-flow analysis.
- **Time and resource limits**: analysis stops at the configured timeout and marks coverage incomplete. Very large files or archives can be partially analyzed, producing `INCONCLUSIVE` or `partial` coverage.
- **Single-machine scope**: history and installed rules are local to the user's profile. Nothing is synced.

## Minecraft / Java

- Metadata parsing supports `fabric.mod.json`, `quilt.mod.json`, `mcmod.info`, `META-INF/mods.toml`, `plugin.yml`, `paper-plugin.yml` and `META-INF/MANIFEST.MF`. Other formats are treated as unknown.
- YAML and TOML metadata are parsed with a built-in subset parser, not full YAML 1.2 or TOML implementations. Exotic anchors, tags or multi-document YAML may be skipped or produce a malformed-metadata finding. TOML uses Python's standard `tomllib` (strict).
- Class-file parsing reads standard attributes and bytecode instructions. Newer or unusual constant-pool entries and unknown attributes are skipped conservatively. Parse failures are recorded and lower coverage.
- No JVM bytecode verification, stack-map validation, deobfuscation or string decryption is performed. Obfuscation assessment is a heuristic and never creates a verdict by itself.
- JAR signature files (`META-INF/*.SF`, `*.RSA`, `*.DSA`, `*.EC`) are detected and listed, but signatures are **not** cryptographically verified and the signer is not trusted.
- Mixin configuration JSON files are checked for presence of declared classes; mixin contents are not fully analyzed.
- Reflection, method handles, `invokedynamic` lambdas and string-concatenation bootstraps are recorded as capabilities, but reflective target resolution is not attempted.
- JNI/native libraries inside mods are hashed/listed, not disassembled. Native library loading from decoded data is flagged at rule level only.
- Nested JARs (such as embedded loader libraries) are inspected as archives up to `max_nesting_depth`; nested Java classes are scanned as class files, but Minecraft metadata inside nested JARs is not merged into the outer mod record.

## Archives

- Only ZIP/JAR containers and GZIP are deeply inspected. 7z, RAR, TAR, XZ, BZ2 and other archive formats are treated as generic files (strings/metadata only).
- Members are streamed in memory; nothing is extracted. Encrypted, symbolic-link, unsupported-compression, oversized or over-ratio members are skipped and reported.
- ZIP metadata comes from the central directory. A bounded preflight checks the EOCD/Zip64 records (with the same selection rules as Python's `zipfile`) before opening the archive, so declared huge central directories are refused; malformed archives and unreadable members become findings/limitations rather than crashes. An archive can lie about its entry count: the preflight caps declared entries and declared central-directory bytes, and `run()` truncates at `max_archive_entries`, so a bounded number of extra records up to the central-directory byte cap may still be parsed by `zipfile`. RATScan does not repair archives.
- Compression-bomb protection relies on declared sizes and a read cap. Heavily crafted archives may still consume CPU until the per-file timeout.

## Windows PE

- Supported: DOS/PE headers, PE32 and PE32+, machine type, timestamps, characteristics, sections and permissions, entropy, imports, delay imports, exports, resources, overlay, embedded PE detection, import hashes, Authenticode certificate-table presence, strings (ASCII and UTF-16LE).
- Files larger than the PE parser cap are only string-scanned and marked accordingly.
- .NET executables: only the CLR header presence is recorded. IL metadata, method bodies, resources and obfuscation are **not** analyzed.
- MSI and other PE-based installers are treated as generic PE files; embedded cabinet or payload extraction is not performed.
- Digital signatures are reported as present/absent only; the signature chain and timestamp are **not** verified.
- Entropy thresholds are heuristic. Compressed resources or legitimate packed installers can look suspicious. Section entropy is computed from a bounded sample (up to 1 MiB per section and 8 MiB total) and a warning is recorded when the sampling budget is reached; very large sections are sampled, not hashed in full.
- No disassembly, ROP detection, shellcode decoding or version-resource parsing beyond generic resource metadata.

## Scripts and text

- **Python**: parsed with `ast` and never imported. Only the `ast.parse` result and string constants/names are inspected; execution order, aliasing and data flow are not analyzed. Files with syntax errors get a parse-error limitation.
- **PowerShell**: regex/heuristic patterns. `-EncodedCommand` and `-enc` Base64/UTF-16LE payloads are decoded and re-scanned up to a size cap; compressed, encrypted or split payloads are not decoded.
- **JavaScript, Batch, Shell, VBScript**: pattern and string based only. No HTML/script inside unknown containers, no deobfuscation beyond simple Base64/hex strings, no AST analysis.
- **Text/unknown files**: bounded URL/keyword/encoded-blob scan. They never receive deep coverage, so a clean text file is reported as `INCONCLUSIVE`.
- Encoded executable detection checks decoded blob headers (for example MZ, ELF, ZIP) for common encodings only.
- Rules use regular expressions; deliberately padded or split strings can evade them.

## Optional engines

- YARA requires the optional `yara-python` package and user-supplied rules. Without rules, YARA is reported unavailable/not configured and is not used. Malformed YARA rules are reported as engine errors; their error text is surfaced, not executed.
- ClamAV requires a local `clamscan` executable with an up-to-date database. It runs on the root file only (not archive members), has a timeout and input-size cap, and uses `integrations.clamav_database` (`--database=<path>`) when configured or auto-discovers common database directories otherwise. Its database files are fingerprinted with full content hashes for cache invalidation; cache reuse is disabled when the database cannot be fingerprinted or when auto-discovery finds zero or multiple candidate database directories (set `clamav_database` for a deterministic fingerprint).
- Engine availability can differ between machines. Results record `available`, `enabled`, `used` and `detail` so consumers can tell whether an engine contributed.

## Rule updates and threat intelligence

- RATScan does not ship a malware database. Without a user-supplied pack or intel file, hash/domain/IP reputation checks match nothing.
- Updates are manual only. There is no automatic schedule, no signature or publisher trust beyond the SHA-256 hashes you provide, and no revocation mechanism.
- HTTPS updates require the manifest SHA-256 to be supplied out of band (`--sha256`). If omitted, the update is refused. Redirects are followed only to HTTPS URLs on public IP addresses; private, loopback, link-local, multicast, reserved and unspecified destinations are blocked, and connections are pinned to the validated DNS answer to reduce DNS-rebinding risk.
- Only `rules/<name>.json` and `intel.json` files are installed. A pack cannot add Python code, YARA rules or executables.
- A malicious rule pack could still create noisy false positives or leak information through matched evidence shown to whoever reads reports. Only install packs you trust.
- Intel matching is exact (domain with subdomain suffix matching, IP literal, SHA-256). It does not resolve DNS, decode punycode or query any service.

## Reports, history and privacy

- Reports contain file paths and short excerpts of suspicious strings. They may be sensitive. Review before sharing.
- Discord webhook and Telegram bot tokens are redacted in URLs. Other secrets present in scanned files (passwords, API keys, private strings) may appear in evidence excerpts if a rule cites them; RATScan does not generally redact arbitrary secrets.
- HTML reports are self-contained and escape untrusted values, but they are generated from untrusted content. Open reports from untrusted files in a current browser with the same care as any document.
- History stores result JSON and metadata in a local SQLite database, never file copies. It is not encrypted and not access-controlled beyond filesystem permissions.
- `--use-cache` can return a stored result without re-reading file contents when the file hash, scanner version, rules version, configuration, rule definitions, loaded threat intelligence and optional-engine inputs all still match (the engine cache key). Optional-engine inputs include the YARA library version and rule file contents, and the ClamAV executable identity and signature database files (content hashes capture updates). If an enabled engine's fingerprint cannot be read reliably, cache reuse is disabled for that scan. Use `--no-history` or clear history if you suspect tampering with the history database or want a fresh read.

## Platform and release status

- Developed and tested on Linux with Python 3.12.3. Windows and macOS code paths and Python 3.11/3.13 are configured in CI but were not executed during the 1.0.0 development cycle; check CI results.
- Not yet published on PyPI. No standalone Windows executable, MSI installer or desktop UI exists yet; those are roadmap items.
- Performance was measured on synthetic fixtures only. Real-world modpacks and large installers have not been benchmarked.
