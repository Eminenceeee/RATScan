# Detection Engine

RATScan combines format analyzers that emit **signals** with declarative JSON **rules** that correlate those signals into evidence-backed findings. Analyzers never decide a verdict; rules and `verdict.py` do.

## Signal store

`AnalysisContext.add_signal(key, value, entry=..., source=..., detail=..., class_name=..., method=...)` adds a signal to a bounded, deduplicated `SignalStore` (default 20,000 signals; duplicates share the same key, value, entry, class and method). Signals carry:

- `key`: namespaced identifier such as `java.network` or `pe.import`.
- `value`: short observation, such as `java/net/URL.openConnection` or a redacted URL.
- `entry`: archive label or file name (for example `mod.jar!com/example/Stealer.class`).
- `class_name`, `method`: Java location when available (method labels include the descriptor, for example `collect()V`).
- `source` and `detail`: which analyzer produced it and a short explanation.

### Signal families

| Prefix | Produced by | Examples |
| --- | --- | --- |
| `archive.*` | `archive.py` | `path_traversal`, `symlink`, `encrypted`, `duplicate_entry`, `malformed`, `malformed_entry`, `resource_limit`, `compression_ratio`, `too_many_entries`, `nesting_limit`, `unsupported_compression`, `nested_archive` |
| `mc.meta.*` | `java/metadata.py` | `malformed`, `missing_field`, `main_class_missing`, `entrypoint_missing`, `mixin_missing`, `java_agent`, `suspicious_text`, `multiple_platforms`, `missing` |
| `url.*` | `textscan.py` | `remote`, `discord_webhook`, `telegram_bot`, `paste_service`, `shortener`, `onion`, `raw_ip`, `known_bad` |
| `string.*` | `textscan.py` | credential paths and markers (`mc_session`, `ms_auth`, `discord_token`, `discord_token_format`, `browser_credentials`, `crypto_wallet`, `lsass`), `encoded_command`, `encoded_executable`, `persistence`, `defense_evasion`, `malware_terms`, and others |
| `java.*` | `java/analyzer.py` | `network`, `exec_process`, `file_read`, `file_write`, `file_enum`, `clipboard`, `class_loading`, `reflection`, `native_load`, `native_method`, `dynamic_code`, `decode_blob`, `jndi`, `unsafe`, `static_init`, `keylogger`, `screen_capture`, and `java.call.<category>` |
| `pe.*` | `pe.py` | `pe.import`, `pe.api.<category>` (for example `pe.api.injection`, `pe.api.credential`, `pe.api.dynamic_resolve`, `pe.api.download`, `pe.api.persistence`, `pe.api.keylog`), `pe.high_entropy_section`, `pe.wx_section`, `pe.embedded_executable`, `pe.overlay`, `pe.manifest_admin`, `pe.malformed` |
| `script.*` | `scripts.py` | `encoded_command`, `decode_blob`, `eval_exec`, `download`, `download_pipe_execute`, `exec_process`, `dynamic_code`, `hidden_execution`, `persistence`, `reverse_shell`, `file_read`, `file_write`, `file_enum`, `network`, `clipboard`, `input_capture`, `screen_capture`, `native_call`, `registry_write`, `parse_error`, `account_change`, `defense_evasion`, `obfuscation` |
| `file.*` | `engine.py` | `known_bad_hash` (local intel hash match) |

## Rule format

Rules are JSON objects stored as arrays in `ratscan/builtin/rules/*.json` or in update packs under `rules/<name>.json`. The example below is abridged: the real `RATSCAN-JAVA-001` also accepts other sensitive-data and capability signals in its `any` condition and lists extra evidence keys.

```json
{
  "id": "RATSCAN-JAVA-001",
  "name": "Discord webhook exfiltration in Java class",
  "category": "exfiltration",
  "description": "Human-readable explanation shown to the user.",
  "severity": "HIGH",
  "confidence": "MEDIUM",
  "conditions": {
    "all": [
      {"together": ["url.discord_webhook", "java.network"], "scope": "class"},
      {"any": [{"signal": "string.mc_session"}, {"signal": "java.file_read"}]}
    ]
  },
  "evidence_required": ["url.discord_webhook", "java.network", "string.mc_session"],
  "remediation": "What the user should do next.",
  "tags": ["java", "exfiltration"],
  "max_evidence": 6,
  "tests": [
    {"name": "webhook and network in class", "expect": true, "signals": ["url.discord_webhook", "java.network", "string.mc_session"]},
    {"name": "network only", "expect": false, "signals": ["java.network"]}
  ]
}
```

### Required fields

| Field | Validation |
| --- | --- |
| `id` | `^[A-Z0-9][A-Z0-9_-]{2,63}$`, unique across loaded rules |
| `name`, `category`, `description`, `remediation` | Non-empty strings |
| `severity` | `INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |
| `confidence` | `LOW`, `MEDIUM`, `HIGH` |
| `conditions` | Non-empty condition object (see below) |
| `evidence_required` | Non-empty list of signal keys used as evidence |
| `tests` | Non-empty list of `{name, expect (bool), signals}` self-tests |
| `tags` (optional) | List of strings |
| `max_evidence` (optional) | Integer 1–20, default 6 |

Rule loading (`load_rules`) reads the built-in pack, then `data_dir()/rules` (installed update pack), then extra directories. A rule with the same ID in a later source overrides the earlier one. Invalid files become load warnings, not crashes.

### Condition language

| Form | Meaning |
| --- | --- |
| `{"signal": "key"}` | At least one signal with that key. Optional `"value_matches": "<regex>"` filters values (case-insensitive search); optional `"min_count": n` requires at least n matching signals. |
| `{"all": [cond, ...]}` | Every sub-condition matches. Returns the combined matching signals. |
| `{"any": [cond, ...]}` | First matching sub-condition. |
| `{"none": [cond, ...]}` | Matches when no sub-condition matches (returns an empty signal list). |
| `{"at_least": {"count": n, "of": [cond, ...]}}` | At least n sub-conditions match. |
| `{"together": ["key.a", "key.b"], "scope": "method"}` | Every listed key has at least one signal in the same scope group: `method` (entry + class + method), `class` (entry + class), `entry` (archive label), or `file` (default). |

A rule produces a finding only when it matches **and** at least one evidence signal exists. Evidence is collected from `evidence_required` keys plus the signals returned by the condition, deduplicated, capped at `max_evidence`, and ordered so the first signal supplies `location`, `class` and `method`.

Evidence items contain a short, cleaned observation (`summary`), a location (`label` or `label!member | class | method`), a detail string and a `kind`. Secrets in URLs (Discord webhook tokens, Telegram bot tokens) are redacted before they enter the signal store.

### Self-tests

`run_rule_tests` builds a fresh `SignalStore` for each test from its `signals` list (plain keys or objects with `key`, `value`, `entry`, `class`, `method`), evaluates the rule and compares with `expect`. `ratscan rules validate` and signature-pack installation both run all tests. The built-in suite also checks that each built-in rule has at least one positive and one negative test.

## Built-in rule pack (`2026.12.1`, 70 rules)

| File | Count | Rules |
| --- | --- | --- |
| `archive.json` | 6 | `ARCHIVE_PATH_TRAVERSAL` (HIGH), `ARCHIVE_RESOURCE_LIMIT` (MEDIUM), `ARCHIVE_SYMLINK` (MEDIUM), `ARCHIVE_DUPLICATE_ENTRY` (LOW), `ARCHIVE_MALFORMED` (LOW), `ARCHIVE_ENCRYPTED` (INFO) |
| `minecraft.json` | 4 | `MC_META_CLASS_MISSING` (LOW), `MC_META_JAVA_AGENT` (LOW), `MC_META_MALFORMED` (LOW), `MC_META_SUSPICIOUS_TEXT` (MEDIUM) |
| `generic.json` | 12 | `RATSCAN-GEN-001` Discord webhook (LOW), `-002` credential data with exfiltration channel (CRITICAL), `-003` Telegram bot (LOW), `-004` Tor (MEDIUM), `-005` paste/file-sharing (LOW), `-006` raw IP URL (LOW), `-007` private key (MEDIUM), `-008` self-identifying malware terms (INFO), `-009` encoded executable/archive payload (MEDIUM), `-010` URL shortener (INFO); `RATSCAN-INTEL-001` known-bad URL/domain/IP (HIGH), `RATSCAN-INTEL-002` known-bad hash (CRITICAL) |
| `java.json` | 20 | `RATSCAN-JAVA-001`…`020`: webhook exfiltration, session token exfiltration, session token + capabilities, Discord token theft, browser credential theft, wallet theft, clipboard + exfiltration, OS command execution, command execution + network/dynamic loading, download-and-execute dropper, autostart persistence, reflection/dynamic loading, heavy obfuscation, sensitive static initializer, dynamic class definition from decoded data, native library load from decoded data, console command dispatch, JNDI lookup + dynamic loading, unsafe memory access, classes without metadata |
| `pe.json` | 13 | `RATSCAN-PE-001`…`013`: injection chain, credential access APIs, download-and-execute, registry autostart, keylogging APIs, dynamic resolution + executable memory, high-entropy/WX section, anti-analysis + sensitive capability, process creation with command interpreter, embedded PE, credential-dumping tooling, clipboard/screen capture + network, malformed PE |
| `script.json` | 15 | `RATSCAN-SCRIPT-001`…`015`: encoded command, decoded/evaluated execution, download-and-run, obfuscated loader chain, reverse shell, credential/token theft, script persistence, hidden execution flags, obfuscated script, input capture + exfiltration, security-tool tampering, account changes, native code execution, dynamic evaluation, remote content piped to interpreter |

Rule details (conditions, evidence, remediation) are in the JSON files under `ratscan/builtin/rules/`.

## Threat intelligence

`intel.py` stores known-bad domains (with subdomain matching), IP addresses and SHA-256 hashes with notes and source records. The built-in store is **empty**: RATScan does not ship a malware database and does not claim to have one. Local intel can be supplied by:

- `data_dir()/intel.json` (installed by a verified update pack), or
- `[updates] intel_source = "path/to/intel.json"`, or
- a pack file `intel.json`.

Schema:

```json
{
  "version": "2027.1",
  "sources": ["Example feed https://example.org/feed (retrieved 2027-01-01)"],
  "domains": {"known-bad.example": "feed note"},
  "ips": {"203.0.113.10": "feed note"},
  "hashes": {"<64 lowercase hex>": "feed note"}
}
```

Invalid intel files are ignored on load and rejected by the updater. Each match creates `url.known_bad` or `file.known_bad_hash`, leading to `RATSCAN-INTEL-001` or `RATSCAN-INTEL-002`, with the note in evidence.

## Verified rule updates

`ratscan rules update --from <SOURCE> [--sha256 <manifest sha256>]`

- `<SOURCE>` is a local pack directory or an HTTPS URL. URL updates require `--sha256` of `manifest.json`; the manifest is authenticated before its file list is trusted.
- `manifest.json` must list `files` with `path` and `sha256` for each file. Allowed paths: `rules/<name>.json` and `intel.json`. Traversal and other paths are rejected.
- Each file's SHA-256 must match; rule files must pass schema validation, have unique IDs in the pack and pass all rule self-tests; `intel.json` must match the intel schema.
- `rules_version` (or `pack_version`) is required.
- Files are staged in a temporary directory inside `data_dir()`, then replace `data_dir()/rules` (and `intel.json` if present) and write `installed_manifest.json` with source, manifest hash, install time and per-file hashes. Failures leave the current pack untouched.
- No rule pack content is executed. No update is downloaded automatically.

## Optional engines

- **YARA**: requires `pip install "ratscan[yara]"`, `integrations.yara_enabled = true` and `integrations.yara_rules_dir` pointing at a directory with `.yar`/`.yara` files (up to 512 rule files). Matches become findings with `source: "yara"`, confidence `MEDIUM`, severity from rule metadata (`severity`, default `MEDIUM`) and evidence with the rule name. Input is capped at 64 MiB. The cache key covers the YARA library version and rule file contents, including files included from inside the rules directory; if these cannot be fingerprinted reliably, cache reuse is disabled.
- **ClamAV**: requires a local `clamscan` on `PATH` or `integrations.clamav_path`. Runs with `--no-summary --stdout [--database=<path>] <file>` (the database option comes from `integrations.clamav_database`) and a cap of `min(120s, remaining scan time)`. A `FOUND` line becomes `CLAMAV-DETECTION` (HIGH, confidence HIGH). Exit code 1 with at least one parsed `FOUND` line = detection; exit code 0 = clean; exit code 1 with no parseable detection, any other exit code, a timeout or an execution error adds a limitation and marks coverage incomplete. The executable identity and signature database files are fingerprinted for cache invalidation; when no reliable fingerprint is available, cache reuse is disabled.

For both engines, an enabled engine that is available and attempted but fails (YARA compile/match/read error, missing configured rules directory or rule files, oversized input, ClamAV timeout/error/unparseable exit 1) marks coverage incomplete, so a clean result cannot be `CLEAN`. An engine that is simply disabled, not installed, or not configured (empty YARA rules directory) is reported as not used without lowering coverage.

Every scan result includes `engines`: a list with `name`, `available`, `enabled`, `used`, `detail` and `findings` count. An engine is `used: true` only after it actually executed. Optional engines are skipped for archive members (`allow_clamav=False`).

## Adding a rule

1. Add the rule to the appropriate JSON file in `ratscan/builtin/rules/` or create a new pack file listed in `ratscan/builtin/manifest.json`.
2. Run tests with at least one positive and one negative case.
3. Run `ratscan rules validate` and `pytest tests/test_rules.py`.
4. Document false-positive considerations in the rule description.
5. Keep single-keyword or obfuscation-only rules at low severity. Reserve `CRITICAL` for confirmed, high-confidence combinations.
