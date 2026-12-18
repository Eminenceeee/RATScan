# Scoring and Verdicts

RATScan uses an explainable rule-based score. The algorithm is implemented in `ratscan/verdict.py` and tested in `tests/test_models_verdict.py`.

## Per-finding score

1. **Severity weight**: `INFO = 0`, `LOW = 4`, `MEDIUM = 10`, `HIGH = 22`, `CRITICAL = 40`.
2. **Confidence multiplier**: `LOW = 0.5`, `MEDIUM = 0.8`, `HIGH = 1.0`.
3. **Evidence quality bonus**: if a finding's evidence spans at least two distinct non-empty locations, its score is multiplied by `1.1`.
4. `finding.score = round(base, 2)` where `base = severity_weight × confidence_multiplier × evidence_bonus`. `INFO` findings always score `0`.

## Risk score

Let `n` be the number of non-INFO findings and `S` the sum of their per-finding scores.

- **Independence factor** = `1.0` when `n ≤ 1`, otherwise `min(1 + 0.1 × (n − 1), 1.5)`. This rewards corroboration by multiple independent rules. Relationship-based rules already encode correlations; the factor only reflects the number of separate findings.
- **Risk score** = `round(min(100, S × independence_factor))`.

The risk score is an integer from 0 to 100. Per-finding scores are shown separately and do not include the independence factor.

## Verdict

Evaluated in this order:

1. `MALICIOUS` if any non-INFO finding has severity `CRITICAL` and confidence `MEDIUM` or `HIGH`, **or** risk score ≥ 60.
2. `SUSPICIOUS` if any non-INFO finding has severity `MEDIUM` or higher, **or** risk score ≥ 8.
3. `CLEAN` if none of the above applies **and** coverage is `full`.
4. `INCONCLUSIVE` otherwise (coverage is `basic`, `partial` or `none`).
5. `ERROR` is assigned only by the engine when the file cannot be read or an internal failure occurs; it is never produced by scoring.

## Coverage and verdict confidence

Coverage comes from `AnalysisContext` (see [ARCHITECTURE.md](ARCHITECTURE.md#coverage-model)):

- `full`: deep analysis completed without incomplete flags (for example all classes parsed, all archive members within limits, complete script or PE analysis).
- `partial`: deep analysis with incomplete flags, or basic analysis with incomplete flags (skipped members, encrypted/oversized entries, parse failures, truncation, timeout, failed optional engine).
- `basic`: only basic text/string inspection was possible (plain text, unknown formats, metadata-only mods).
- `none`: nothing was analyzed (for example the file exceeded `max_file_size`).

Verdict confidence is derived from coverage:

| Coverage | Confidence |
| --- | --- |
| `full` | `HIGH` |
| `partial` | `MEDIUM` |
| `basic` | `LOW` |
| `none` | `LOW` |

A `MALICIOUS` verdict caused by a confirmed critical finding gets confidence `HIGH` when coverage is `full` or `partial`.

## Worked examples

| Findings | Coverage | Risk score | Verdict |
| --- | --- | --- | --- |
| none | `full` | 0 | `CLEAN` |
| none | `basic` / `partial` | 0 | `INCONCLUSIVE` |
| one `LOW`/`LOW` finding | `full` | 2 | `CLEAN` (a single weak indicator is not enough) |
| one `LOW`/`MEDIUM` finding | `full` | 3 | `CLEAN` (4 × 0.8 = 3.2, below the score threshold) |
| one `LOW`/`LOW` finding | `partial` | 2 | `INCONCLUSIVE` |
| one `LOW`/`MEDIUM` finding | `partial` | 3 | `INCONCLUSIVE` |
| one `MEDIUM`/`LOW` finding | any | 5 | `SUSPICIOUS` (any MEDIUM-or-higher finding is enough) |
| one `MEDIUM`/`HIGH` finding | any | 10 | `SUSPICIOUS` |
| one `HIGH`/`HIGH` finding | any | 22 | `SUSPICIOUS` |
| two `HIGH`/`HIGH` findings | any | round(44 × 1.1) = 48 | `SUSPICIOUS` |
| three `HIGH`/`HIGH` findings | any | round(66 × 1.2) = 79 | `MALICIOUS` |
| one `CRITICAL`/`HIGH` finding | any | 40 | `MALICIOUS` |
| one `CRITICAL`/`LOW` finding | any | 20 | `SUSPICIOUS` |
| two `HIGH`/`HIGH` findings, each with evidence in ≥2 locations | any | round(48.4 × 1.1) = 53 | `SUSPICIOUS` |

A single suspicious string can therefore never produce `MALICIOUS`: the built-in string rules are `LOW` or `MEDIUM` (for example `RATSCAN-GEN-001`, a Discord webhook URL, is `LOW`/`MEDIUM` = 3.2 points) and only correlated findings reach the malicious threshold. Note that any single `MEDIUM`-severity finding, at any confidence, produces `SUSPICIOUS` because of the severity rule, even when its score is below 8.

## Recommended actions

`recommend_actions` adds:

- For `MALICIOUS` and `SUSPICIOUS`: a do-not-run instruction, then the remediation text of findings ordered by severity and score (up to 8 items), then verdict-specific advice (rotate credentials for `MALICIOUS`; treat as untrusted for `SUSPICIOUS`).
- For `INCONCLUSIVE`: "Do not treat this result as safe…".
- For `CLEAN`: a reminder that static analysis is not proof of safety and to rescan after updates.
- For `ERROR`: check file readability and retry.

Actions are de-duplicated, capped at 10 and included in JSON results, HTML reports and verbose CLI output.

## Collection verdict

`overall_verdict` returns the worst verdict present in a collection using the order `CLEAN < INCONCLUSIVE < ERROR < SUSPICIOUS < MALICIOUS`. For example a directory with one `CLEAN` file and one `SUSPICIOUS` file has overall verdict `SUSPICIOUS`. An empty collection is `INCONCLUSIVE`.

## Exit codes

- `0`: no `SUSPICIOUS`/`MALICIOUS` result (for example `CLEAN`, `INCONCLUSIVE`, or empty scan).
- `1`: any `SUSPICIOUS` or `MALICIOUS` result.
- `2`: usage or configuration error, report write failure, or an `ERROR` result when no threat was found.
