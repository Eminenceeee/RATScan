# Contributing to RATScan

Thanks for helping improve RATScan. Contributions of rules, analyzers, tests, documentation and bug fixes are welcome.

## Ground rules

- Never add malware samples, credentials, tokens, private scan reports or personal data to the repository. Use synthetic fixtures built in test code.
- Never make the scanner execute scanned files, import scanned modules, load scanned native libraries or extract archives to arbitrary paths.
- Keep scanning local by default. Network access is allowed only for explicit, user-initiated rule updates over HTTPS with integrity checks.
- Explain every finding with reproducible evidence and remediation guidance.
- Do not claim that a file is safe because no rule matched. Clean verdicts are only valid when coverage is complete.
- Keep the runtime dependency set empty unless a strong reason exists. Optional integrations must remain optional.

## Development setup

Requires Python 3.11 or newer.

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
python -m pip install -e ".[dev]"
pytest
ruff check .
ruff format --check .
python benchmarks/benchmark.py --iterations 5
```

## Pull requests

Include a short description, the tests you added, any new rule IDs and the signals they use, and any performance, privacy or false-positive notes. Keep commits focused. Update the documentation when behaviour changes.

Before opening a pull request:

1. Run the full test suite and make sure it passes.
2. Run `ruff check .` and `ruff format --check .`.
3. Add or update tests for the changed behaviour.
4. Confirm no real malware, secrets or personal scan data is included.

## Adding detection rules

Built-in rules live in `ratscan/builtin/rules/*.json` as JSON arrays. Each rule must have a unique ID, name, category, description, severity, confidence, declarative conditions, required evidence keys, remediation text and self-tests with at least one positive and one negative case.

Rules are documented in [docs/DETECTION_ENGINE.md](docs/DETECTION_ENGINE.md). After editing:

```bash
ratscan rules validate
pytest tests/test_rules.py
```

Rules that match only strings or only obfuscation must stay at low severity. Prefer correlations (`together` scopes or `all`/`at_least` conditions) that reflect capability, not a single keyword.

## Code style

- Python 3.11+ syntax, type hints on public functions, standard library only in `ratscan/`.
- Ruff configuration is in `pyproject.toml` (line length 100, rules `E,F,W,I,UP,B`).
- Keep modules small and focused. Use `AnalysisContext` signals, add limitations when analysis is incomplete and never raise out of a scanner for malformed input.

## Reporting security issues

Follow [SECURITY.md](SECURITY.md). Do not publish exploit details in a public issue.
