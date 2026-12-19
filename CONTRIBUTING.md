# Contributing to RATScan

Thanks for helping improve RATScan.

## Ground rules

- Never add malware samples, credentials, tokens, private scan reports, or personal data to the repository.
- Do not make the scanner execute files or load untrusted plugins.
- Keep scanning local by default. Network lookups and uploads must be explicit opt-in.
- Explain every detection with reproducible evidence.
- Avoid claiming that a file is safe because no rule matched.
- Keep parsers bounded and avoid extracting untrusted archives.

## Development setup

Requires Python 3.11 or newer.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
python -m pytest
python -m ruff check .
```

## Tests and fixtures

- Generate synthetic files and archives inside the test's temporary directory.
- Do not check real suspicious samples into Git, even if they are password-protected.
- Cover malformed and boundary inputs, not only valid examples.
- Assert both the finding and its evidence where practical.
- Keep the verdict conservative: absence of a finding is not a clean result.
- If a test depends on a platform-specific path behavior, make that dependency explicit.

## Pull requests

Include a concise description, tests, supported file types, known limitations, and any performance or privacy implications. Detection-rule contributions should include benign test fixtures and document false-positive considerations.

CI runs pytest and Ruff against Python 3.11, 3.12, and 3.13. A change is not ready to merge until the relevant checks pass.
