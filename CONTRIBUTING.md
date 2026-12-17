# Contributing to RATScan

Thanks for helping improve RATScan.

## Ground rules

- Never add malware samples, credentials, tokens, private scan reports, or personal data to the repository.
- Do not make the scanner execute files or load untrusted plugins.
- Keep scanning local by default. Network lookups and uploads must be explicit opt-in.
- Explain every detection with reproducible evidence.
- Avoid claiming that a file is safe because no rule matched.

## Development setup

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
pytest
ruff check .
```

## Pull requests

Include a concise description, tests, supported file types, known limitations, and any performance or privacy implications. Detection-rule contributions should include benign test fixtures and document false-positive considerations.
