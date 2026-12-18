"""Allow ``python -m ratscan`` to run the command-line interface."""

from __future__ import annotations

from ratscan.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
