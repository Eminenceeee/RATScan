# Installation

RATScan requires **Python 3.11 or newer** and has **no runtime dependencies**. It is developed with Windows as the primary platform and works on Linux and macOS.

> **PyPI:** `pip install ratscan` is the intended installation command for the future. RATScan is **not yet published on PyPI**. Do not expect that command to work until a release is published there.

## Verified source installation (Linux, Python 3.12.3)

These steps were run in the development environment:

```bash
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
python -m pip install -e ".[dev]"
ratscan version
```

The package can also be installed without development tools:

```bash
python -m pip install .
```

## Build and install from a wheel

```bash
python -m pip install build
python -m build
# Linux/macOS:
python -m pip install dist/ratscan-1.0.0-py3-none-any.whl
# Windows:
python -m pip install dist\ratscan-1.0.0-py3-none-any.whl
```

The wheel contains the built-in rule pack and empty intel store. The tests below verify a fresh virtual environment install and a CLI scan from outside the source tree.

## Run without installing the console script

From a source checkout:

```bash
python -m ratscan scan path/to/file.jar
```

## Optional extras

| Extra | Install | Purpose |
| --- | --- | --- |
| `dev` | `pip install -e ".[dev]"` | pytest, Ruff, build |
| `yara` | `pip install "ratscan[yara]"` | Optional YARA rule matching (`yara-python`) |

ClamAV is not a Python dependency. Install ClamAV with your system package manager and make sure `clamscan` is on `PATH`, or set `integrations.clamav_path` in configuration. Set `integrations.clamav_database` if the signature database is not in a standard location; it is passed as `--database=<path>` and fingerprinted for cache invalidation. If neither optional engine is installed, scans still work; `ratscan engines` reports availability.

## Platform notes

- **Windows**: use `.venv\Scripts\activate` in PowerShell or `cmd`. ANSI colours are enabled when the terminal supports them; `--no-color` disables colours and auto-detection. RATScan supports long paths through Python's standard file APIs; scanning very large directories may require excluded folders. The console entry point is `ratscan.exe` inside the virtual environment's `Scripts` folder.
- **Linux/macOS**: activate with `source .venv/bin/activate`. Colour output is disabled automatically when stdout is not a terminal.
- **Filesystem**: paths are handled with `pathlib`. Archive member paths are never used for filesystem access.

## Where RATScan stores data

| Item | Default location | Override |
| --- | --- | --- |
| Data directory (history, installed rules, intel) | Windows: `%LOCALAPPDATA%\RATScan`; macOS: `~/Library/Application Support/RATScan`; Linux: `$XDG_DATA_HOME/ratscan` or `~/.local/share/ratscan` | Environment variable `RATSCAN_HOME` |
| History database | `<data dir>/history.db` | Config `[history] database`, or `RATSCAN_HISTORY_DB` |
| Configuration file | `./ratscan.toml` in the current directory, else `<data dir>/ratscan.toml` | Config flag `--config PATH`, or `RATSCAN_CONFIG` |
| Installed rule pack | `<data dir>/rules`, `<data dir>/intel.json`, `<data dir>/installed_manifest.json` | Installed via `ratscan rules update` |

Use `ratscan config path` to print the effective paths.

## Verification status

- Verified locally on Linux with Python 3.12.3: editable install, wheel build, fresh-venv wheel install, CLI scanning, tests and Ruff.
- Not verified locally: Windows, macOS, Python 3.11 and 3.13. These are configured in the GitHub Actions test matrix; check the latest workflow run before release.
- No PyPI publication, standalone Windows executable or installer has been produced yet. Windows distribution (for example PyInstaller) is future work.
