"""Command-line interface for RATScan."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ratscan import __version__
from ratscan.scanner import scan_directory, scan_file


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ratscan",
        description="Perform a safety-first static inspection of a file. Files are never executed.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)
    scan_parser = subparsers.add_parser("scan", help="Inspect a file and print a JSON report.")
    scan_parser.add_argument("file", help="Path to the file to inspect.")
    scan_parser.add_argument("--output", "-o", help="Write the JSON report to this path.")
    scan_parser.add_argument(
        "--recursive",
        action="store_true",
        help="Recursively scan a directory, without following symbolic links.",
    )
    scan_parser.add_argument(
        "--fail-on-suspicious",
        action="store_true",
        help="Exit with status 1 when the report contains a SUSPICIOUS verdict.",
    )
    return parser


def main() -> int:
    args = build_parser().parse_args()
    try:
        target = Path(args.file).expanduser()
        if target.is_dir():
            reports = scan_directory(target, recursive=args.recursive)
            suspicious = any(report["verdict"] == "SUSPICIOUS" for report in reports)
        else:
            if args.recursive:
                raise ValueError("--recursive requires a directory")
            report = scan_file(target)
            reports = [report]
            suspicious = report["verdict"] == "SUSPICIOUS"
    except (OSError, ValueError) as exc:
        print(f"RATScan: {exc}", file=sys.stderr)
        return 2

    rendered = json.dumps(reports[0] if len(reports) == 1 and not target.is_dir() else reports, indent=2)
    if args.output:
        try:
            Path(args.output).expanduser().write_text(rendered + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"RATScan: could not write report: {exc}", file=sys.stderr)
            return 2

    print(rendered)
    if args.fail_on_suspicious and suspicious:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
