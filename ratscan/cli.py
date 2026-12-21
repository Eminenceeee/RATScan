"""Command-line interface for RATScan."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

from ratscan import __version__
from ratscan.scanner import MAX_DIRECTORY_FILES, scan_directory, scan_file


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
        "--quiet",
        action="store_true",
        help="Suppress standard output after successfully writing a report file.",
    )
    scan_parser.add_argument(
        "--max-files",
        type=int,
        default=MAX_DIRECTORY_FILES,
        help=f"Lower the directory scan file limit (maximum {MAX_DIRECTORY_FILES}).",
    )
    scan_parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="Exclude matching directory-relative paths or basenames; may be repeated.",
    )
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
    scan_parser.add_argument(
        "--fail-on-inconclusive",
        action="store_true",
        help="Exit with status 1 when any result is INCONCLUSIVE or no files were scanned.",
    )
    return parser


def main() -> int:
    args = build_parser().parse_args()
    if args.quiet and not args.output:
        print("RATScan: --quiet requires --output", file=sys.stderr)
        return 2

    try:
        target = Path(args.file).expanduser()
        if target.is_dir():
            reports = scan_directory(
                target,
                recursive=args.recursive,
                exclude_patterns=args.exclude,
                max_files=args.max_files,
            )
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
        output_path = Path(args.output).expanduser()
        try:
            if output_path.is_symlink():
                raise ValueError("report output path must not be a symbolic link")
            resolved_output = output_path.resolve()
            for report in reports:
                input_path = Path(report["path"])
                if input_path.resolve() == resolved_output:
                    raise ValueError("report output path must not overwrite a scanned input file")
                if output_path.exists() and os.path.samefile(output_path, input_path):
                    raise ValueError("report output path must not overwrite a scanned input file")
            temporary_path: Path | None = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="w",
                    encoding="utf-8",
                    dir=output_path.parent,
                    prefix=".ratscan-",
                    suffix=".tmp",
                    delete=False,
                ) as handle:
                    temporary_path = Path(handle.name)
                    handle.write(rendered + "\n")
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(temporary_path, output_path)
            finally:
                if temporary_path is not None and temporary_path.exists():
                    temporary_path.unlink()
        except (OSError, ValueError) as exc:
            print(f"RATScan: could not write report: {exc}", file=sys.stderr)
            return 2

    if not args.quiet:
        print(rendered)
    if args.fail_on_suspicious and suspicious:
        return 1
    if args.fail_on_inconclusive and (
        not reports or any(report["verdict"] == "INCONCLUSIVE" for report in reports)
    ):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
