"""Command-line interface for email-header-analyzer."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from email_header_analyzer import __version__
from email_header_analyzer.analyzer import analyze_message
from email_header_analyzer.parser import read_source
from email_header_analyzer.report import render_json, render_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="email-header-analyzer",
        description=(
            "Analyze raw email headers for SPF/DKIM/DMARC, hop delays, and spoofing indicators."
        ),
    )
    parser.add_argument(
        "path",
        help="Path to a raw .eml or header file, or '-' to read stdin",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON instead of the text report",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with status 1 when high-severity findings are present",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        raw = read_source(args.path)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: unable to read {args.path}: {exc}", file=sys.stderr)
        return 2

    result = analyze_message(raw)
    output = render_json(result) if args.json else render_text(result)
    sys.stdout.write(output)
    if args.strict and result.high_severity_count:
        return 1
    return 0
