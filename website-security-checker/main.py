"""Command-line entry point for Website Security Checker."""

from __future__ import annotations

import argparse
import sys

from security_checker.checker import scan_website
from security_checker.report import print_report, save_json_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="website-security-checker",
        description="Passively check common security headers on a public website's homepage.",
        epilog="Only scan websites you own or are explicitly authorized to assess.",
    )
    parser.add_argument("url", help="Website URL, for example https://example.com")
    parser.add_argument("--timeout", type=float, default=10.0, help="Request timeout in seconds (default: 10; max: 30)")
    parser.add_argument("--json", dest="json_path", help="Also save the result as a JSON file")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    try:
        report = scan_website(args.url, timeout=args.timeout)
        print_report(report)
        if args.json_path:
            path = save_json_report(report, args.json_path)
            print(f"JSON report saved to: {path}")
        return 0
    except (ValueError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
