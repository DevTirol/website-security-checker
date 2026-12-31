"""Console and JSON report formatting."""

from __future__ import annotations

import json
from pathlib import Path

from .checker import ScanReport


def print_report(report: ScanReport) -> None:
    data = report.to_dict()
    summary = data["summary"]
    print("\nWEBSITE SECURITY CHECKER")
    print("=" * 72)
    print(f"Target:       {report.target}")
    print(f"Final URL:    {report.final_url}")
    print(f"HTTP status:  {report.http_status}")
    print(f"Elapsed:      {report.elapsed_seconds:.2f}s")
    print("-" * 72)
    print(f"Summary: {summary['pass']} PASS | {summary['warning']} WARNING | {summary['info']} INFO")
    print()

    for finding in report.findings:
        print(f"[{finding.status:<7}] {finding.check}")
        print(f"          {finding.details}")
        if finding.recommendation:
            print(f"          Recommendation: {finding.recommendation}")
        print()

    print("Note: This is a limited, passive configuration check, not a penetration test.")


def save_json_report(report: ScanReport, output_path: str) -> Path:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path
