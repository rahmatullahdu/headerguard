"""Command-line interface: headerguard <url> [<url> ...]"""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .checks import FAIL, PASS, WARN
from .scanner import Report, ScanError, scan

GRADES = "ABCDF"
SYMBOL = {PASS: "✔", WARN: "!", FAIL: "✘"}
COLOR = {PASS: "32", WARN: "33", FAIL: "31"}
GRADE_COLOR = {"A": "32", "B": "32", "C": "33", "D": "31", "F": "31"}


def _paint(text: str, code: str, enabled: bool) -> str:
    return f"\033[{code}m{text}\033[0m" if enabled else text


def render(report: Report, color: bool) -> str:
    lines = [
        f"{report.url}"
        + (f"  →  {report.final_url}" if report.final_url.rstrip("/") != report.url.rstrip("/") else ""),
        f"HTTP {report.status}   Grade {_paint(report.grade, GRADE_COLOR[report.grade], color)}"
        f"   Score {report.score}/{report.max_score}",
        "",
    ]
    for f in report.findings:
        mark = _paint(SYMBOL[f.status], COLOR[f.status], color)
        lines.append(f"  {mark} {f.header:<26} {f.points:>2}/{f.max_points:<2}  {f.message}")
        if f.advice:
            lines.append(f"    {'':<26}         → {f.advice}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="headerguard",
        description="Grade a website's HTTP security headers (HSTS, CSP, framing, and more).",
    )
    p.add_argument("urls", nargs="+", metavar="URL", help="site to check; https:// is assumed if no scheme is given")
    p.add_argument("--json", action="store_true", help="print results as JSON")
    p.add_argument("--timeout", type=float, default=10.0, help="request timeout in seconds (default 10)")
    p.add_argument("--min-grade", choices=list(GRADES), help="exit 1 if any site grades below this (for CI)")
    p.add_argument("--no-color", action="store_true", help="disable colored output")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    color = not args.no_color and not args.json and sys.stdout.isatty() and "NO_COLOR" not in os.environ

    reports, errors = [], 0
    for url in args.urls:
        try:
            reports.append(scan(url, args.timeout))
        except ScanError as err:
            print(f"headerguard: {err}", file=sys.stderr)
            errors += 1

    if args.json:
        print(json.dumps([r.to_dict() for r in reports], indent=2))
    else:
        print("\n\n".join(render(r, color) for r in reports))

    if errors:
        return 2
    if args.min_grade and any(GRADES.index(r.grade) > GRADES.index(args.min_grade) for r in reports):
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
