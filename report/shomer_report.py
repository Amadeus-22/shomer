#!/usr/bin/env python3
"""Turn shomer's JSON summary into a Markdown report and append a history point.

shomer (the Go binary) decides pass/fail and emits the summary; this script only
presents it. Severity logic is not reimplemented here — the Go side owns it, and
this reads the counts it already produced.

Usage:
    shomer -target . -format json | python3 report/shomer_report.py --out report.md

Skeleton: the Markdown writer and the PR-comment adapter land in increment 2.
"""
import argparse
import json
import sys


def read_summary(path: str | None) -> dict:
    data = sys.stdin.read() if path in (None, "-") else open(path, encoding="utf-8").read()
    return json.loads(data)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("summary", nargs="?", default="-", help="shomer JSON (default: stdin)")
    ap.add_argument("--out", help="write the Markdown report here (default: stdout)")
    args = ap.parse_args()

    s = read_summary(args.summary)
    # TODO(increment 2): render a full Markdown table and a trend line.
    line = f"shomer: {s['total']} finding(s) in {s['target']} — {'FAIL' if s['failed'] else 'PASS'}"
    out = open(args.out, "w", encoding="utf-8") if args.out else sys.stdout
    print(line, file=out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
