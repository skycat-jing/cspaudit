"""Command line entry point for cspaudit."""

from __future__ import annotations

import argparse
import sys
from typing import List

from .parser import Policy, extract_policies, parse_policy
from .report import SEVERITY_RANK, render_json, render_text, sort_findings
from .rules import RULE_IDS, RULE_SEVERITY, check_missing, run_checks


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cspaudit",
        description=(
            "Review Content-Security-Policy headers from an HTTP header dump, "
            "HTML page, nginx config or a bare policy line."
        ),
    )
    parser.add_argument("path", nargs="?", help="file to read, or - for stdin")
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="output format (default: text)",
    )
    parser.add_argument(
        "--fail-on",
        choices=("low", "medium", "high", "never"),
        default="high",
        help="lowest severity that makes the exit code 1 (default: high)",
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="print every rule id and its severity, then exit",
    )
    return parser


def read_input(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return handle.read()


def audit(text: str, source: str) -> tuple:
    policies = extract_policies(text, source)
    if not policies:
        placeholder = Policy(source=source, line=1, header="", text="")
        return [check_missing(placeholder)], 0
    parsed = [parse_policy(p.text) for p in policies]
    return run_checks(policies, parsed), len(policies)


def main(argv: List[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        for rule in RULE_IDS:
            print(f"{rule:<30} {RULE_SEVERITY[rule]}")
        return 0

    if not args.path:
        parser.error("a file (or -) is required")

    try:
        text = read_input(args.path)
    except OSError as exc:
        print(f"cspaudit: cannot read {args.path}: {exc}", file=sys.stderr)
        return 2

    findings, count = audit(text, args.path)
    findings = sort_findings(findings)

    if args.format == "json":
        print(render_json(findings, args.path, count))
    else:
        print(render_text(findings, args.path, count))

    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_RANK[args.fail_on]
    for finding in findings:
        if SEVERITY_RANK.get(finding.severity, 0) >= threshold:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
