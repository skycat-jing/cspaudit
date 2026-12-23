"""Text and JSON rendering for cspaudit."""

from __future__ import annotations

import json
from typing import List

from .rules import Finding

SEVERITY_TAG = {"high": "HIGH", "medium": "MED", "low": "LOW"}
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}


def count_by_severity(findings: List[Finding]) -> dict:
    return {
        "high": sum(1 for f in findings if f.severity == "high"),
        "medium": sum(1 for f in findings if f.severity == "medium"),
        "low": sum(1 for f in findings if f.severity == "low"),
    }


def sort_findings(findings: List[Finding]) -> List[Finding]:
    return sorted(
        findings,
        key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.source, f.line, f.rule),
    )


def render_text(findings: List[Finding], origin: str, policy_count: int) -> str:
    if not findings:
        return f"cspaudit: no findings in {policy_count} policy(ies) from {origin}"
    lines: List[str] = []
    current = None
    for finding in findings:
        if finding.source != current:
            current = finding.source
            lines.append("")
            lines.append(f"{finding.source}:{finding.line}  [{finding.header}]")
        tag = SEVERITY_TAG.get(finding.severity, finding.severity.upper())
        target = f" ({finding.directive})" if finding.directive else ""
        lines.append(f"  {tag:<4} {finding.rule}{target}")
        lines.append(f"       {finding.message}")
    counts = count_by_severity(findings)
    lines.append("")
    lines.append(
        f"summary: {counts['high']} high, {counts['medium']} medium, "
        f"{counts['low']} low in {policy_count} policy(ies)"
    )
    return "\n".join(lines)


def render_json(findings: List[Finding], origin: str, policy_count: int) -> str:
    return json.dumps(
        {
            "origin": origin,
            "policies": policy_count,
            "summary": count_by_severity(findings),
            "findings": [f.as_dict() for f in findings],
        },
        indent=2,
    )
