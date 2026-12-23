"""Checks cspaudit runs over each parsed policy."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Sequence

from .parser import ParsedPolicy, Policy

RULE_IDS = (
    "missing-policy",
    "report-only-only",
    "missing-default-src",
    "missing-object-src",
    "missing-base-uri",
    "missing-form-action",
    "missing-frame-ancestors",
    "unsafe-inline-script",
    "unsafe-eval",
    "unsafe-inline-style",
    "wildcard-source",
    "data-script",
    "http-source",
    "nonce-or-hash-missing",
    "duplicate-directive",
    "unknown-directive",
    "nonce-too-short",
    "unsafe-hashes",
    "strict-dynamic-without-nonce",
    "allowlist-scheme-only",
    "report-uri-deprecated",
)

RULE_SEVERITY: Dict[str, str] = {
    "missing-policy": "high",
    "report-only-only": "medium",
    "missing-default-src": "medium",
    "missing-object-src": "medium",
    "missing-base-uri": "medium",
    "missing-form-action": "low",
    "missing-frame-ancestors": "low",
    "unsafe-inline-script": "high",
    "unsafe-eval": "high",
    "unsafe-inline-style": "medium",
    "wildcard-source": "high",
    "data-script": "medium",
    "http-source": "medium",
    "nonce-or-hash-missing": "medium",
    "duplicate-directive": "low",
    "unknown-directive": "low",
    "nonce-too-short": "high",
    "unsafe-hashes": "medium",
    "strict-dynamic-without-nonce": "medium",
    "allowlist-scheme-only": "low",
    "report-uri-deprecated": "low",
}


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    message: str
    source: str
    line: int
    directive: str = ""
    header: str = ""

    def as_dict(self) -> dict:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
            "source": self.source,
            "line": self.line,
            "directive": self.directive,
            "header": self.header,
        }


_SCRIPT_DIRECTIVES = ("script-src", "script-src-elem", "default-src")
_STYLE_DIRECTIVES = ("style-src", "style-src-elem", "default-src")


def _finding(rule: str, message: str, policy: Policy, directive: str = "") -> Finding:
    return Finding(
        rule=rule,
        severity=RULE_SEVERITY[rule],
        message=message,
        source=policy.source,
        line=policy.line,
        directive=directive,
        header=policy.header,
    )


def _effective(parsed: ParsedPolicy, names: Sequence[str]):
    for name in names:
        directive = parsed.get(name)
        if directive is not None:
            return directive
    return None


def _sources(parsed: ParsedPolicy, names: Sequence[str]) -> List[str]:
    directive = _effective(parsed, names)
    if directive is None:
        return []
    return [v.lower() for v in directive.values]


def check_policy(policy: Policy, parsed: ParsedPolicy) -> List[Finding]:
    findings: List[Finding] = []
    header = policy.header

    if not policy.enforce:
        findings.append(
            _finding(
                "report-only-only",
                "Content-Security-Policy-Report-Only does not block anything; "
                "browsers only report what would have been blocked",
                policy,
            )
        )

    if not parsed.has("default-src") and any(
        not parsed.has(name)
        for name in ("style-src", "img-src", "connect-src", "font-src", "frame-src")
    ):
        findings.append(
            _finding(
                "missing-default-src",
                "no default-src, so every fetch directive without its own entry "
                "falls back to allowing any source",
                policy,
                "default-src",
            )
        )

    object_sources = _sources(parsed, ("object-src", "default-src"))
    if "object-src" not in parsed.names() and "'none'" not in object_sources:
        findings.append(
            _finding(
                "missing-object-src",
                "object-src is not set to 'none'; plugins and <object> can load "
                "arbitrary content unless default-src already blocks it",
                policy,
                "object-src",
            )
        )

    if not parsed.has("base-uri"):
        findings.append(
            _finding(
                "missing-base-uri",
                "base-uri is not restricted; an injected <base> tag can redirect "
                "relative script URLs",
                policy,
                "base-uri",
            )
        )

    if not parsed.has("form-action"):
        findings.append(
            _finding(
                "missing-form-action",
                "form-action is not set; injected forms can post data anywhere",
                policy,
                "form-action",
            )
        )

    if not parsed.has("frame-ancestors"):
        findings.append(
            _finding(
                "missing-frame-ancestors",
                "frame-ancestors is not set; other sites can frame this page "
                "(clickjacking)",
                policy,
                "frame-ancestors",
            )
        )

    script_sources = _sources(parsed, _SCRIPT_DIRECTIVES)
    style_sources = _sources(parsed, _STYLE_DIRECTIVES)

    if "'unsafe-inline'" in script_sources:
        findings.append(
            _finding(
                "unsafe-inline-script",
                "script-src allows 'unsafe-inline'; inline scripts run, which "
                "removes most of the XSS protection",
                policy,
                "script-src",
            )
        )
    if "'unsafe-eval'" in script_sources:
        findings.append(
            _finding(
                "unsafe-eval",
                "script-src allows 'unsafe-eval'; strings can be turned into code",
                policy,
                "script-src",
            )
        )
    if "'unsafe-inline'" in style_sources:
        findings.append(
            _finding(
                "unsafe-inline-style",
                "style-src allows 'unsafe-inline'; injected style attributes can "
                "leak data through CSS",
                policy,
                "style-src",
            )
        )

    for directive in parsed.directives:
        values = [v.lower() for v in directive.values]
        if "*" in values:
            findings.append(
                _finding(
                    "wildcard-source",
                    f"{directive.name} allows *; any host can serve this resource",
                    policy,
                    directive.name,
                )
            )
        for value in values:
            if value in ("http:", "https:", "data:", "blob:"):
                if value in ("data:", "blob:") and directive.name in (
                    "script-src",
                    "script-src-elem",
                    "default-src",
                    "object-src",
                ):
                    findings.append(
                        _finding(
                            "data-script",
                            f"{directive.name} allows {value} URIs for scripts; "
                            "an uploaded file can become script",
                            policy,
                            directive.name,
                        )
                    )
                elif value in ("http:", "https:") and directive.name not in (
                    "upgrade-insecure-requests",
                ):
                    findings.append(
                        _finding(
                            "allowlist-scheme-only",
                            f"{directive.name} allows the scheme {value}; that "
                            "permits every host using it",
                            policy,
                            directive.name,
                        )
                    )
            elif value.startswith("http://"):
                findings.append(
                    _finding(
                        "http-source",
                        f"{directive.name} allows plain HTTP source {value}",
                        policy,
                        directive.name,
                    )
                )
            elif value.startswith("'nonce-"):
                nonce = value[len("'nonce-"):].rstrip("'")
                if len(nonce) < 16:
                    findings.append(
                        _finding(
                            "nonce-too-short",
                            f"{directive.name} has a nonce of {len(nonce)} characters; "
                            "a guessable nonce defeats the policy",
                            policy,
                            directive.name,
                        )
                    )
        if "'unsafe-hashes'" in values:
            findings.append(
                _finding(
                    "unsafe-hashes",
                    f"{directive.name} allows 'unsafe-hashes'; hashes apply to "
                    "inline event handlers as well as scripts",
                    policy,
                    directive.name,
                )
            )

    for name in _SCRIPT_DIRECTIVES:
        directive = parsed.get(name)
        if directive is None:
            continue
        values = [v.lower() for v in directive.values]
        has_nonce = any(v.startswith("'nonce-") or v.startswith("'sha256-") or v.startswith("'sha384-") or v.startswith("'sha512-") for v in values)
        if "'strict-dynamic'" in values and not has_nonce:
            findings.append(
                _finding(
                    "strict-dynamic-without-nonce",
                    f"{name} uses 'strict-dynamic' without a nonce or hash; it "
                    "does not trust any script then",
                    policy,
                    name,
                )
            )
        if not has_nonce and ("'unsafe-inline'" in values or "*" in values):
            findings.append(
                _finding(
                    "nonce-or-hash-missing",
                    f"{name} relies on host allowlists or 'unsafe-inline' with no "
                    "nonce or hash",
                    policy,
                    name,
                )
            )

    for name in parsed.duplicates:
        findings.append(
            _finding(
                "duplicate-directive",
                f"{name} appears more than once; browsers ignore every copy after the first",
                policy,
                name,
            )
        )

    for name in parsed.unknown:
        findings.append(
            _finding(
                "unknown-directive",
                f"{name} is not a CSP directive; check the spelling",
                policy,
                name,
            )
        )

    if parsed.has("report-uri"):
        findings.append(
            _finding(
                "report-uri-deprecated",
                "report-uri is deprecated in CSP Level 3; use report-to",
                policy,
                "report-uri",
            )
        )

    _ = header
    return findings


def check_missing(policy: Policy) -> Finding:
    return _finding(
        "missing-policy",
        "no Content-Security-Policy header found in the input",
        policy,
    )


def run_checks(policies: Sequence[Policy], parsed: Sequence[ParsedPolicy]) -> List[Finding]:
    findings: List[Finding] = []
    for policy, p in zip(policies, parsed):
        findings.extend(check_policy(policy, p))
    return findings
