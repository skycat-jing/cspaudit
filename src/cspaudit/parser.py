"""Read Content-Security-Policy policies out of header dumps, HTML or plain text."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional, Tuple


@dataclass
class Policy:
    source: str
    line: int
    header: str
    text: str
    enforce: bool = True

    def as_dict(self) -> dict:
        return {
            "source": self.source,
            "line": self.line,
            "header": self.header,
            "enforce": self.enforce,
            "text": self.text,
        }


@dataclass
class Directive:
    name: str
    values: Tuple[str, ...]


@dataclass
class ParsedPolicy:
    directives: List[Directive] = field(default_factory=list)
    duplicates: List[str] = field(default_factory=list)
    unknown: List[str] = field(default_factory=list)

    def get(self, name: str) -> Optional[Directive]:
        for directive in self.directives:
            if directive.name == name:
                return directive
        return None

    def has(self, name: str) -> bool:
        return self.get(name) is not None

    def names(self) -> List[str]:
        return [d.name for d in self.directives]


KNOWN_DIRECTIVES = {
    "default-src",
    "script-src",
    "script-src-elem",
    "script-src-attr",
    "style-src",
    "style-src-elem",
    "style-src-attr",
    "img-src",
    "font-src",
    "connect-src",
    "media-src",
    "object-src",
    "frame-src",
    "child-src",
    "worker-src",
    "manifest-src",
    "prefetch-src",
    "base-uri",
    "form-action",
    "frame-ancestors",
    "sandbox",
    "report-uri",
    "report-to",
    "upgrade-insecure-requests",
    "block-all-mixed-content",
    "require-trusted-types-for",
    "trusted-types",
    "navigate-to",
    "require-sri-for",
    "plugin-types",
    "referrer",
}

# Directives that only make sense without values.
VALUELESS = {
    "upgrade-insecure-requests",
    "block-all-mixed-content",
}

_FETCH_DIRECTIVES = (
    "default-src",
    "script-src",
    "style-src",
    "img-src",
    "font-src",
    "connect-src",
    "media-src",
    "object-src",
    "frame-src",
    "worker-src",
    "manifest-src",
)


def parse_policy(text: str) -> ParsedPolicy:
    parsed = ParsedPolicy()
    seen = set()
    for raw in text.split(";"):
        part = raw.strip()
        if not part:
            continue
        pieces = part.split()
        name = pieces[0].lower()
        values = tuple(pieces[1:])
        if name in seen:
            parsed.duplicates.append(name)
            continue
        seen.add(name)
        if name not in KNOWN_DIRECTIVES:
            parsed.unknown.append(name)
        parsed.directives.append(Directive(name=name, values=values))
    return parsed


_HEADER_RE = re.compile(
    r"^\s*(content-security-policy(?:-report-only)?)\s*:\s*(.+?)\s*$", re.IGNORECASE
)
_META_RE = re.compile(
    r"<meta[^>]+http-equiv\s*=\s*[\"']?content-security-policy[\"']?[^>]*>",
    re.IGNORECASE,
)
_META_CONTENT_RE = re.compile(r"content\s*=\s*(\"[^\"]*\"|'[^']*')", re.IGNORECASE)
_NGINX_ADD_HEADER_RE = re.compile(
    r"add_header\s+Content-Security-Policy(?:-Report-Only)?\s+\"([^\"]+)\"",
    re.IGNORECASE,
)


def _unescape_html(text: str) -> str:
    return (
        text.replace("&amp;", "&")
        .replace("&quot;", '"')
        .replace("&#39;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
    )


def extract_policies(text: str, source: str) -> List[Policy]:
    """Find CSP headers in HTTP header dumps, HTML meta tags, nginx or plain text."""
    policies: List[Policy] = []
    lines = text.splitlines()

    for number, line in enumerate(lines, start=1):
        match = _HEADER_RE.match(line)
        if match:
            header = match.group(1)
            policies.append(
                Policy(
                    source=source,
                    line=number,
                    header=header,
                    text=match.group(2).strip().rstrip("\\").strip(),
                    enforce=not header.lower().endswith("-report-only"),
                )
            )

    if "<meta" in text.lower():
        for match in _META_RE.finditer(text):
            tag = match.group(0)
            content = _META_CONTENT_RE.search(tag)
            if not content:
                continue
            value = content.group(1)[1:-1]
            line = text[: match.start()].count("\n") + 1
            policies.append(
                Policy(
                    source=source,
                    line=line,
                    header="meta http-equiv",
                    text=_unescape_html(value).strip(),
                    enforce=True,
                )
            )

    for number, line in enumerate(lines, start=1):
        for match in _NGINX_ADD_HEADER_RE.finditer(line):
            policies.append(
                Policy(
                    source=source,
                    line=number,
                    header="add_header",
                    text=match.group(1).strip(),
                    enforce=True,
                )
            )

    if not policies and text.strip():
        # A bare policy file: one policy per non-comment line that starts with
        # a directive name.
        for number, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            first = stripped.split()[0].lower()
            if first not in KNOWN_DIRECTIVES:
                continue
            policies.append(
                Policy(
                    source=source,
                    line=number,
                    header="policy",
                    text=stripped,
                    enforce=True,
                )
            )
    return policies
