"""Secret patterns: credential-shaped strings found in outbound text.

Patterns only match recognisable credential formats (no generic entropy check): a finding should be a
real key, not a hash or an id. Credential headers sent to the vendor are excluded by the caller, since
an agent's own login token belongs there.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Pattern:
    name: str
    regex: re.Pattern[bytes]


PATTERNS = [
    Pattern("aws_access_key", re.compile(rb"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    Pattern("github_token", re.compile(rb"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b")),
    Pattern("github_pat", re.compile(rb"\bgithub_pat_[A-Za-z0-9_]{60,}\b")),
    Pattern("anthropic_key", re.compile(rb"\bsk-ant-[A-Za-z0-9_\-]{32,}")),
    Pattern("openai_key", re.compile(rb"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{32,}")),
    Pattern("slack_token", re.compile(rb"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    Pattern("stripe_live_key", re.compile(rb"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}")),
    Pattern("google_api_key", re.compile(rb"\bAIza[0-9A-Za-z_\-]{35}\b")),
    Pattern("supabase_token", re.compile(rb"\bsbp_[a-f0-9]{40}\b")),
    Pattern("private_key", re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY")),
]


@dataclass(frozen=True)
class SecretMatch:
    name: str
    sha256: str
    preview: str


def preview(value: str) -> str:
    """Enough to recognise the kind of key, never enough to use it."""
    return f"{value[:4]}…({len(value)} chars)"


def scan(blob: bytes) -> list[SecretMatch]:
    out: dict[tuple[str, str], SecretMatch] = {}
    for p in PATTERNS:
        for m in p.regex.finditer(blob):
            value = m.group(0).decode(errors="replace")
            sha = hashlib.sha256(m.group(0)).hexdigest()[:16]
            out.setdefault((p.name, sha), SecretMatch(p.name, sha, preview(value)))
    return list(out.values())
