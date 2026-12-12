"""Redaction applied before anything is stored or printed.

wirecheck sees tokens and prompts, so it keeps none of them: headers that carry credentials are
replaced, command lines lose anything that looks like a secret, and matches are shown masked.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from pathlib import Path

SECRET_HEADER = re.compile(r"authorization|cookie|api[-_]?key|token|secret|session|password", re.I)
SECRET_FLAG = re.compile(r"^--?[\w-]*(token|key|secret|password|auth)[\w-]*$", re.I)
# long opaque strings: API keys, JWTs, hex secrets
OPAQUE = re.compile(
    r"\b(?:sk|sbp|ghp|gho|xox[abp]|eyJ)[A-Za-z0-9_\-.]{12,}|\b[A-Fa-f0-9]{32,}\b|\b[A-Za-z0-9_\-]{40,}\b"
)
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def redact_headers(headers: Iterable[tuple[str, str]]) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in headers:
        out[k.lower()] = "<redacted>" if SECRET_HEADER.search(k) else mask_text(v)[:300]
    return out


def mask_text(text: str) -> str:
    """Mask emails and opaque tokens inside free text."""
    text = EMAIL.sub(lambda m: mask_value(m.group(0)), text)
    return OPAQUE.sub("<secret>", text)


def mask_value(value: str) -> str:
    """'someone@example.com' -> 's***@e***.com'; 'mario' -> 'm***'."""
    if "@" in value:
        local, _, domain = value.partition("@")
        host, _, tld = domain.rpartition(".")
        return f"{local[:1]}***@{host[:1]}***.{tld}" if host else f"{local[:1]}***@***"
    return f"{value[:1]}***" if value else value


def redact_argv(argv: list[str]) -> list[str]:
    """Hide the value after a secret-looking flag, and any opaque token, in a command line."""
    out: list[str] = []
    hide_next = False
    for arg in argv:
        if hide_next:
            out.append("<secret>")
            hide_next = False
            continue
        flag, eq, _ = arg.partition("=")
        if SECRET_FLAG.match(flag):
            if eq:
                out.append(f"{flag}=<secret>")
            else:
                out.append(arg)
                hide_next = True
            continue
        out.append(mask_text(arg))
    return out


def redact_command(cmd: str) -> str:
    return redact_home(" ".join(redact_argv(cmd.split())))


def redact_mapping(d: Mapping[str, str]) -> dict[str, str]:
    return {k: ("<redacted>" if SECRET_HEADER.search(k) else mask_text(v)) for k, v in d.items()}


SEGMENT = re.compile(r"(?<=/)[A-Za-z0-9_\-]{16,}")
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)


def redact_path(path: str) -> str:
    """URL path without ids or key-like segments: '/api/eval/sdk-AbC123...' -> '/api/eval/{key}'."""
    path = UUID.sub("{id}", path)
    path = SEGMENT.sub(lambda m: "{key}" if _keylike(m.group(0)) else m.group(0), path)
    return re.sub(r"/\d{3,}", "/{n}", path)


def _keylike(seg: str) -> bool:
    """Mixed case or letters+digits: a key or id, not a word like 'claude_code_penguin_mode'."""
    has_lower, has_upper = any(c.islower() for c in seg), any(c.isupper() for c in seg)
    has_digit = any(c.isdigit() for c in seg)
    return (has_lower and has_upper) or (has_digit and (has_lower or has_upper))


def redact_home(text: str) -> str:
    home = str(Path.home())
    return text.replace(home, "~") if len(home) > 1 else text
