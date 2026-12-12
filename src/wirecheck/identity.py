"""Identity detector: does outbound traffic carry who you are?

Identities are read locally (git config, the agent's own config, OS user, hostname) and searched for in
outbound bytes in plain, JSON-escaped, URL-encoded and base64 forms. Only kinds, hashes and masked
previews leave this module; the values themselves are never stored.
"""

from __future__ import annotations

import base64
import contextlib
import getpass
import hashlib
import json
import os
import socket
import subprocess
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

from .redact import mask_value

MIN_LEN = 4


@dataclass(frozen=True)
class Identity:
    kind: str  # account_email | git_email | git_name | os_user | hostname (or a detector rule)
    value: str
    severity: str
    label: str = ""  # shown instead of the masked value when set

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.value.encode()).hexdigest()[:16]


@dataclass(frozen=True)
class Match:
    kind: str
    severity: str
    encoding: str
    sha256: str
    preview: str


def _git(*args: str, cwd: Path | None = None) -> str:
    try:
        out = subprocess.run(["git", *args], capture_output=True, text=True, timeout=3, cwd=cwd)
    except (OSError, subprocess.SubprocessError):
        return ""
    return out.stdout.strip() if out.returncode == 0 else ""


def _claude_account(home: Path) -> list[str]:
    try:
        data = json.loads((home / ".claude.json").read_text())
    except (OSError, ValueError):
        return []
    acct = data.get("oauthAccount") or {}
    return [v for v in (acct.get("emailAddress"),) if isinstance(v, str)]


def gather(cwd: Path | None = None, home: Path | None = None) -> list[Identity]:
    home = home or Path.home()
    found: list[Identity] = []

    def add(kind: str, value: str, severity: str) -> None:
        value = value.strip()
        if len(value) >= MIN_LEN and all(i.value != value for i in found):
            found.append(Identity(kind, value, severity))

    for email in _claude_account(home):
        add("account_email", email, "high")
    add("git_email", _git("config", "user.email", cwd=cwd), "high")
    add("git_name", _git("config", "user.name", cwd=cwd), "medium")
    with contextlib.suppress(OSError):
        add("os_user", getpass.getuser(), "low")
    add("hostname", socket.gethostname().removesuffix(".local"), "low")
    extra = os.environ.get("WIRECHECK_EXTRA_IDENTITIES", "")
    for v in filter(None, extra.split(",")):
        add("custom", v, "high")
    return found


def encodings(value: str) -> dict[str, bytes]:
    raw = value.encode()
    forms: dict[str, bytes] = {
        "plain": raw,
        "json_escaped": json.dumps(value)[1:-1].encode(),
        "url": quote(value, safe="").encode(),
    }
    # base64 of the value at each of the 3 alignments, trimmed to the stable middle
    for shift in range(3):
        b = base64.b64encode(b"\0" * shift + raw)
        start = {0: 0, 1: 2, 2: 3}[shift]
        stable = b[start : len(b) - 3]
        if len(stable) >= 6:
            forms[f"base64_{shift}"] = stable
    return forms


def find(identities: list[Identity], blob: bytes) -> list[Match]:
    """One Match per (identity, encoding) found; encodings that coincide with plain are not repeated."""
    out: list[Match] = []
    lowered = blob.lower()
    for ident in identities:
        seen: set[bytes] = set()
        for enc, needle in encodings(ident.value).items():
            is_b64 = enc.startswith("base64")
            n = needle if is_b64 else needle.lower()
            if not n or n in seen:
                continue
            seen.add(n)
            if n in (blob if is_b64 else lowered):
                label = enc.split("_")[0] if is_b64 else enc
                if all(not (m.kind == ident.kind and m.encoding == label) for m in out):
                    out.append(
                        Match(
                            ident.kind,
                            ident.severity,
                            label,
                            ident.sha256,
                            ident.label or mask_value(ident.value),
                        )
                    )
    return out
