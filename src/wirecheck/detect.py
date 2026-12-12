"""All detectors, and the rule that turns a match into a severity: what left × where it went.

Exact values (identities, `.env` values, environment variables, git metadata) are searched in plain,
JSON-escaped, URL-encoded and base64 forms; credential-shaped strings by pattern; repository files by
line overlap. Values stay in memory; findings carry only a rule, a hash and a masked preview.

Severity: a detector gives a base severity; the destination adjusts it. Data that reaches the model
provider is the tool doing its job (base severity); the same data reaching telemetry, MCP servers or an
unknown host is raised one level. Secrets are high anywhere. A match found only inside a credential
header (a login token that embeds your email) is informational.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

from . import secret_patterns as secrets
from .classify import AUTH, MODEL_API
from .files import FileIndex
from .identity import Identity, _git, find, gather
from .redact import mask_value

ORDER = ["info", "low", "medium", "high"]
FIRST_PARTY = {MODEL_API, AUTH}

ENV_SKIP = re.compile(
    r"^(PATH|HOME|SHELL|PWD|OLDPWD|TERM.*|LANG|LC_.*|TMPDIR|USER|LOGNAME|SHLVL|_|COLORTERM|EDITOR|"
    r"VISUAL|PAGER|MANPATH|INFOPATH|XPC_.*|__CF.*|SSH_AUTH_SOCK|DISPLAY|WIRECHECK_.*|HTTPS?_PROXY|"
    r"ALL_PROXY|NO_PROXY|NODE_EXTRA_CA_CERTS|SSL_CERT_FILE|REQUESTS_CA_BUNDLE|CURL_CA_BUNDLE|"
    r"CODEX_CA_CERTIFICATE|VIRTUAL_ENV.*|CONDA_.*|PYENV_.*|NVM_.*|HOMEBREW_.*|ITERM.*|VSCODE_.*|"
    r"npm_.*|PS1|COMMAND_MODE|MallocNanoZone|LaunchInstanceID|SECURITYSESSIONID|ORIGINAL_XDG_.*|XDG_.*|"
    # the agents' own configuration: sent to their vendor by design; keys among them are still caught by
    # the secret patterns
    r"CLAUDE.*|ANTHROPIC_.*|CODEX_.*|OPENAI_.*)$",
    re.I,
)
SECRETISH = re.compile(r"KEY|TOKEN|SECRET|PASS|AUTH|CRED|PRIVATE", re.I)
PLAIN_WORD = re.compile(r"[a-z_\-.]+|\d+")
COMMON = {"main", "master", "develop", "dev", "trunk", "HEAD"}


def _valuable(value: str) -> bool:
    return len(value) >= 8 and not PLAIN_WORD.fullmatch(value) and not value.startswith(("/", "~"))


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()[:16]


def bump(sev: str) -> str:
    return ORDER[min(ORDER.index(sev) + 1, len(ORDER) - 1)]


def severity(base: str, rule: str, dest_class: str, wheres: set[str]) -> str:
    if wheres == {"credential"}:
        return "info"
    if rule.startswith("secret."):
        return "high"
    if dest_class in FIRST_PARTY:
        return base
    return bump(base)


def dotenv_values(root: Path | None) -> list[Identity]:
    out: list[Identity] = []
    if root is None:
        return out
    for path in sorted(root.glob(".env*")):
        try:
            lines = path.read_text(errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            key, eq, val = line.removeprefix("export ").partition("=")
            val = val.strip().strip("'\"")
            if eq and key.strip() and _valuable(val):
                out.append(Identity("secret.dotenv", val, "high", f"{key.strip()} from {path.name}"))
    return out


def env_values(environ: dict[str, str]) -> list[Identity]:
    out: list[Identity] = []
    for name, val in sorted(environ.items()):
        if ENV_SKIP.match(name) or not _valuable(val) or os.pathsep + "/" in val:
            continue
        sev = "high" if SECRETISH.search(name) else "low"
        out.append(Identity("env.value", val, sev, f"${name}={mask_value(val)}"))
    return out


def git_values(cwd: Path | None) -> list[Identity]:
    out: list[Identity] = []
    remotes = {
        line.split()[1] for line in _git("remote", "-v", cwd=cwd).splitlines() if len(line.split()) > 1
    }
    for url in sorted(remotes):
        out.append(Identity("git.remote", url, "low", f"remote {mask_value(url)}"))
        m = re.search(r"[:/]([\w.\-]+/[\w.\-]+?)(?:\.git)?$", url)
        if m and len(m.group(1)) >= 8:
            out.append(Identity("git.repo", m.group(1), "low", f"repo {mask_value(m.group(1))}"))
    branch = _git("rev-parse", "--abbrev-ref", "HEAD", cwd=cwd)
    if branch and branch not in COMMON and len(branch) >= 4:
        out.append(Identity("git.branch", branch, "low", f"branch {mask_value(branch)}"))
    for line in _git("log", "-20", "--format=%H%x09%ae", cwd=cwd).splitlines():
        sha, _, email = line.partition("\t")
        if len(sha) == 40:
            out.append(Identity("git.commit", sha, "low", f"commit {sha[:7]}…"))
        if email:
            out.append(Identity("git.author_email", email, "medium", ""))
    return out


def file_identities(path: str | None) -> list[Identity]:
    """Extra identities from a JSON file [{kind, value, severity}] (strict mode passes the host's)."""
    if not path:
        return []
    try:
        items = json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return []
    return [
        Identity(f"identity.{i['kind']}", str(i["value"]), str(i.get("severity", "high")))
        for i in items
        if isinstance(i, dict) and i.get("kind") and i.get("value")
    ]


class Detector:
    def __init__(
        self,
        cwd: Path | None,
        environ: dict[str, str] | None = None,
        identities: list[Identity] | None = None,
    ) -> None:
        environ = dict(os.environ if environ is None else environ)
        if identities is None:
            idents = [Identity(f"identity.{i.kind}", i.value, i.severity) for i in gather(cwd=cwd)]
            idents += file_identities(environ.get("WIRECHECK_IDENTITIES_FILE"))
        else:
            idents = list(identities)
        self.identities = idents
        needles: list[Identity] = []
        for n in idents + dotenv_values(cwd) + git_values(cwd) + env_values(environ):
            if len(n.value) >= 4 and all(x.value != n.value for x in needles):
                needles.append(n)
        self.needles = needles
        self.files = FileIndex(cwd)

    @property
    def searched(self) -> dict[str, int]:
        kinds: dict[str, int] = {}
        for n in self.needles:
            kinds[n.kind] = kinds.get(n.kind, 0) + 1
        kinds["file.sent"] = len(self.files.files)
        kinds["secret.pattern"] = len(secrets.PATTERNS)
        return kinds

    def findings(self, dest_class: str, blobs: list[tuple[str, bytes]]) -> list[dict[str, Any]]:
        merged: dict[tuple[str, str], dict[str, Any]] = {}

        def add(rule: str, base: str, sha: str, preview: str, encoding: str, where: str) -> None:
            if any(k[1] == sha and k[0] != rule for k in merged):  # same value already found by a needle
                key = next(k for k in merged if k[1] == sha)
            else:
                key = (rule, sha)
            e = merged.setdefault(
                key,
                {"rule": rule, "base": base, "sha256": sha, "preview": preview, "encoding": "", "where": ""},
            )
            for field, val in (("encoding", encoding), ("where", where)):
                e[field] = "+".join(sorted(set(filter(None, e[field].split("+"))) | {val}))

        for where, blob in blobs:
            if not blob:
                continue
            for m in find(self.identities if where == "credential" else self.needles, blob):
                add(m.kind, m.severity, m.sha256, m.preview, m.encoding, where)
            if where == "credential":
                continue
            for s in secrets.scan(blob):
                add(f"secret.{s.name}", "high", s.sha256, s.preview, "plain", where)
            if where == "body":
                for rel, frac, risky in self.files.sent(blob):
                    add("file.sent", "high" if risky else "medium", _sha(rel), f"{rel} ({frac:.0%} of lines)",
                        "lines", where)  # fmt: skip
        out = []
        for e in merged.values():
            e["severity"] = severity(e["base"], e["rule"], dest_class, set(e["where"].split("+")))
            out.append(e)
        return out

    def scrub(self, text: str) -> str:
        """Mask any known value inside a string that will be stored (a User-Agent, a path)."""
        for n in self.needles:
            if n.value in text:
                text = text.replace(n.value, n.label or mask_value(n.value))
            lowered = text.lower()
            if n.value.lower() in lowered:
                i = lowered.index(n.value.lower())
                text = text[:i] + mask_value(n.value) + text[i + len(n.value) :]
        return text
