"""Declared vs observed: compare a session with the tool's manifest (rules as data).

A manifest lists the destinations a tool's own documentation declares, each with the switches that
documentation says turn it off. `check` reports, each verdict pointing at the endpoint that caused it:
- should_be_off (violation): traffic to a destination whose documented off-switch was set;
- undeclared (violation): traffic to a third-party host the documentation does not declare;
- undocumented (notice): traffic to the vendor's own hosts that fits no documented category. Vendor docs
  describe categories, not endpoints, so this is reported but is not a violation;
- yours: MCP servers and package registries, which the user's own configuration causes.
"""

from __future__ import annotations

import fnmatch
import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ruamel.yaml import YAML

from .classify import MCP

BUILTIN = Path(__file__).parent / "policies"
USER_SIDE_HOSTS = ("registry.npmjs.org", "pypi.org", "files.pythonhosted.org", "registry.yarnpkg.com")
CONTROL_ENV = re.compile(
    r"TELEMETRY|DISABLE|NONESSENTIAL|OTEL|DO_NOT_TRACK|ANALYTICS|GROWTHBOOK|FEATURE_FLAGS"
)


def controls(environ: dict[str, str] | None = None, home: Path | None = None) -> list[str]:
    """Off-switches in effect: names of control env vars set to a non-empty value (never their values)
    and Codex's documented config keys, as "codex:<key>=<value>"."""
    environ = dict(os.environ if environ is None else environ)
    out = sorted(
        k for k, v in environ.items() if v and CONTROL_ENV.search(k) and not k.startswith("WIRECHECK")
    )
    cfg_path = (home or Path.home()) / ".codex" / "config.toml"
    try:
        cfg = tomllib.loads(cfg_path.read_text())
    except (OSError, tomllib.TOMLDecodeError):
        cfg = {}
    for section, key in (("analytics", "enabled"), ("feedback", "enabled"), ("otel", "metrics_exporter")):
        val = (cfg.get(section) or {}).get(key) if isinstance(cfg.get(section), dict) else None
        if val is not None:
            out.append(f"codex:{section}.{key}={str(val).lower()}")
    return out


@dataclass
class Destination:
    host: str
    path: str
    cls: str
    purpose: str = ""
    disabled_by: list[str] = field(default_factory=list)
    source: str = ""

    def matches(self, host: str, path: str) -> bool:
        return fnmatch.fnmatch(host, self.host) and fnmatch.fnmatch(path, self.path)


@dataclass
class Manifest:
    tool: str
    match: list[str]
    sources: list[str]
    destinations: list[Destination]
    checked: str = ""
    first_party: list[str] = field(default_factory=list)


@dataclass
class Verdict:
    kind: str  # should_be_off | undeclared | undocumented | yours | ok
    endpoint: str
    cls: str
    count: int
    detail: str = ""

    @property
    def violation(self) -> bool:
        return self.kind in ("undeclared", "should_be_off")


def builtin_names() -> list[str]:
    return sorted(p.stem for p in BUILTIN.glob("*.yaml"))


def load_manifest(ref: str) -> Manifest:
    path = Path(ref) if ref.endswith((".yaml", ".yml")) else BUILTIN / f"{ref}.yaml"
    if not path.exists():
        raise FileNotFoundError(f"no policy {ref!r} (built in: {', '.join(builtin_names())})")
    doc = YAML(typ="safe").load(path.read_text())
    return Manifest(
        tool=str(doc["tool"]),
        match=[str(m) for m in doc.get("match", [doc["tool"]])],
        sources=[str(s) for s in doc.get("sources", [])],
        checked=str(doc.get("checked", "")),
        first_party=[str(h) for h in doc.get("first_party", [])],
        destinations=[
            Destination(
                host=str(d["host"]),
                path=str(d.get("path", "*")),
                cls=str(d.get("class", "")),
                purpose=str(d.get("purpose", "")),
                disabled_by=[str(x) for x in d.get("disabled_by", [])],
                source=str(d.get("source", "")),
            )
            for d in doc.get("destinations", [])
        ],
    )


def pick_manifest(tool: str) -> Manifest | None:
    for name in builtin_names():
        m = load_manifest(name)
        if any(s.lower() in tool.lower() for s in m.match):
            return m
    return None


def check(data: dict[str, Any], manifest: Manifest) -> list[Verdict]:
    controls = set((data.get("meta") or {}).get("controls", []))
    out: list[Verdict] = []
    for key, ep in (data.get("endpoints") or {}).items():
        host, _, path = key.partition(" ")
        path = path.removesuffix(" (websocket)")
        dest = next((d for d in manifest.destinations if d.matches(host, path)), None)
        count = int(ep.get("count", 0))
        if dest is None:
            cls = str(ep.get("class", "?"))
            if cls == MCP:
                out.append(Verdict("yours", key, cls, count, "MCP server in your configuration"))
            elif path.startswith("/.well-known/oauth-"):
                out.append(
                    Verdict("yours", key, cls, count, "OAuth discovery for an MCP server you configured")
                )
            elif any(fnmatch.fnmatch(host, h) for h in USER_SIDE_HOSTS):
                out.append(
                    Verdict("yours", key, cls, count, "package fetch, likely by an MCP server you configured")
                )
            elif any(fnmatch.fnmatch(host, h) for h in manifest.first_party):
                out.append(
                    Verdict("undocumented", key, cls, count, "vendor host; fits no documented category")
                )
            else:
                out.append(
                    Verdict("undeclared", key, cls, count, "third-party host not in the documentation")
                )
            continue
        on = sorted(controls & set(dest.disabled_by))
        if on:
            out.append(
                Verdict(
                    "should_be_off", key, dest.cls, count, f"{', '.join(on)} set; documented to turn this off"
                )
            )
        else:
            out.append(Verdict("ok", key, dest.cls, count, dest.purpose))
    rank = {"should_be_off": 0, "undeclared": 1, "undocumented": 2, "yours": 3, "ok": 4}
    return sorted(out, key=lambda v: (rank[v.kind], v.endpoint))


def render(verdicts: list[Verdict], manifest: Manifest, controls: list[str]) -> str:
    lines = [
        f"wirecheck check · policy {manifest.tool} (manifest checked {manifest.checked or 'n/a'})",
        f"  off-switches set in this session: {', '.join(controls) or 'none'}",
        "",
    ]
    labels = {
        "should_be_off": "SHOULD BE OFF",
        "undeclared": "UNDECLARED",
        "undocumented": "UNDOCUMENTED",
        "yours": "YOUR CONFIG",
        "ok": "DECLARED",
    }
    for v in verdicts:
        lines.append(f"  {labels[v.kind]:<14} {v.endpoint} ×{v.count} [{v.cls}] {v.detail}")
    n = sum(v.violation for v in verdicts)
    lines.append("")
    lines.append(f"  {n} violation(s)" if n else "  no violations detected")
    lines.append("  sources: " + " · ".join(manifest.sources))
    return "\n".join(lines)


def warnings(data: dict[str, Any], manifest: Manifest | None = None) -> list[dict[str, Any]]:
    """Findings worth interrupting the developer for: data that left for somewhere unexpected.

    A finding is a warning when it is not the credential the request authenticates with, and either
    it is a secret (any destination) or it went to a host that is not the tool vendor's own.
    Measured (docs/EVAL.md, alert rate): warning on every finding >= medium fires in 16 of 20 real
    sessions; this rule in 0 of 5 fresh sessions and in 5 of 20 recorded before two classification fixes.
    """
    if manifest is None:
        manifest = pick_manifest(str(data.get("tool", "")))
    first_party = manifest.first_party if manifest else []
    out: list[dict[str, Any]] = []
    for f in data.get("findings") or []:
        if f.get("where") == "credential":
            continue
        host = str(f.get("destination", "")).split(" ", 1)[0]
        vendor = any(fnmatch.fnmatch(host, h) for h in first_party)
        if str(f.get("rule", "")).startswith("secret."):
            reason = "secret sent" + ("" if vendor else " to a third-party host")
        elif manifest and not vendor:
            reason = f"left for {host}, not a {manifest.tool} host"
        else:
            continue
        out.append({**f, "reason": reason})
    return out
