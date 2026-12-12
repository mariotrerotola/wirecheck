"""Turn a session's redacted events into the end-of-run summary.

Reads event schema 1 (identity matches only) and 2 (findings from every detector).
Wording rule: absence is "none detected" or "none observed (sampled)", never "nothing was sent".
"""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .accounting import is_loopback
from .classify import AUTH, CONFIG, ERROR_REPORTING, MCP, MODEL_API, TELEMETRY, UNKNOWN, UPDATE

TOOL_UA = re.compile(r"(claude-cli|claude-code|codex(?:[_-](?!mcp)\w+)?)/([\w.\-]+)", re.I)


def first_call(calls: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The first model call sent (not first finished), skipping prewarm requests that carry no context."""
    real = [c for c in calls if not c.get("warmup")] or calls
    return min(real, key=lambda m: float(m.get("t") or 0)) if real else None


RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}
CATEGORIES = [
    ("IDENTITY", "identity."),
    ("SECRETS", "secret."),
    ("FILES", "file."),
    ("ENV", "env."),
    ("GIT", "git."),
]
LABELS = {
    "identity.account_email": "account email",
    "identity.git_email": "git email",
    "identity.git_name": "git name",
    "identity.os_user": "OS user",
    "identity.hostname": "hostname",
    "identity.custom": "custom identity",
    "secret.dotenv": ".env value",
    "env.value": "environment variable",
    "file.sent": "file",
    "git.remote": "git remote",
    "git.repo": "repository name",
    "git.branch": "branch name",
    "git.commit": "commit SHA",
    "git.author_email": "commit author email",
}


@dataclass
class Endpoint:
    cls: str
    count: int = 0
    header_names: set[str] = field(default_factory=set)
    user_agents: set[str] = field(default_factory=set)


@dataclass
class Summary:
    tool: str = "unknown tool"
    mode: str = "quick"
    schema: int = 1
    requests: int = 0
    hosts: set[str] = field(default_factory=set)
    by_class: dict[str, Counter[str]] = field(default_factory=lambda: defaultdict(Counter))
    endpoints: dict[str, Endpoint] = field(default_factory=dict)
    findings: dict[tuple[str, str, str], dict[str, Any]] = field(default_factory=dict)
    searched: dict[str, int] = field(default_factory=dict)
    model_calls: list[dict[str, Any]] = field(default_factory=list)
    incomplete: Counter[str] = field(default_factory=Counter)
    ws_models: Counter[str] = field(default_factory=Counter)
    tls_failed: Counter[str] = field(default_factory=Counter)
    bypass: list[dict[str, Any]] = field(default_factory=list)
    local: list[dict[str, Any]] = field(default_factory=list)
    accounting: dict[str, Any] = field(default_factory=dict)
    meta: dict[str, Any] = field(default_factory=dict)
    network: dict[str, Any] = field(default_factory=dict)  # strict mode: DNS and non-HTTP flows


def _v1_finding(m: dict[str, Any]) -> dict[str, Any]:
    wheres = set(str(m.get("where", "")).split("+"))
    sev = "info" if wheres == {"credential"} else m.get("severity", "low")
    return {**m, "rule": f"identity.{m['kind']}", "base": m.get("severity"), "severity": sev}


def _add_findings(s: Summary, items: list[dict[str, Any]], dest: str, cls: str, v1: bool) -> None:
    for raw in items:
        f = _v1_finding(raw) if v1 else raw
        key = (f["rule"], f["sha256"], dest)
        entry = s.findings.setdefault(key, {**f, "destination": dest, "class": cls, "count": 0})
        entry["count"] += 1


def load(session_dir: Path) -> Summary:
    s = Summary()
    meta_file = session_dir / "meta.json"
    if meta_file.exists():
        s.meta = json.loads(meta_file.read_text())
        s.mode = s.meta.get("mode", "quick")
    events = session_dir / "events.jsonl"
    for line in events.read_text().splitlines() if events.exists() else []:
        ev = json.loads(line)
        kind = ev.get("kind")
        if kind == "identities":  # schema 1
            s.searched = {f"identity.{k}": 1 for k in ev.get("kinds", [])}
        elif kind == "session":
            s.schema = int(ev.get("schema", 2))
            s.searched = ev.get("searched", {})
        elif kind == "http":
            s.requests += 1
            s.hosts.add(ev["host"])
            ep_key = f"{ev['host']} {_path_template(ev['path'])}"
            s.by_class[ev["class"]][ep_key] += 1
            ep = s.endpoints.setdefault(ep_key, Endpoint(ev["class"]))
            ep.count += 1
            ep.header_names.update(ev.get("header_names", []))
            ua = (ev.get("headers") or {}).get("user-agent", "")
            if ua:
                ep.user_agents.add(ua)
            m = TOOL_UA.search(ua)
            if m and s.tool == "unknown tool":
                s.tool = f"{m.group(1)} {m.group(2)}"
            if "findings" in ev:
                _add_findings(s, ev["findings"], ep_key, ev["class"], v1=False)
            else:
                _add_findings(s, ev.get("identity", []), ep_key, ev["class"], v1=True)
            if "messages" in ev:
                s.model_calls.append(
                    {**ev["messages"], "t": ev.get("t", 0), "api": ev.get("api", "anthropic")}
                )
            if ev.get("error"):
                s.incomplete[f"{ev['host']} {ev['path']}"] += 1
        elif kind == "ws_start":
            s.hosts.add(ev["host"])
            ep_key = f"{ev['host']} {ev['path']} (websocket)"
            s.by_class[ev["class"]][ep_key] += 1
            s.endpoints.setdefault(ep_key, Endpoint(ev["class"])).count += 1
        elif kind == "ws_up":
            if ev.get("model"):
                s.ws_models[f"{ev['model']} (reasoning: {ev.get('reasoning_effort') or 'n/a'})"] += 1
            dest = f"{ev['host']} {ev.get('path', '')} (websocket)".replace("  ", " ")
            cls = ev.get("class", MODEL_API)
            if "findings" in ev:
                _add_findings(s, ev["findings"], dest, cls, v1=False)
            else:
                _add_findings(s, ev.get("identity", []), dest, cls, v1=True)
        elif kind == "ws_usage":
            s.model_calls.append({**ev.get("messages", {}), "t": ev.get("t", 0), "api": ev.get("api", "")})
        elif kind == "tls_failed":
            s.tls_failed[ev.get("sni") or "?"] += 1
    acct_file = session_dir / "accounting.json"
    if acct_file.exists():
        s.accounting = json.loads(acct_file.read_text())
        for b in s.accounting.get("bypass", []):
            (s.local if is_loopback(b["remote"]) else s.bypass).append(b)
    flows_file = session_dir / "flows.jsonl"
    if flows_file.exists():
        s.network = _network(flows_file, s.hosts)
    return s


DNS_SERVER = "10.0.0.53:53"  # the tunnel's resolver (strict mode)


def _network(path: Path, http_hosts: set[str]) -> dict[str, Any]:
    names: set[str] = set()
    udp: Counter[str] = Counter()
    tcp: Counter[str] = Counter()
    for line in path.read_text().splitlines():
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if rec.get("kind") == "dns" and rec.get("name"):
            names.add(str(rec["name"]).rstrip(".").lower())
        elif rec.get("kind") == "conn" and rec.get("dst") and rec.get("dst") != DNS_SERVER:
            (udp if rec.get("proto") == "udp" else tcp)[str(rec["dst"])] += 1
    return {
        "dns": sorted(names),
        "resolved_no_http": sorted(n for n in names if n not in {h.lower() for h in http_hosts}),
        "udp": dict(udp),
        "tcp_connections": sum(tcp.values()),
        "tcp_non_443": {k: v for k, v in tcp.items() if not k.endswith(":443")},
    }


def _path_template(path: str) -> str:
    # collapse ids so repeated calls group together
    path = re.sub(r"/[0-9a-f]{8}-[0-9a-f-]{27,}", "/{id}", path)
    return re.sub(r"/\d{3,}", "/{n}", path)


def _kb(n: int) -> str:
    return f"{n / 1024:.1f} KB" if n >= 1024 else f"{n} B"


def _counts(c: Counter[str], limit: int = 6) -> list[str]:
    items = [f"{k} ×{v}" for k, v in c.most_common(limit)]
    if len(c) > limit:
        items.append(f"… and {len(c) - limit} more")
    return items


def finding_row(f: dict[str, Any]) -> str:
    label = LABELS.get(f["rule"], f["rule"].split(".", 1)[-1].replace("_", " "))
    where = str(f.get("where", "?")).replace("credential", "credential header (likely a login token)")
    ctx = " (model context)" if f.get("class") in (MODEL_API, AUTH) and f["severity"] != "info" else ""
    return (
        f"{f['severity'].upper():<6} {label} ({f['preview']}) → {f['destination']}{ctx} "
        f"×{f['count']} [{f['encoding']} in {where}]"
    )


def _searched_note(s: Summary, prefix: str) -> str:
    if prefix == "file.":
        n = s.searched.get("file.sent")
        return f"none detected ({n} files indexed, ≥30% of lines)" if n is not None else "not checked"
    if prefix == "secret.":
        n = sum(v for k, v in s.searched.items() if k.startswith("secret."))
        return f"none detected ({n} patterns and .env values searched)" if n else "not checked"
    kinds = [k for k in s.searched if k.startswith(prefix)]
    if not kinds:
        return "none detected (nothing found locally to search for)" if s.schema >= 2 else "not checked"
    return f"none detected (searched: {', '.join(LABELS.get(k, k) for k in sorted(kinds))})"


def render(s: Summary, command: str = "") -> str:
    lines: list[str] = []
    elapsed = s.accounting.get("elapsed")
    head = f"wirecheck · {s.tool} · {s.mode} mode · {s.requests} requests · {len(s.hosts)} hosts"
    if elapsed:
        head += f" · {elapsed:.1f}s"
    lines.append(head)
    lines.append("")

    def section(name: str, rows: list[str]) -> None:
        for i, r in enumerate(rows or ["none"]):
            lines.append(f"  {name if i == 0 else '':<10} {r}")

    for title, prefix in CATEGORIES:
        found = [f for (rule, _, _), f in s.findings.items() if rule.startswith(prefix)]
        found.sort(key=lambda f: (RANK.get(f["severity"], 9), f["rule"], f["destination"]))
        section(title, [finding_row(f) for f in found[:12]] or [_searched_note(s, prefix)])
        if len(found) > 12:
            lines.append(f"  {'':<10} … and {len(found) - 12} more (wirecheck show --json)")

    c = first_call(s.model_calls)
    if c is not None:
        tok = (
            f"{c['input_tokens']:,} input tokens" if c.get("input_tokens") is not None else "input tokens n/a"
        )
        rows = [f"first model call ({c.get('model')}): {tok}", " · ".join(context_parts(c))]
        rows.append(f"{len(s.model_calls)} model call(s) in total")
        section("CONTEXT", rows)
    if s.ws_models:
        section("MODEL", _counts(s.ws_models))

    section(
        "TELEMETRY",
        _counts(s.by_class.get(TELEMETRY, Counter()) + s.by_class.get(ERROR_REPORTING, Counter())),
    )
    mcp = s.by_class.get(MCP, Counter())
    mcp_hosts = {k.split(" ")[0] for k in mcp}
    section(
        "MCP",
        [f"{sum(mcp.values())} calls to {len(mcp_hosts)} hosts: {', '.join(sorted(mcp_hosts))}"]
        if mcp
        else [],
    )
    section("MODEL API", _counts(s.by_class.get(MODEL_API, Counter())))
    section("CONFIG", _counts(s.by_class.get(CONFIG, Counter()) + s.by_class.get(UPDATE, Counter()), 4))
    section("UNKNOWN", _counts(s.by_class.get(UNKNOWN, Counter())))
    if s.tls_failed:
        section(
            "TLS",
            [
                f"{n}× client refused the wirecheck certificate for {sni} (content not visible)"
                for sni, n in s.tls_failed.most_common()
            ],
        )
    if s.incomplete:
        section(
            "NO REPLY", [f"{k} ×{v} (sent; no response recorded)" for k, v in s.incomplete.most_common(6)]
        )

    acc = s.accounting
    if s.mode == "strict":
        section("BYPASS", ["not possible by construction: the container's only route is the tunnel"])
    elif not acc.get("available", False):
        section("BYPASS", ["not checked: lsof not found"])
    elif s.bypass:
        rows = [
            f"{b['command'].split(' ')[0].rsplit('/', 1)[-1]} (pid {b['pid']}) → {b['remote']}"
            for b in s.bypass
        ]
        rows.append("content not visible in quick mode; rerun with --strict; details: wirecheck show --json")
        section("BYPASS", rows)
    else:
        section(
            "BYPASS",
            [
                f"none observed (sampled every {acc.get('interval', 0.2)} s, {acc.get('samples', 0)} "
                "samples; short-lived connections can be missed)"
            ],
        )
    net = s.network
    if net:
        rows = [f"DNS: {len(net['dns'])} name(s) resolved; {net['tcp_connections']} TCP connection(s)"]
        rows += [f"resolved, no HTTP request seen: {n}" for n in net["resolved_no_http"][:6]]
        rows += [f"UDP (not DNS) → {k} ×{v}" for k, v in sorted(net["udp"].items())[:6]]
        rows += [f"TCP, not port 443 → {k} ×{v}" for k, v in sorted(net["tcp_non_443"].items())[:6]]
        if len(rows) == 1:
            rows.append("no UDP besides DNS, no TCP outside port 443, every resolved name had HTTP traffic")
        section("NETWORK", rows)
    if s.local:
        section("LOCAL", [f"{len(s.local)} loopback connection(s) not via the proxy (local services)"])
    return "\n".join(lines)


def context_parts(c: dict[str, Any]) -> list[str]:
    if c.get("api") == "openai_responses":
        sent = c.get("key_bytes") or {}
        parts = []
        if "instructions" in sent or not sent:
            parts.append(f"instructions {_kb(c.get('instructions_bytes', 0))}")
        if c.get("system_msg_bytes"):
            parts.append(f"system/developer items {_kb(c['system_msg_bytes'])}")
        if "tools" in sent or not sent:
            parts.append(f"tools {_kb(c.get('tools_bytes', 0))} ({len(c.get('tool_names', []))})")
        else:
            parts.append("tools not in this request")
        parts += [
            f"input {_kb(c.get('input_bytes', 0))}",
            f"last user turn {_kb(c.get('last_user_bytes', 0))}",
        ]
        return parts
    parts = [f"system prompt {_kb(c.get('system_bytes', 0))}"]
    if c.get("system_msg_bytes"):
        parts.append(f"system messages {_kb(c['system_msg_bytes'])}")
    parts += [
        f"tools {_kb(c.get('tools_bytes', 0))} ({len(c.get('tool_names', []))})",
        f"history {_kb(c.get('history_bytes', 0))}",
        f"last user turn {_kb(c.get('last_user_bytes', 0))}",
    ]
    return parts


def to_json(s: Summary) -> dict[str, Any]:
    return {
        "tool": s.tool,
        "mode": s.mode,
        "schema": s.schema,
        "requests": s.requests,
        "hosts": sorted(s.hosts),
        "by_class": {k: dict(v) for k, v in s.by_class.items()},
        "endpoints": {
            k: {
                "class": e.cls,
                "count": e.count,
                "header_names": sorted(e.header_names),
                "user_agents": sorted(e.user_agents),
            }
            for k, e in sorted(s.endpoints.items())
        },
        "findings": sorted(
            s.findings.values(), key=lambda f: (RANK.get(f["severity"], 9), f["rule"], f["destination"])
        ),
        "searched": s.searched,
        "model_calls": s.model_calls,
        "incomplete": dict(s.incomplete),
        "ws_models": dict(s.ws_models),
        "tls_failed": dict(s.tls_failed),
        "bypass": s.bypass,
        "local": s.local,
        "accounting": {k: v for k, v in s.accounting.items() if k != "bypass"},
        "meta": s.meta,
        "network": s.network,
    }
