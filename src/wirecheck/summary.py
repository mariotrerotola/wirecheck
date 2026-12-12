"""Turn a session's redacted events into the end-of-run summary.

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
from .classify import CONFIG, ERROR_REPORTING, MCP, MODEL_API, TELEMETRY, UNKNOWN, UPDATE

TOOL_UA = re.compile(r"(claude-cli|claude-code|codex_cli_rs|codex-cli|codex)/([\w.\-]+)", re.I)


@dataclass
class Summary:
    tool: str = "unknown tool"
    requests: int = 0
    hosts: set[str] = field(default_factory=set)
    by_class: dict[str, Counter[str]] = field(default_factory=lambda: defaultdict(Counter))
    identity: dict[tuple[str, str], dict[str, Any]] = field(default_factory=dict)
    identity_kinds_searched: list[str] = field(default_factory=list)
    model_calls: list[dict[str, Any]] = field(default_factory=list)
    incomplete: Counter[str] = field(default_factory=Counter)
    ws_models: Counter[str] = field(default_factory=Counter)
    tls_failed: Counter[str] = field(default_factory=Counter)
    bypass: list[dict[str, Any]] = field(default_factory=list)
    local: list[dict[str, Any]] = field(default_factory=list)
    accounting: dict[str, Any] = field(default_factory=dict)


def load(session_dir: Path) -> Summary:
    s = Summary()
    events = session_dir / "events.jsonl"
    for line in events.read_text().splitlines() if events.exists() else []:
        ev = json.loads(line)
        kind = ev.get("kind")
        if kind == "identities":
            s.identity_kinds_searched = ev.get("kinds", [])
        elif kind == "http":
            s.requests += 1
            s.hosts.add(ev["host"])
            s.by_class[ev["class"]][f"{ev['host']} {_path_template(ev['path'])}"] += 1
            ua = (ev.get("headers") or {}).get("user-agent", "")
            m = TOOL_UA.search(ua)
            if m and s.tool == "unknown tool":
                s.tool = f"{m.group(1)} {m.group(2)}"
            for idm in ev.get("identity", []):
                key = (idm["kind"], f"{ev['host']} {_path_template(ev['path'])}")
                entry = s.identity.setdefault(key, {**idm, "count": 0, "class": ev["class"]})
                entry["count"] += 1
            if "messages" in ev:
                s.model_calls.append({**ev["messages"], "t": ev.get("t", 0)})
            if ev.get("error"):
                s.incomplete[f"{ev['host']} {ev['path']}"] += 1
        elif kind == "ws_start":
            s.hosts.add(ev["host"])
            s.by_class[ev["class"]][f"{ev['host']} {ev['path']} (websocket)"] += 1
        elif kind == "ws_up":
            if ev.get("model"):
                s.ws_models[f"{ev['model']} (reasoning: {ev.get('reasoning_effort') or 'n/a'})"] += 1
            for idm in ev.get("identity", []):
                key = (idm["kind"], f"{ev['host']} (websocket)")
                entry = s.identity.setdefault(key, {**idm, "count": 0, "class": MODEL_API})
                entry["count"] += 1
        elif kind == "tls_failed":
            s.tls_failed[ev.get("sni") or "?"] += 1
    acct_file = session_dir / "accounting.json"
    if acct_file.exists():
        s.accounting = json.loads(acct_file.read_text())
        for b in s.accounting.get("bypass", []):
            (s.local if is_loopback(b["remote"]) else s.bypass).append(b)
    return s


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


def render(s: Summary, command: str = "") -> str:
    lines: list[str] = []
    elapsed = s.accounting.get("elapsed")
    head = f"wirecheck · {s.tool} · quick mode · {s.requests} requests · {len(s.hosts)} hosts"
    if elapsed:
        head += f" · {elapsed:.1f}s"
    lines.append(head)
    lines.append("")

    def section(name: str, rows: list[str]) -> None:
        for i, r in enumerate(rows or ["none"]):
            lines.append(f"  {name if i == 0 else '':<10} {r}")

    # identity
    if s.identity:
        rank = {"high": 0, "medium": 1, "low": 2}

        def ident_row(dest: str, v: dict[str, Any]) -> str:
            where = str(v.get("where", "?")).replace("credential", "credential header (likely a login token)")
            kind = v["kind"].replace("_", " ")
            return f"{kind} ({v['preview']}) → {dest} ×{v['count']} [{v['encoding']} in {where}]"

        rows = [
            ident_row(dest, v)
            for (_, dest), v in sorted(s.identity.items(), key=lambda kv: rank.get(kv[1]["severity"], 3))
        ]
    else:
        rows = [
            f"none detected (searched: {', '.join(s.identity_kinds_searched) or 'nothing found locally'})"
        ]
    section("IDENTITY", rows)

    # context
    if s.model_calls:
        c = min(s.model_calls, key=lambda m: m.get("t", 0))  # first sent, not first finished
        tok = (
            f"{c['input_tokens']:,} input tokens" if c.get("input_tokens") is not None else "input tokens n/a"
        )
        parts = [f"system prompt {_kb(c['system_bytes'])}"]
        if c.get("system_msg_bytes"):
            parts.append(f"system messages {_kb(c['system_msg_bytes'])}")
        parts += [
            f"tools {_kb(c['tools_bytes'])} ({len(c['tool_names'])})",
            f"history {_kb(c['history_bytes'])}",
            f"last user turn {_kb(c['last_user_bytes'])}",
        ]
        rows = [
            f"first model call ({c['model']}): {tok}",
            " · ".join(parts),
            f"{len(s.model_calls)} model call(s) in total",
        ]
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
    if not acc.get("available", False):
        section("BYPASS", ["not checked: lsof not found"])
    elif s.bypass:
        rows = [
            f"{b['command'].split(' ')[0].rsplit('/', 1)[-1]} (pid {b['pid']}) → {b['remote']}"
            for b in s.bypass
        ]
        rows.append("content not visible in quick mode; commands: wirecheck show --json")
        section("BYPASS", rows)
    else:
        section(
            "BYPASS",
            [
                f"none observed (sampled every {acc.get('interval', 0.2)} s, {acc.get('samples', 0)} "
                "samples; short-lived connections can be missed)"
            ],
        )
    if s.local:
        section("LOCAL", [f"{len(s.local)} loopback connection(s) not via the proxy (local services)"])
    return "\n".join(lines)


def to_json(s: Summary) -> dict[str, Any]:
    return {
        "tool": s.tool,
        "requests": s.requests,
        "hosts": sorted(s.hosts),
        "by_class": {k: dict(v) for k, v in s.by_class.items()},
        "identity": [{"destination": dest, **v} for (_, dest), v in s.identity.items()],
        "identity_kinds_searched": s.identity_kinds_searched,
        "model_calls": s.model_calls,
        "incomplete": dict(s.incomplete),
        "ws_models": dict(s.ws_models),
        "tls_failed": dict(s.tls_failed),
        "bypass": s.bypass,
        "local": s.local,
        "accounting": {k: v for k, v in s.accounting.items() if k != "bypass"},
    }
