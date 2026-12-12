"""What changed between two sessions (two tool versions on the same task, or two setups).

Sessions are aligned by endpoint ("host path-template") and compared on: hosts, endpoints and their
class, header names and User-Agent values per endpoint, finding types per destination, the first model
call's context (sizes, tool list, input tokens) and bypassing processes. Counts that differ only because
a run was longer are not reported as changes; presence is.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class Diff:
    a: str
    b: str
    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    changed: list[str] = field(default_factory=list)

    @property
    def empty(self) -> bool:
        return not (self.added or self.removed or self.changed)

    def to_json(self) -> dict[str, Any]:
        return {
            "a": self.a,
            "b": self.b,
            "added": self.added,
            "removed": self.removed,
            "changed": self.changed,
        }


def _first_call(d: dict[str, Any]) -> dict[str, Any] | None:
    calls = d.get("model_calls") or []
    return min(calls, key=lambda c: c.get("t", 0)) if calls else None


def _pct(old: int, new: int) -> str:
    return f"{(new - old) / old:+.0%}" if old else "new"


def compare(a: dict[str, Any], b: dict[str, Any], *, size_threshold: float = 0.10) -> Diff:
    out = Diff(a.get("tool", "?"), b.get("tool", "?"))
    ea, eb = a.get("endpoints") or {}, b.get("endpoints") or {}
    for k in sorted(set(eb) - set(ea)):
        out.added.append(f"endpoint {k} [{eb[k].get('class')}]")
    for k in sorted(set(ea) - set(eb)):
        out.removed.append(f"endpoint {k} [{ea[k].get('class')}]")
    for k in sorted(set(ea) & set(eb)):
        x, y = ea[k], eb[k]
        if x.get("class") != y.get("class"):
            out.changed.append(f"endpoint {k}: class {x.get('class')} → {y.get('class')}")
        new_h = sorted(set(y.get("header_names", [])) - set(x.get("header_names", [])))
        gone_h = sorted(set(x.get("header_names", [])) - set(y.get("header_names", [])))
        if new_h:
            out.added.append(f"headers on {k}: {', '.join(new_h)}")
        if gone_h:
            out.removed.append(f"headers on {k}: {', '.join(gone_h)}")
        ua_x, ua_y = set(x.get("user_agents", [])), set(y.get("user_agents", []))
        if ua_x and ua_y and ua_x != ua_y:
            out.changed.append(f"user-agent on {k}: {' | '.join(sorted(ua_x))} → {' | '.join(sorted(ua_y))}")

    def finding_keys(d: dict[str, Any]) -> dict[tuple[str, str], dict[str, Any]]:
        return {(f["rule"], f["destination"]): f for f in d.get("findings") or []}

    fa, fb = finding_keys(a), finding_keys(b)
    for k in sorted(set(fb) - set(fa)):
        f = fb[k]
        out.added.append(f"finding {f['severity'].upper()} {k[0]} → {k[1]}")
    for k in sorted(set(fa) - set(fb)):
        out.removed.append(f"finding {k[0]} → {k[1]}")
    for k in sorted(set(fa) & set(fb)):
        if fa[k]["severity"] != fb[k]["severity"]:
            out.changed.append(f"finding {k[0]} → {k[1]}: {fa[k]['severity']} → {fb[k]['severity']}")

    ca, cb = _first_call(a), _first_call(b)
    if ca and cb:
        for key in ("system_bytes", "system_msg_bytes", "tools_bytes", "instructions_bytes", "input_tokens"):
            old, new = ca.get(key), cb.get(key)
            if not (isinstance(old, int) and isinstance(new, int)) or old == new:
                continue
            if not old or abs(new - old) / old >= size_threshold:
                out.changed.append(f"context {key}: {old:,} → {new:,} ({_pct(old, new)})")
        ta, tb = set(ca.get("tool_names") or []), set(cb.get("tool_names") or [])
        if tb - ta:
            out.added.append(f"model tools: {', '.join(sorted(tb - ta))}")
        if ta - tb:
            out.removed.append(f"model tools: {', '.join(sorted(ta - tb))}")
        if ca.get("model") != cb.get("model"):
            out.changed.append(f"model: {ca.get('model')} → {cb.get('model')}")

    def bypassers(d: dict[str, Any]) -> set[str]:
        return {str(x.get("command", "?")).split(" ")[0].rsplit("/", 1)[-1] for x in d.get("bypass") or []}

    ba, bb = bypassers(a), bypassers(b)
    if bb - ba:
        out.added.append(f"bypassing processes: {', '.join(sorted(bb - ba))}")
    if ba - bb:
        out.removed.append(f"bypassing processes: {', '.join(sorted(ba - bb))}")
    return out


def render(d: Diff) -> str:
    lines = [f"wirecheck diff · {d.a} → {d.b}", ""]
    for mark, items in (("+", d.added), ("-", d.removed), ("~", d.changed)):
        lines += [f"  {mark} {item}" for item in items]
    if d.empty:
        lines.append("  no differences detected in endpoints, headers, findings, context or bypass")
    return "\n".join(lines)
