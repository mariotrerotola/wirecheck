"""Decoder for the Anthropic Messages API (request JSON, response JSON or SSE stream).

Produces a context breakdown: bytes per part of the request (measured) and input tokens from the
API's own usage report (measured). Splitting tokens across parts would be an estimate, so it is not done.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any


@dataclass
class MessagesCall:
    model: str = ""
    system_bytes: int = 0
    tools_bytes: int = 0
    tool_names: list[str] = field(default_factory=list)
    system_msg_bytes: int = 0  # messages with role "system" inside the messages array
    history_bytes: int = 0  # user/assistant messages other than the last user turn
    last_user_bytes: int = 0
    n_messages: int = 0
    key_bytes: dict[str, int] = field(default_factory=dict)  # every top-level field, measured
    message_bytes: list[tuple[str, int]] = field(default_factory=list)  # (role, bytes) per message
    input_tokens: int | None = None  # uncached + cache read + cache write, as reported by the API
    output_tokens: int | None = None
    system_sha256: str = ""  # changes with dynamic content (date, cwd, git status), so informative only
    tools_sha256: str = ""


def _size(x: Any) -> int:
    return len(json.dumps(x, ensure_ascii=False).encode()) if x is not None else 0


def _digest(x: Any) -> str:
    return hashlib.sha256(json.dumps(x, sort_keys=True).encode()).hexdigest()[:16] if x else ""


def decode_request(body: bytes) -> MessagesCall | None:
    try:
        req = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(req, dict) or "messages" not in req:
        return None
    msgs = req.get("messages") or []
    call = MessagesCall(model=str(req.get("model", "")), n_messages=len(msgs))
    call.key_bytes = {k: _size(v) for k, v in req.items()}
    call.message_bytes = [(str(m.get("role", "?")), _size(m)) for m in msgs if isinstance(m, dict)]
    call.system_bytes = _size(req.get("system"))
    tools = req.get("tools") or []
    call.tools_bytes = _size(tools)
    call.tool_names = [str(t.get("name", "?")) for t in tools if isinstance(t, dict)]
    call.system_sha256 = _digest(req.get("system"))
    call.tools_sha256 = _digest(tools)
    roles = [m.get("role") if isinstance(m, dict) else None for m in msgs]
    last_user = max((i for i, r in enumerate(roles) if r == "user"), default=-1)
    for i, (role, size) in enumerate(call.message_bytes):
        if i == last_user:
            call.last_user_bytes = _size(msgs[i].get("content"))
        elif role == "system":
            call.system_msg_bytes += size
        else:
            call.history_bytes += size
    return call


def _apply_usage(call: MessagesCall, usage: dict[str, Any]) -> None:
    keys = ("input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens")
    if any(k in usage for k in keys):
        call.input_tokens = sum(int(usage.get(k) or 0) for k in keys)
    if "output_tokens" in usage:
        call.output_tokens = int(usage["output_tokens"] or 0)


def decode_response(call: MessagesCall, body: bytes) -> None:
    text = body.decode("utf-8", "replace")
    if text.lstrip().startswith("{"):
        try:
            resp = json.loads(text)
        except ValueError:
            return
        if isinstance(resp, dict) and isinstance(resp.get("usage"), dict):
            _apply_usage(call, resp["usage"])
        return
    # SSE: message_start carries input usage, message_delta carries final output usage
    for line in text.splitlines():
        if not line.startswith("data:"):
            continue
        try:
            ev = json.loads(line[5:].strip())
        except ValueError:
            continue
        if ev.get("type") == "message_start":
            usage = (ev.get("message") or {}).get("usage") or {}
            _apply_usage(call, usage)
        elif ev.get("type") == "message_delta" and isinstance(ev.get("usage"), dict):
            out = ev["usage"].get("output_tokens")
            if out is not None:
                call.output_tokens = int(out)
