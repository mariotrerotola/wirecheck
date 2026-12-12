"""Decoder for the OpenAI Responses API as sent by the Codex CLI (HTTP JSON, SSE stream, WebSocket).

Produces a context breakdown: bytes per part of the request (measured) and token counts from the
API's own usage report (measured). Splitting tokens across parts would be an estimate, so it is not done.

Byte convention: the size of a value is the length of its compact UTF-8 JSON encoding,
``len(json.dumps(x, ensure_ascii=False, separators=(",", ":")).encode())``. An absent value counts 0.

Accepted request shapes:
  (a) a plain Responses request object; it must have an ``input`` key,
  (b) the WebSocket form ``{"type": "response.create", ...fields...}`` (the envelope ``type`` is not
      counted as a field),
  (c) ``{"type": "response.create", "response": {...fields...}}``.
The same fields decode to equal results in all three shapes.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

_CREATE = "response.create"
_COMPLETED = "response.completed"
_SYSTEM_ROLES = ("system", "developer")


@dataclass
class ResponsesCall:
    model: str | None = None
    reasoning_effort: str | None = None
    instructions_bytes: int = 0
    tools_bytes: int = 0
    tool_names: list[str] = field(default_factory=list)
    input_bytes: int = 0  # the whole `input` value
    item_bytes: list[tuple[str, int]] = field(default_factory=list)  # (role or type, bytes) per input item
    system_msg_bytes: int = 0  # input items with role "system" or "developer"
    last_user_bytes: int = 0  # the last input item with role "user"
    key_bytes: dict[str, int] = field(default_factory=dict)  # every top-level field, measured
    input_tokens: int | None = None  # as reported by the API; already includes cached tokens
    cached_tokens: int | None = None
    output_tokens: int | None = None
    warmup: bool = False  # "generate": false: a prewarm request that produces no output


def _size(x: Any) -> int:
    if x is None:
        return 0
    text = json.dumps(x, ensure_ascii=False, separators=(",", ":"))
    return len(text.encode("utf-8", "surrogatepass"))


def _fields(obj: Any) -> dict[str, Any] | None:
    """Return the request fields of one of the accepted shapes, else None."""
    if not isinstance(obj, dict):
        return None
    if "type" not in obj:
        return obj if "input" in obj else None
    if obj["type"] != _CREATE:
        return None
    inner = obj.get("response")
    if isinstance(inner, dict):
        return inner
    return {k: v for k, v in obj.items() if k != "type"}


def _tool_name(tool: Any) -> str:
    if not isinstance(tool, dict):
        return "?"
    name = tool.get("name")
    if isinstance(name, str):
        return name
    fn = tool.get("function")
    if isinstance(fn, dict) and isinstance(fn.get("name"), str):
        return str(fn["name"])
    kind = tool.get("type")
    return kind if isinstance(kind, str) else "?"


def _label(item: Any) -> str:
    if not isinstance(item, dict):
        return "?"
    role = item.get("role")
    if isinstance(role, str):
        return role
    kind = item.get("type")
    return kind if isinstance(kind, str) else "?"


def decode_request(body: bytes) -> ResponsesCall | None:
    try:
        req = _fields(json.loads(body))
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None
    if req is None:
        return None
    call = ResponsesCall()
    model = req.get("model")
    call.model = model if isinstance(model, str) else None
    reasoning = req.get("reasoning")
    if isinstance(reasoning, dict) and isinstance(reasoning.get("effort"), str):
        call.reasoning_effort = reasoning["effort"]
    call.key_bytes = {k: _size(v) for k, v in req.items()}
    call.warmup = req.get("generate") is False
    call.instructions_bytes = call.key_bytes.get("instructions", 0)
    call.tools_bytes = call.key_bytes.get("tools", 0)
    call.input_bytes = call.key_bytes.get("input", 0)
    tools = req.get("tools")
    if isinstance(tools, list):
        call.tool_names = [_tool_name(t) for t in tools]
    inp = req.get("input")
    if isinstance(inp, str):
        call.item_bytes = [("user", _size(inp))]
    elif isinstance(inp, list):
        call.item_bytes = [(_label(item), _size(item)) for item in inp]
    for label, size in call.item_bytes:
        if label in _SYSTEM_ROLES:
            call.system_msg_bytes += size
        elif label == "user":
            call.last_user_bytes = size
    return call


def _count(x: Any) -> int | None:
    return x if isinstance(x, int) and not isinstance(x, bool) else None


def _apply_usage(call: ResponsesCall, usage: Any) -> bool:
    """Copy token counts from a Responses `usage` object. Returns True if any count was set."""
    if not isinstance(usage, dict):
        return False
    found = False
    for attr, value in (
        ("input_tokens", usage.get("input_tokens")),
        ("output_tokens", usage.get("output_tokens")),
    ):
        n = _count(value)
        if n is not None:
            setattr(call, attr, n)
            found = True
    details = usage.get("input_tokens_details")
    if isinstance(details, dict):
        n = _count(details.get("cached_tokens"))
        if n is not None:
            call.cached_tokens = n
            found = True
    return found


def _apply_event(call: ResponsesCall, event: Any) -> bool:
    """Apply a `response.completed` event (SSE data or WebSocket frame). Returns True if usage was set."""
    if not isinstance(event, dict) or event.get("type") != _COMPLETED:
        return False
    resp = event.get("response")
    return isinstance(resp, dict) and _apply_usage(call, resp.get("usage"))


def usage_from_ws_frame(call: ResponsesCall, frame: bytes) -> bool:
    """Apply one downstream WebSocket frame. Returns True if it carried usage and set it."""
    try:
        event = json.loads(frame)
    except (ValueError, UnicodeDecodeError, RecursionError):
        return False
    return _apply_event(call, event)


def decode_response(call: ResponsesCall, body: bytes) -> None:
    text = body.decode("utf-8", "replace")
    if text.lstrip().startswith("{"):
        try:
            resp = json.loads(text)
        except (ValueError, RecursionError):
            return
        if isinstance(resp, dict) and not _apply_event(call, resp):
            _apply_usage(call, resp.get("usage"))
        return
    # SSE: the response.completed event carries the final usage
    for line in text.splitlines():
        if not line.startswith("data:"):
            continue
        try:
            event = json.loads(line[5:].strip())
        except (ValueError, RecursionError):
            continue
        _apply_event(call, event)
