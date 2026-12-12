import base64
import json

import pytest

from wirecheck import anthropic
from wirecheck.accounting import is_loopback, is_proxy, parse_lsof
from wirecheck.classify import CONFIG, MCP, MODEL_API, TELEMETRY, UNKNOWN, classify
from wirecheck.identity import Identity, find
from wirecheck.redact import mask_value, redact_argv, redact_command, redact_headers, redact_path

EMAIL = Identity("account_email", "someone.example@example.org", "high")


@pytest.mark.parametrize("prefix", [b"", b"x", b"xy", b"xyz"])
def test_identity_found_in_base64_at_every_alignment(prefix: bytes) -> None:
    blob = b"header: " + base64.b64encode(prefix + EMAIL.value.encode() + b" trailing")
    (m,) = find([EMAIL], blob)
    assert m.encoding == "base64"


@pytest.mark.parametrize(
    ("blob", "encoding"),
    [
        (b'{"system": "user is SOMEONE.EXAMPLE@example.org"}', "plain"),
        (b"q=someone.example%40example.org", "url"),
        (json.dumps({"s": "a/someone.example@example.org/b"}).encode(), "plain"),
    ],
)
def test_identity_found_in_text_forms(blob: bytes, encoding: str) -> None:
    (m,) = find([EMAIL], blob)
    assert m.encoding == encoding
    assert m.preview == "s***@e***.org"
    assert EMAIL.value not in json.dumps(m.__dict__)


def test_identity_json_escaped_differs_from_plain() -> None:
    name = Identity("git_name", 'Ann "Q" Lee', "medium")
    (m,) = find([name], json.dumps({"author": name.value}).encode())
    assert m.encoding == "json_escaped"


def test_identity_absent() -> None:
    assert find([EMAIL], b'{"messages": [{"role": "user", "content": "hello"}]}') == []


def test_mask_value() -> None:
    assert mask_value("mario") == "m***"
    assert mask_value("a.b@host.example.com") == "a***@h***.com"


def test_redact_argv_hides_flag_values_and_tokens() -> None:
    argv = [
        "node",
        "server.js",
        "--access-token",
        "abc123",
        "--api-key=zzz",
        "sbp_" + "a" * 30,
        "--port",
        "80",
    ]
    out = redact_argv(argv)
    assert out == [
        "node",
        "server.js",
        "--access-token",
        "<secret>",
        "--api-key=<secret>",
        "<secret>",
        "--port",
        "80",
    ]


def test_redact_headers() -> None:
    h = redact_headers(
        [("Authorization", "Bearer x"), ("Cookie", "a=b"), ("User-Agent", "ua someone@ex.com")]
    )
    assert h["authorization"] == "<redacted>"
    assert h["cookie"] == "<redacted>"
    assert "someone@ex.com" not in h["user-agent"]


@pytest.mark.parametrize(
    ("host", "path", "body", "cls"),
    [
        ("api.anthropic.com", "/v1/messages", b"", MODEL_API),
        ("api.anthropic.com", "/api/event_logging/v2/batch", b"", TELEMETRY),
        ("http-intake.logs.us5.datadoghq.com", "/api/v2/logs", b"", TELEMETRY),
        ("api.anthropic.com", "/api/claude_cli/bootstrap", b"", CONFIG),
        ("mcp.example.com", "/v1/rpc", b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}', MCP),
        ("mcp.figma.com", "/mcp", b"", MCP),
        ("chatgpt.com", "/backend-api/codex/responses", b"", MODEL_API),
        ("ab.chatgpt.com", "/otlp/v1/metrics", b"", TELEMETRY),
        ("example.net", "/", b"", UNKNOWN),
    ],
)
def test_classify(host: str, path: str, body: bytes, cls: str) -> None:
    assert classify(host, path, body) == cls


def test_messages_request_breakdown() -> None:
    req = {
        "model": "claude-x",
        "system": [{"type": "text", "text": "S" * 1000}],
        "tools": [{"name": "Bash", "input_schema": {}}, {"name": "Read", "input_schema": {}}],
        "messages": [
            {"role": "user", "content": "first"},
            {"role": "assistant", "content": "reply"},
            {"role": "user", "content": "say OK"},
        ],
    }
    call = anthropic.decode_request(json.dumps(req).encode())
    assert call is not None
    assert call.model == "claude-x"
    assert call.tool_names == ["Bash", "Read"]
    assert call.system_bytes > 1000
    assert call.last_user_bytes == len(b'"say OK"')
    assert call.history_bytes > 0
    assert call.n_messages == 3


def test_messages_sse_usage() -> None:
    call = anthropic.MessagesCall()
    usage = {"input_tokens": 5, "cache_read_input_tokens": 30000, "cache_creation_input_tokens": 100}
    start = {"type": "message_start", "message": {"usage": usage}}
    delta = {"type": "message_delta", "usage": {"output_tokens": 3}}
    sse = f"event: message_start\ndata: {json.dumps(start)}\n\nevent: message_delta\ndata: {json.dumps(delta)}\n"
    anthropic.decode_response(call, sse.encode())
    assert call.input_tokens == 30105
    assert call.output_tokens == 3


def test_messages_json_usage_and_non_messages_body() -> None:
    call = anthropic.MessagesCall()
    anthropic.decode_response(call, b'{"usage": {"input_tokens": 12, "output_tokens": 4}}')
    assert (call.input_tokens, call.output_tokens) == (12, 4)
    assert anthropic.decode_request(b'{"events": []}') is None
    assert anthropic.decode_request(b"not json") is None


def test_parse_lsof_and_proxy_filter() -> None:
    out = "p101\nn127.0.0.1:5000->127.0.0.1:8080\nn*:3000\np202\nn10.0.0.2:5123->216.150.1.193:443\n"
    assert parse_lsof(out) == [(101, "127.0.0.1:8080"), (202, "216.150.1.193:443")]
    assert is_proxy("127.0.0.1:8080", 8080)
    assert not is_proxy("216.150.1.193:443", 8080)
    assert is_loopback("[::1]:9000")
    assert not is_loopback("216.150.1.193:443")


def test_redact_path_and_home() -> None:
    assert redact_path("/api/eval/sdk-zAZezfDKGoZuXXKe") == "/api/eval/{key}"
    assert redact_path("/v1/messages") == "/v1/messages"
    assert redact_path("/files/00000000-9268-81f7-8926-83f58a34537f/raw") == "/files/{id}/raw"
    from pathlib import Path

    assert str(Path.home()) not in redact_command(f"node {Path.home()}/.npm/x/server.js --token abc")


def test_messages_system_role_inside_messages_is_separated() -> None:
    req = {
        "model": "m",
        "system": "short",
        "messages": [{"role": "user", "content": "say OK"}, {"role": "system", "content": "X" * 5000}],
    }
    call = anthropic.decode_request(json.dumps(req).encode())
    assert call is not None
    assert call.system_msg_bytes > 5000
    assert call.history_bytes == 0
    assert call.last_user_bytes == len(b'"say OK"')
    assert set(call.key_bytes) == {"model", "system", "messages"}
