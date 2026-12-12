import json
from typing import Any

import pytest

from wirecheck import openai_responses as oai

DEV_ITEM = {"type": "message", "role": "developer", "content": [{"type": "input_text", "text": "dev"}]}
DEV_ITEM_JSON = '{"type":"message","role":"developer","content":[{"type":"input_text","text":"dev"}]}'
SYS_ITEM = {"role": "system", "content": "sys"}
SYS_ITEM_JSON = '{"role":"system","content":"sys"}'
LAST_USER = {"type": "message", "role": "user", "content": "è più"}
LAST_USER_JSON = '{"type":"message","role":"user","content":"è più"}'

REQ: dict[str, Any] = {
    "model": "gpt-5-codex",
    "instructions": "Be brief.",
    "input": [
        DEV_ITEM,
        {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "first"}]},
        {"type": "function_call", "name": "shell", "arguments": "{}", "call_id": "c1"},
        {"type": "function_call_output", "call_id": "c1", "output": "ok"},
        SYS_ITEM,
        LAST_USER,
    ],
    "tools": [
        {"type": "function", "name": "shell", "parameters": {}},
        {"type": "function", "function": {"name": "apply_patch"}},
        {"type": "web_search"},
    ],
    "reasoning": {"effort": "high", "summary": "auto"},
    "stream": True,
}


def _encode(obj: Any) -> bytes:
    return json.dumps(obj).encode()  # default separators on the wire: sizes must not depend on them


def _decode(obj: Any) -> oai.ResponsesCall:
    call = oai.decode_request(_encode(obj))
    assert call is not None
    return call


def test_plain_request_breakdown() -> None:
    call = _decode(REQ)
    assert call.model == "gpt-5-codex"
    assert call.reasoning_effort == "high"
    assert call.instructions_bytes == len(b'"Be brief."')
    assert call.tool_names == ["shell", "apply_patch", "web_search"]
    assert call.tools_bytes == call.key_bytes["tools"] > 0
    assert set(call.key_bytes) == {"model", "instructions", "input", "tools", "reasoning", "stream"}
    assert call.key_bytes["stream"] == len(b"true")
    assert call.key_bytes["model"] == len(b'"gpt-5-codex"')


def test_item_labels_and_byte_sums() -> None:
    call = _decode(REQ)
    labels = [label for label, _ in call.item_bytes]
    assert labels == ["developer", "user", "function_call", "function_call_output", "system", "user"]
    assert call.input_bytes == call.key_bytes["input"]
    sizes = [size for _, size in call.item_bytes]
    # compact array: items + one comma between each pair + two brackets
    assert call.input_bytes == sum(sizes) + (len(sizes) - 1) + 2
    assert call.item_bytes[3] == (
        "function_call_output",
        len(b'{"type":"function_call_output","call_id":"c1","output":"ok"}'),
    )


def test_system_developer_and_last_user_bytes() -> None:
    call = _decode(REQ)
    assert call.system_msg_bytes == len(DEV_ITEM_JSON.encode()) + len(SYS_ITEM_JSON.encode())
    assert call.last_user_bytes == len(LAST_USER_JSON.encode())
    assert len(LAST_USER_JSON.encode()) > len(LAST_USER_JSON)  # non-ASCII counted as UTF-8 bytes


def test_role_wins_over_type_for_message_items() -> None:
    call = _decode(
        {"input": [{"type": "message", "role": "assistant", "content": "x"}, {"type": "reasoning"}]}
    )
    assert [label for label, _ in call.item_bytes] == ["assistant", "reasoning"]
    assert call.last_user_bytes == 0


def test_non_dict_items_still_listed() -> None:
    call = _decode({"input": [42, {"role": "user", "content": "a"}, None]})
    assert [label for label, _ in call.item_bytes] == ["?", "user", "?"]
    assert call.last_user_bytes == len(b'{"role":"user","content":"a"}')


@pytest.mark.parametrize(
    "wrapped",
    [
        {"type": "response.create", **REQ},
        {"type": "response.create", "response": REQ},
    ],
    ids=["ws_flat", "ws_nested"],
)
def test_websocket_shapes_decode_like_plain(wrapped: dict[str, Any]) -> None:
    assert _decode(wrapped) == _decode(REQ)


def test_ws_create_without_input_is_accepted() -> None:
    call = _decode({"type": "response.create", "model": "m"})
    assert call.model == "m"
    assert call.input_bytes == 0
    assert call.item_bytes == []


def test_string_input_is_one_user_item() -> None:
    call = _decode({"model": "m", "input": "say OK"})
    assert call.item_bytes == [("user", len(b'"say OK"'))]
    assert call.input_bytes == call.key_bytes["input"] == len(b'"say OK"')
    assert call.last_user_bytes == len(b'"say OK"')


@pytest.mark.parametrize(
    ("tool", "name"),
    [
        ({"type": "function", "name": "shell"}, "shell"),
        ({"type": "function", "function": {"name": "apply_patch"}}, "apply_patch"),
        ({"type": "local_shell"}, "local_shell"),
        ({"type": "function", "function": {"name": 3}}, "function"),
        ({}, "?"),
        ("not a tool", "?"),
    ],
)
def test_tool_name_variants(tool: Any, name: str) -> None:
    assert _decode({"input": [], "tools": [tool]}).tool_names == [name]


def test_missing_optional_fields() -> None:
    call = _decode({"input": []})
    assert call.model is None
    assert call.reasoning_effort is None
    assert (call.instructions_bytes, call.tools_bytes, call.input_bytes) == (0, 0, 2)
    assert call.tool_names == []
    assert _decode({"input": [], "model": 5, "reasoning": "high"}).model is None


@pytest.mark.parametrize(
    "body",
    [
        b"not json",
        b"\xff\xfe\x00",
        b"[]",
        b'"input"',
        b"null",
        b'{"model": "m"}',
        b'{"messages": [{"role": "user", "content": "hi"}]}',
        b'{"type": "response.cancel", "input": []}',
        b'{"type": "session.update", "response": {"input": []}}',
        b"[" * 100000,
    ],
)
def test_rejections(body: bytes) -> None:
    assert oai.decode_request(body) is None


def test_json_response_usage() -> None:
    call = oai.ResponsesCall()
    body = {
        "id": "resp_1",
        "usage": {"input_tokens": 1200, "output_tokens": 7, "input_tokens_details": {"cached_tokens": 1024}},
    }
    oai.decode_response(call, _encode(body))
    assert (call.input_tokens, call.cached_tokens, call.output_tokens) == (1200, 1024, 7)


def test_json_response_without_cache_details() -> None:
    call = oai.ResponsesCall()
    oai.decode_response(call, b'{"usage": {"input_tokens": 5, "output_tokens": 1}}')
    assert (call.input_tokens, call.cached_tokens, call.output_tokens) == (5, None, 1)


def test_sse_usage_from_completed_event() -> None:
    call = oai.ResponsesCall()
    created = {"type": "response.created", "response": {"usage": None}}
    delta = {"type": "response.output_text.delta", "delta": "OK"}
    usage = {"input_tokens": 9000, "input_tokens_details": {"cached_tokens": 8000}, "output_tokens": 3}
    done = {"type": "response.completed", "response": {"id": "r", "usage": usage}}
    sse = "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in (created, delta, done))
    oai.decode_response(call, (sse + "data: [DONE]\n").encode())
    assert (call.input_tokens, call.cached_tokens, call.output_tokens) == (9000, 8000, 3)


def test_ws_frame_usage() -> None:
    call = oai.ResponsesCall()
    usage = {"input_tokens": 50, "output_tokens": 2, "input_tokens_details": {"cached_tokens": 0}}
    assert not oai.usage_from_ws_frame(call, b'{"type": "response.output_text.delta", "delta": "x"}')
    assert (call.input_tokens, call.cached_tokens, call.output_tokens) == (None, None, None)
    assert oai.usage_from_ws_frame(
        call, _encode({"type": "response.completed", "response": {"usage": usage}})
    )
    assert (call.input_tokens, call.cached_tokens, call.output_tokens) == (50, 0, 2)


def test_single_ws_frame_as_response_body() -> None:
    call = oai.ResponsesCall()
    frame = {"type": "response.completed", "response": {"usage": {"input_tokens": 4, "output_tokens": 1}}}
    oai.decode_response(call, _encode(frame))
    assert (call.input_tokens, call.output_tokens) == (4, 1)


@pytest.mark.parametrize(
    "frame",
    [
        b"",
        b"not json",
        b"\xff\xfe",
        b"123",
        b'{"type": "response.completed"}',
        b'{"type": "response.completed", "response": null}',
        b'{"type": "response.completed", "response": {"usage": null}}',
        b'{"type": "response.completed", "response": {"usage": {}}}',
        b'{"type": "response.completed", "response": {"usage": {"input_tokens": "9", "output_tokens": true}}}',
    ],
)
def test_ws_frame_without_usable_usage(frame: bytes) -> None:
    call = oai.ResponsesCall()
    assert oai.usage_from_ws_frame(call, frame) is False
    assert (call.input_tokens, call.cached_tokens, call.output_tokens) == (None, None, None)


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"{not json",
        b"\xff\xfe\x00",
        b'{"usage": null}',
        b'{"usage": {"input_tokens": "12", "input_tokens_details": "x"}}',
        b"data: 123\ndata: [DONE]\ndata: {bad\ndata: null\n",
        b'data: {"type": "response.completed", "response": "x"}\n',
        b'data: {"type": "response.completed", "response": {"usage": {"input_tokens_details": null}}}\n',
        b"[" * 100000,
    ],
)
def test_malformed_response_bodies_do_not_raise(body: bytes) -> None:
    call = oai.ResponsesCall()
    oai.decode_response(call, body)
    assert (call.input_tokens, call.cached_tokens, call.output_tokens) == (None, None, None)


def test_prewarm_request_is_marked_warmup() -> None:
    call = oai.decode_request(json.dumps({"model": "m", "input": [], "generate": False}).encode())
    assert call is not None and call.warmup
    call = oai.decode_request(json.dumps({"model": "m", "input": "hi"}).encode())
    assert call is not None and not call.warmup
