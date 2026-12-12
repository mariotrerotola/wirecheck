"""mitmproxy addon loaded by `mitmdump -s`. Decodes and detects inside the proxy process and writes
only redacted events: no request or response body ever reaches disk.

Every request is analysed when it is sent; its event is written when the response arrives, when the
flow fails, or at shutdown (marked incomplete), so a request without a response is still reported.

Event schema 2: a `session` record first, then `http`, `ws_start`, `ws_up`, `ws_usage`, `tls_failed`.
Every stored string that could carry a known value (headers, paths) is scrubbed first.

Environment (set by the launcher): WIRECHECK_EVENTS (output path), WIRECHECK_CWD (agent's directory),
optionally WIRECHECK_IDENTITIES_FILE (strict mode: the host's identities, JSON).
"""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any

from mitmproxy import http, tls

from wirecheck import anthropic, openai_responses
from wirecheck.classify import MODEL_API, classify
from wirecheck.detect import Detector
from wirecheck.redact import SECRET_HEADER, redact_headers, redact_path

SCHEMA = 2
SAFE_HEADERS = (
    "user-agent",
    "content-type",
    "x-app",
    "anthropic-version",
    "anthropic-beta",
    "x-stainless-lang",
    "originator",
    "openai-beta",
    "version",
)


class Capture:
    def __init__(self) -> None:
        self.out = Path(os.environ["WIRECHECK_EVENTS"])
        cwd = os.environ.get("WIRECHECK_CWD")
        environ = None
        if os.environ.get("WIRECHECK_SKIP_ENV"):  # strict mode: the agent's environment is not ours
            environ = {k: v for k, v in os.environ.items() if k.startswith("WIRECHECK_")}
        self.det = Detector(Path(cwd) if cwd else None, environ=environ)
        self.lock = threading.Lock()
        self.pending: dict[str, dict[str, Any]] = {}
        self.calls: dict[str, Any] = {}
        self.ws: dict[str, dict[str, Any]] = {}
        self.write(
            {
                "kind": "session",
                "schema": SCHEMA,
                "searched": self.det.searched,
                "files_truncated": self.det.files.truncated,
            }
        )

    def write(self, rec: dict[str, Any]) -> None:
        rec.setdefault("t", time.time())
        line = json.dumps(rec, ensure_ascii=False)
        with self.lock, self.out.open("a") as f:
            f.write(line + "\n")

    def request(self, flow: http.HTTPFlow) -> None:
        req = flow.request
        body = req.get_content(strict=False) or b""
        raw_path = req.path.split("?")[0]
        cls = classify(req.pretty_host, raw_path, body)
        header_pairs: list[tuple[str, str]] = list(req.headers.items())  # type: ignore[no-untyped-call]
        cred = "\n".join(f"{k}: {v}" for k, v in header_pairs if SECRET_HEADER.search(k)).encode()
        plain = "\n".join(f"{k}: {v}" for k, v in header_pairs if not SECRET_HEADER.search(k)).encode()
        safe = {k: self.det.scrub(v) for k, v in redact_headers(header_pairs).items() if k in SAFE_HEADERS}
        self.pending[flow.id] = {
            "kind": "http",
            "t": req.timestamp_start,
            "method": req.method,
            "host": req.pretty_host,
            "path": self.det.scrub(redact_path(raw_path))[:200],
            "class": cls,
            "req_bytes": len(body),
            "headers": safe,
            "header_names": sorted({k.lower() for k, _ in header_pairs}),
            "findings": self.det.findings(
                cls,
                [("url", req.pretty_url.encode()), ("header", plain), ("credential", cred), ("body", body)],
            ),
        }
        if cls == MODEL_API:
            decoded = self._decode(raw_path, body)
            if decoded is not None:
                self.calls[flow.id] = decoded

    def _decode(self, path: str, body: bytes) -> Any:
        if path.startswith("/v1/messages"):
            call = anthropic.decode_request(body)
            return ("anthropic", call) if call is not None else None
        if path.rstrip("/").endswith("/responses"):
            rcall = openai_responses.decode_request(body)
            return ("openai_responses", rcall) if rcall is not None else None
        return None

    def _finish(self, flow: http.HTTPFlow, **extra: Any) -> None:
        rec = self.pending.pop(flow.id, None)
        if rec is None:
            return
        rec.update(extra)
        decoded = self.calls.pop(flow.id, None)
        if decoded is not None:
            api, call = decoded
            resp = (flow.response.get_content(strict=False) or b"") if flow.response is not None else b""
            if api == "anthropic":
                anthropic.decode_response(call, resp)
            else:
                openai_responses.decode_response(call, resp)
            rec["api"] = api
            rec["messages"] = call.__dict__
        self.write(rec)

    def response(self, flow: http.HTTPFlow) -> None:
        assert flow.response is not None
        self._finish(flow, status=flow.response.status_code, resp_bytes=len(flow.response.raw_content or b""))

    def error(self, flow: http.HTTPFlow) -> None:
        self._finish(flow, status=None, error=str(flow.error)[:200] if flow.error else "error")

    def done(self) -> None:
        for fid in list(self.pending):
            rec = self.pending.pop(fid)
            rec.update(status=None, error="incomplete: agent exited before the response")
            self.write(rec)

    def websocket_start(self, flow: http.HTTPFlow) -> None:
        path = flow.request.path.split("?")[0]
        info = {
            "host": flow.request.pretty_host,
            "path": self.det.scrub(redact_path(path))[:200],
            "class": classify(flow.request.pretty_host, path),
        }
        self.ws[flow.id] = info
        self.write({"kind": "ws_start", **info})

    def websocket_message(self, flow: http.HTTPFlow) -> None:
        assert flow.websocket is not None
        m = flow.websocket.messages[-1]
        info = self.ws.get(flow.id) or {"host": flow.request.pretty_host, "path": "", "class": MODEL_API}
        if not m.from_client:
            call = self.calls.get(flow.id)
            if call is not None and openai_responses.usage_from_ws_frame(call, m.content):
                self.calls.pop(flow.id)
                self.write({"kind": "ws_usage", "api": "openai_responses", "messages": call.__dict__})
            return
        rcall = openai_responses.decode_request(m.content)
        if rcall is not None:
            self.calls[flow.id] = rcall
        rec: dict[str, Any] = {
            "kind": "ws_up",
            "host": info["host"],
            "path": info["path"],
            "class": info["class"],
            "bytes": len(m.content),
            "findings": self.det.findings(info["class"], [("body", m.content)]),
        }
        try:
            j = json.loads(m.content)
            if isinstance(j, dict):
                rec["model"] = j.get("model")
                if isinstance(j.get("reasoning"), dict):
                    rec["reasoning_effort"] = j["reasoning"].get("effort")
        except (ValueError, UnicodeDecodeError):
            pass
        self.write(rec)

    def tls_failed_client(self, data: tls.TlsData) -> None:
        self.write(
            {"kind": "tls_failed", "sni": data.context.client.sni, "error": str(data.conn.error)[:200]}
        )


addons = [Capture()]
