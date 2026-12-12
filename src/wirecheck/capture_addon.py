"""mitmproxy addon loaded by `mitmdump -s`. Decodes and detects inside the proxy process and writes
only redacted events: no request or response body ever reaches disk.

Every request is analysed when it is sent; its event is written when the response arrives, when the
flow fails, or at shutdown (marked incomplete), so a request without a response is still reported.

Environment (set by the launcher): WIRECHECK_EVENTS (output path), WIRECHECK_CWD (agent's directory).
"""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any

from mitmproxy import http, tls

from wirecheck import anthropic
from wirecheck.classify import MODEL_API, classify
from wirecheck.identity import find, gather
from wirecheck.redact import SECRET_HEADER, redact_headers, redact_path

SAFE_HEADERS = (
    "user-agent",
    "content-type",
    "x-app",
    "anthropic-version",
    "anthropic-beta",
    "x-stainless-lang",
)


class Capture:
    def __init__(self) -> None:
        self.out = Path(os.environ["WIRECHECK_EVENTS"])
        cwd = os.environ.get("WIRECHECK_CWD")
        self.identities = gather(cwd=Path(cwd) if cwd else None)
        self.lock = threading.Lock()
        self.pending: dict[str, dict[str, Any]] = {}
        self.calls: dict[str, anthropic.MessagesCall] = {}
        self.write({"kind": "identities", "kinds": sorted({i.kind for i in self.identities})})

    def write(self, rec: dict[str, Any]) -> None:
        rec.setdefault("t", time.time())
        line = json.dumps(rec, ensure_ascii=False)
        with self.lock, self.out.open("a") as f:
            f.write(line + "\n")

    def _matches(self, *blobs: tuple[str, bytes]) -> list[dict[str, str]]:
        """Merge matches across (where, blob) pairs: one entry per identity kind, listing every
        encoding and every place it was seen."""
        merged: dict[str, dict[str, str]] = {}
        for where, blob in blobs:
            for m in find(self.identities, blob):
                entry = merged.setdefault(m.kind, {**m.__dict__, "encoding": "", "where": ""})
                for key, val in (("encoding", m.encoding), ("where", where)):
                    vals = set(filter(None, entry[key].split("+"))) | {val}
                    entry[key] = "+".join(sorted(vals))
        return list(merged.values())

    def request(self, flow: http.HTTPFlow) -> None:
        req = flow.request
        body = req.get_content(strict=False) or b""
        raw_path = req.path.split("?")[0]
        cls = classify(req.pretty_host, raw_path, body)
        header_pairs: list[tuple[str, str]] = list(req.headers.items())  # type: ignore[no-untyped-call]
        cred = "\n".join(f"{k}: {v}" for k, v in header_pairs if SECRET_HEADER.search(k)).encode()
        plain = "\n".join(f"{k}: {v}" for k, v in header_pairs if not SECRET_HEADER.search(k)).encode()
        self.pending[flow.id] = {
            "kind": "http",
            "t": req.timestamp_start,
            "method": req.method,
            "host": req.pretty_host,
            "path": redact_path(raw_path)[:200],
            "class": cls,
            "req_bytes": len(body),
            "headers": {k: v for k, v in redact_headers(header_pairs).items() if k in SAFE_HEADERS},
            "identity": self._matches(
                ("url", req.pretty_url.encode()), ("header", plain), ("credential", cred), ("body", body)
            ),
        }
        if cls == MODEL_API and raw_path.startswith("/v1/messages"):
            call = anthropic.decode_request(body)
            if call is not None:
                self.calls[flow.id] = call

    def _finish(self, flow: http.HTTPFlow, **extra: Any) -> None:
        rec = self.pending.pop(flow.id, None)
        if rec is None:
            return
        rec.update(extra)
        call = self.calls.pop(flow.id, None)
        if call is not None:
            if flow.response is not None:
                anthropic.decode_response(call, flow.response.get_content(strict=False) or b"")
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
        self.write(
            {
                "kind": "ws_start",
                "host": flow.request.pretty_host,
                "path": redact_path(path)[:200],
                "class": classify(flow.request.pretty_host, path),
            }
        )

    def websocket_message(self, flow: http.HTTPFlow) -> None:
        assert flow.websocket is not None
        m = flow.websocket.messages[-1]
        if not m.from_client:
            return
        rec: dict[str, Any] = {
            "kind": "ws_up",
            "host": flow.request.pretty_host,
            "bytes": len(m.content),
            "identity": self._matches(("body", m.content)),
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
