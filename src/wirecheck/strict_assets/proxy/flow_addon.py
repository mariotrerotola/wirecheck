"""Strict mode only: one line per connection that enters the WireGuard tunnel, and per DNS query.

capture_addon.py records what it can decode (HTTP, WebSocket, TLS failures). In strict mode every
packet the agent sends arrives here, so this addon also names connections that carry no HTTP at all
(raw TCP, UDP, QUIC) by protocol and original destination. Metadata only: no payload is stored.

Environment: WIRECHECK_FLOWS (output path, JSON lines).
"""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any

from mitmproxy import connection, dns
from mitmproxy.net.dns import types


def _addr(a: Any) -> str | None:
    return f"{a[0]}:{a[1]}" if a else None


class Flows:
    def __init__(self) -> None:
        self.out = Path(os.environ["WIRECHECK_FLOWS"])
        self.lock = threading.Lock()

    def write(self, rec: dict[str, Any]) -> None:
        rec.setdefault("t", time.time())
        line = json.dumps(rec, ensure_ascii=False)
        with self.lock, self.out.open("a") as f:
            f.write(line + "\n")

    def client_connected(self, client: connection.Client) -> None:
        self.write({"kind": "conn", "proto": client.transport_protocol, "dst": _addr(client.sockname)})

    def dns_request(self, flow: dns.DNSFlow) -> None:
        for q in flow.request.questions:
            self.write({"kind": "dns", "name": q.name, "type": types.to_str(q.type)})


addons = [Flows()]
