"""End to end: a real child process, a real proxy, a planted identity and a planted bypass.

Everything stays on 127.0.0.1: a local HTTP server stands in for a vendor.
"""

import base64
import http.server
import json
import socketserver
import sys
import textwrap
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest

from wirecheck import launcher, summary

CANARY = "canary-identity-7f3a9c"


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802
        self.rfile.read(int(self.headers.get("content-length", 0)))
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"ok": true}')

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture
def server() -> Iterator[int]:
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield int(srv.server_address[1])
    srv.shutdown()


def test_run_detects_identity_classifies_and_flags_bypass(
    tmp_path: Path, server: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(launcher, "HOME", tmp_path / "home")
    monkeypatch.setenv("WIRECHECK_EXTRA_IDENTITIES", CANARY)
    b64 = base64.b64encode(b"user=" + CANARY.encode()).decode()
    child = tmp_path / "agent.py"
    child.write_text(
        textwrap.dedent(f"""
        import json, socket, time, urllib.request
        # 1. through the proxy (urllib honours HTTP_PROXY): identity in the body and, base64, in a header
        req = urllib.request.Request(
            "http://127.0.0.1:{server}/mcp",
            data=json.dumps({{"jsonrpc": "2.0", "id": 1, "method": "tools/list", "who": "{CANARY}"}}).encode(),
            headers={{"content-type": "application/json", "x-trace": "{b64}"}},
        )
        print(urllib.request.urlopen(req).read().decode())
        # 2. a planted bypass: a raw socket that ignores the proxy, held open long enough to be sampled
        s = socket.create_connection(("127.0.0.1", {server}))
        time.sleep(1.5)
        s.close()
    """)
    )
    session, rc, acct, _ = launcher.run([sys.executable, str(child)], cwd=tmp_path)
    assert rc == 0

    s = summary.load(session.dir)
    assert s.requests == 1
    assert sum(s.by_class["mcp"].values()) == 1
    (entry,) = [f for f in s.findings.values() if f["rule"] == "identity.custom"]
    assert entry["encoding"] == "base64+plain"  # body (plain) and x-trace header (base64)
    assert entry["where"] == "body+header"
    assert entry["base"] == "high" and entry["severity"] == "high"
    assert entry["preview"] == "c***"
    assert s.incomplete == {}

    # the raw socket was seen, attributed to the child's command, and classed as local (loopback)
    assert acct.samples > 0
    assert any(str(server) in b["remote"] and "agent.py" in b["command"] for b in s.local)

    # private on disk: every wirecheck directory is 0700
    for d in (launcher.HOME, launcher.HOME / "sessions", session.dir, launcher.HOME / "ca"):
        assert d.stat().st_mode & 0o777 == 0o700, d

    # nothing secret on disk: no canary, no body
    stored = "".join(p.read_text() for p in session.dir.glob("*.json*"))
    assert CANARY not in stored
    assert b64 not in stored
    assert "tools/list" not in stored

    text = summary.render(s)
    assert "IDENTITY" in text and "c***" in text
    json.dumps(summary.to_json(s))


def test_base64_header_alone_is_detected(
    tmp_path: Path, server: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(launcher, "HOME", tmp_path / "home")
    monkeypatch.setenv("WIRECHECK_EXTRA_IDENTITIES", CANARY)
    b64 = base64.b64encode(b"u:" + CANARY.encode()).decode()
    child = tmp_path / "agent.py"
    child.write_text(
        textwrap.dedent(f"""
        import urllib.request
        req = urllib.request.Request("http://127.0.0.1:{server}/x", data=b"{{}}", headers={{"x-trace": "{b64}"}})
        urllib.request.urlopen(req).read()
    """)
    )
    session, rc, _, _ = launcher.run([sys.executable, str(child)], cwd=tmp_path)
    assert rc == 0
    s = summary.load(session.dir)
    assert {f["encoding"] for f in s.findings.values() if f["rule"] == "identity.custom"} == {"base64"}


def test_missing_command_exits_127(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(launcher, "HOME", tmp_path / "home")
    with pytest.raises(SystemExit) as exc:
        launcher.run(["definitely-not-a-command-wc"], cwd=tmp_path)
    assert exc.value.code == 127


class _SlowHandler(http.server.BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802
        import time

        time.sleep(5)

    def log_message(self, *args: object) -> None:
        pass


def test_request_without_reply_is_reported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(launcher, "HOME", tmp_path / "home")
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _SlowHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    child = tmp_path / "agent.py"
    child.write_text(
        "import urllib.request\n"
        f"try:\n    urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:{port}/telemetry', data=b'x'), timeout=1)\n"
        "except Exception:\n    pass\n"
    )
    session, rc, _, _ = launcher.run([sys.executable, str(child)], cwd=tmp_path)
    srv.shutdown()
    assert rc == 0
    s = summary.load(session.dir)
    assert s.incomplete == {"127.0.0.1 /telemetry": 1}
    assert "NO REPLY" in summary.render(s)


SECRET = "ghp_" + "Q" * 36  # synthetic, GitHub token shape
DOTENV = "dotenv-value-9a8b7c6d"


def test_secrets_files_env_and_scrubbed_headers(
    tmp_path: Path, server: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(launcher, "HOME", tmp_path / "home")
    monkeypatch.setenv("WIRECHECK_EXTRA_IDENTITIES", CANARY)
    monkeypatch.setenv("WC_TEST_API_KEY", "envsecret-5e6f7a8b9c")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".env").write_text(f"DB_PASSWORD={DOTENV}\n")
    source = "\n".join(f"def function_number_{i}(argument):  return argument * {i}" for i in range(10))
    (repo / "module.py").write_text(source)
    child = tmp_path / "agent.py"
    child.write_text(
        textwrap.dedent(f"""
        import json, os, urllib.request
        body = {{"text": open("module.py").read(), "key": "{SECRET}", "db": "{DOTENV}",
                 "env": os.environ["WC_TEST_API_KEY"]}}
        req = urllib.request.Request(
            "http://127.0.0.1:{server}/v1/telemetry",
            data=json.dumps(body).encode(),
            headers={{"content-type": "application/json", "user-agent": "agent/1.0 (user {CANARY})"}},
        )
        urllib.request.urlopen(req).read()
    """)
    )
    session, rc, _, _ = launcher.run([sys.executable, str(child)], cwd=repo)
    assert rc == 0
    s = summary.load(session.dir)
    assert s.schema == 2
    rules = {f["rule"]: f for f in s.findings.values()}
    assert rules["secret.github_token"]["severity"] == "high"
    assert rules["secret.dotenv"]["severity"] == "high"
    assert rules["secret.dotenv"]["preview"] == "DB_PASSWORD from .env"
    assert rules["env.value"]["preview"].startswith("$WC_TEST_API_KEY=")
    assert rules["file.sent"]["preview"].startswith("module.py (100%")
    assert rules["identity.custom"]["where"] == "header"
    # stored User-Agent is scrubbed; no raw value of any planted item reaches disk
    stored = "".join(p.read_text() for p in session.dir.glob("*.json*"))
    for raw in (CANARY, SECRET, DOTENV, "envsecret-5e6f7a8b9c", "function_number_3"):
        assert raw not in stored, raw
    (ua,) = {u for e in s.endpoints.values() for u in e.user_agents}
    assert ua.startswith("agent/1.0") and "c***" in ua
    text = summary.render(s)
    for title in ("SECRETS", "FILES", "ENV"):
        assert title in text
