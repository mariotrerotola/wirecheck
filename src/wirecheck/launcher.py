"""Quick mode: run one command with a per-process proxy and CA, on the real machine.

Nothing is installed system-wide: the CA lives in ~/.wirecheck/ca and is passed to the child only
through environment variables; the proxy listens on 127.0.0.1 only.
"""

from __future__ import annotations

import contextlib
import json
import os
import secrets
import signal
import socket
import ssl
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

from .accounting import Accounting
from .policy import controls
from .redact import redact_home

HOME = Path(os.environ.get("WIRECHECK_HOME", Path.home() / ".wirecheck"))
ADDON = Path(__file__).with_name("capture_addon.py")  # loaded by mitmdump, never imported here
PROXY_ENV_DROP = ("NO_PROXY", "no_proxy", "ALL_PROXY", "all_proxy")


@dataclass
class Session:
    id: str
    dir: Path
    proxy_port: int

    @property
    def events(self) -> Path:
        return self.dir / "events.jsonl"


def _private_dir(p: Path) -> Path:
    """Create p and every missing parent up to HOME with mode 0700."""
    for d in [*reversed(p.relative_to(HOME).parents), p.relative_to(HOME)] if p.is_relative_to(HOME) else [p]:
        full = HOME / d if p.is_relative_to(HOME) else d
        full.mkdir(parents=True, exist_ok=True)
        full.chmod(0o700)
    return p


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def new_session() -> Session:
    sid = time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(2)
    d = _private_dir(HOME / "sessions" / sid)
    return Session(sid, d, _free_port())


def ca_dir() -> Path:
    return _private_dir(HOME / "ca")


def _system_bundle() -> str | None:
    paths = ssl.get_default_verify_paths()
    for cand in (paths.cafile, os.environ.get("SSL_CERT_FILE")):
        if cand and Path(cand).is_file():
            return cand
    try:
        import certifi

        return str(certifi.where())
    except ImportError:
        return None


def combined_bundle(ca_pem: Path) -> Path:
    """System roots + wirecheck CA, for clients that read one bundle file (curl, Python, Codex)."""
    out = ca_pem.parent / "bundle.pem"
    parts = []
    sysb = _system_bundle()
    if sysb:
        parts.append(Path(sysb).read_text())
    parts.append(ca_pem.read_text())
    out.write_text("\n".join(parts))
    out.chmod(0o600)
    return out


def start_proxy(session: Session, cwd: Path) -> subprocess.Popen[bytes]:
    env = os.environ.copy()
    env.update({"WIRECHECK_EVENTS": str(session.events), "WIRECHECK_CWD": str(cwd)})
    cmd = [
        sys.executable,
        "-c",
        "import sys; from mitmproxy.tools.main import mitmdump; sys.exit(mitmdump())",
        "--listen-host",
        "127.0.0.1",
        "--listen-port",
        str(session.proxy_port),
        "--set",
        f"confdir={ca_dir()}",
        "--set",
        "stream_large_bodies=64m",
        "-s",
        str(ADDON),
        "-q",
    ]
    log = (session.dir / "proxy.log").open("wb")
    proc = subprocess.Popen(
        cmd, env=env, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, start_new_session=True
    )
    deadline = time.time() + 30
    ca = ca_dir() / "mitmproxy-ca-cert.pem"
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"proxy exited early; see {session.dir / 'proxy.log'}")
        with contextlib.suppress(OSError), socket.create_connection(("127.0.0.1", session.proxy_port), 0.2):
            if ca.exists():
                (ca_dir() / "mitmproxy-ca.pem").chmod(0o600)
                return proc
        time.sleep(0.1)
    proc.kill()
    raise RuntimeError("proxy did not start within 30 s")


def child_env(port: int) -> dict[str, str]:
    ca = ca_dir() / "mitmproxy-ca-cert.pem"
    bundle = combined_bundle(ca)
    env = {k: v for k, v in os.environ.items() if k not in PROXY_ENV_DROP}
    url = f"http://127.0.0.1:{port}"
    env.update(
        {
            "HTTPS_PROXY": url,
            "HTTP_PROXY": url,
            "https_proxy": url,
            "http_proxy": url,
            "NODE_EXTRA_CA_CERTS": str(ca),
            "CODEX_CA_CERTIFICATE": str(ca),
            "SSL_CERT_FILE": str(bundle),
            "REQUESTS_CA_BUNDLE": str(bundle),
            "CURL_CA_BUNDLE": str(bundle),
        }
    )
    return env


def run(cmd: list[str], cwd: Path | None = None) -> tuple[Session, int, Accounting, float]:
    cwd = cwd or Path.cwd()
    session = new_session()
    proxy = start_proxy(session, cwd)
    (session.dir / "meta.json").write_text(
        json.dumps(
            {
                "command": redact_home(cmd[0]),
                "argc": len(cmd),
                "mode": "quick",
                "started": time.time(),
                "controls": controls(),
            }
        )
    )
    tty = sys.stdin.isatty()
    t0 = time.time()
    old_ttou = signal.signal(signal.SIGTTOU, signal.SIG_IGN)
    old_int = signal.signal(signal.SIGINT, signal.SIG_IGN)
    acct = Accounting(pgid=-1, proxy_port=session.proxy_port, available=False)
    rc = 127
    try:
        try:
            child = subprocess.Popen(cmd, env=child_env(session.proxy_port), cwd=cwd, process_group=0)
        except OSError as e:
            print(f"wirecheck: cannot run {cmd[0]}: {e.strerror}", file=sys.stderr)
            raise SystemExit(127) from None
        if tty:
            with contextlib.suppress(OSError):
                os.tcsetpgrp(sys.stdin.fileno(), child.pid)
        acct = Accounting(pgid=child.pid, proxy_port=session.proxy_port)
        acct.start()
        rc = child.wait()
        acct.stop()
    finally:
        if tty:
            with contextlib.suppress(OSError):
                os.tcsetpgrp(sys.stdin.fileno(), os.getpgrp())
        signal.signal(signal.SIGTTOU, old_ttou)
        signal.signal(signal.SIGINT, old_int)
        time.sleep(0.5)  # let in-flight responses reach the addon
        proxy.terminate()
        try:
            proxy.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proxy.kill()
    elapsed = time.time() - t0
    bypass = [b.__dict__ for b in acct.bypasses.values()]
    (session.dir / "accounting.json").write_text(
        json.dumps(
            {
                "available": acct.available,
                "samples": acct.samples,
                "interval": acct.interval,
                "bypass": bypass,
                "elapsed": elapsed,
                "exit_code": rc,
            }
        )
    )
    return session, rc, acct, elapsed


CODEX_AUTH_IN_CONTAINER = "/home/agent/.codex/auth.json"  # matches the tool image's non-root user


def _claude_access_token() -> str | None:
    """Claude Code's access token from the macOS keychain (never its refresh token)."""
    try:
        out = subprocess.run(
            ["security", "find-generic-password", "-s", "Claude Code-credentials", "-w"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        token = json.loads(out.stdout)["claudeAiOauth"]["accessToken"]
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
        return None
    return token if isinstance(token, str) else None


AGENT_BUILD_ARG = {"claude": "CLAUDE_CODE_VERSION", "codex": "CODEX_VERSION"}


def installed_version(tool: str) -> str | None:
    """The version of the agent installed here (`claude --version`, `codex --version`), if any."""
    import re

    try:
        out = subprocess.run([tool, "--version"], capture_output=True, text=True, timeout=20).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r"\b(\d+\.\d+\.\d+[0-9A-Za-z.\-]*)", out)
    return m.group(1) if m else None


def run_strict(
    cmd: list[str], cwd: Path | None = None, agent_version: str | None = None
) -> tuple[Session, int]:
    """Strict mode: the agent runs in a container whose only route out is the proxy (see strict.py)."""
    import tempfile

    from . import strict
    from .identity import gather

    cwd = cwd or Path.cwd()
    session = new_session()
    # Off-switches set in our environment are forwarded into the container (names in argv, values in the
    # environment of `docker create`), and only those are recorded. Codex config keys are not: the
    # container's Codex has no config.toml of yours.
    forwarded = [c for c in controls() if not c.startswith("codex:")]
    (session.dir / "meta.json").write_text(
        json.dumps(
            {
                "command": redact_home(cmd[0]),
                "argc": len(cmd),
                "mode": "strict",
                "started": time.time(),
                "controls": forwarded,
            }
        )
    )
    credentials: dict[str, str] = {name: os.environ[name] for name in forwarded}
    files: dict[str, Path] = {}
    tool = Path(cmd[0]).name
    if (
        tool == "claude"
        and "CLAUDE_CODE_OAUTH_TOKEN" not in os.environ
        and "ANTHROPIC_API_KEY" not in os.environ
    ):
        token = _claude_access_token()
        if token:
            credentials["CLAUDE_CODE_OAUTH_TOKEN"] = token
    for name in ("CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_API_KEY", "OPENAI_API_KEY"):
        if os.environ.get(name):
            credentials[name] = os.environ[name]
    codex_auth = Path.home() / ".codex" / "auth.json"
    if tool == "codex" and codex_auth.exists():
        files[CODEX_AUTH_IN_CONTAINER] = codex_auth
    versions: dict[str, str] = {}
    if tool in AGENT_BUILD_ARG:
        v = agent_version or installed_version(cmd[0])
        if v:
            versions[AGENT_BUILD_ARG[tool]] = v
    t0 = time.time()
    with tempfile.TemporaryDirectory(prefix="wirecheck-id-") as td:
        ident_file = Path(td) / "identities.json"
        ident_file.touch(mode=0o600)
        ident_file.write_text(
            json.dumps([{"kind": i.kind, "value": i.value, "severity": i.severity} for i in gather(cwd=cwd)])
        )
        rc = strict.run(
            cmd,
            session.dir,
            workdir=cwd,
            credentials=credentials,
            files=files,
            identities_file=ident_file,
            versions=versions,
        )
    (session.dir / "accounting.json").write_text(
        json.dumps({"available": False, "mode": "strict", "elapsed": time.time() - t0, "exit_code": rc})
    )
    return session, rc
