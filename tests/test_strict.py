"""Strict mode. Unit tests run a fake `docker` that records every call; one integration test runs the
real containers (skipped when Docker is not available) with a probe instead of an agent and no real
credentials."""

from __future__ import annotations

import base64
import json
import os
import shutil
import stat
import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from wirecheck import strict

SECRET = "sk-ant-oat01-THIS-VALUE-MUST-NEVER-BE-IN-ARGV"
FILE_SECRET = '{"tokens": {"refresh_token": "rt-FILE-SECRET-NEVER-IN-ARGV"}}'


def _wg_key() -> str:
    raw = X25519PrivateKey.generate().private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    return base64.b64encode(raw).decode()


@dataclass
class Call:
    args: list[str]
    env: dict[str, str] | None
    boot: dict[str, tuple[int, bytes]] = field(default_factory=dict)  # snapshot at `docker cp` time


class FakeDocker:
    """Stands in for strict._docker. `fail_on` makes the first call whose argv starts with it raise."""

    def __init__(self, fail_on: Sequence[str] | None = None, proxy_exits: bool = False) -> None:
        self.calls: list[Call] = []
        self.fail_on = list(fail_on) if fail_on else None
        self.proxy_exits = proxy_exits
        self.client_key = _wg_key()
        self.server_key = _wg_key()

    def __call__(
        self,
        args: Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        capture: bool = True,
        check: bool = True,
        timeout: float | None = 120,
    ) -> subprocess.CompletedProcess[str]:
        call = Call(list(args), dict(env) if env is not None else None)
        self.calls.append(call)
        if self.fail_on is not None and list(args[: len(self.fail_on)]) == self.fail_on:
            raise strict.StrictError(f"simulated failure of docker {' '.join(self.fail_on)}")
        out, rc = "", 0
        a = list(args)
        if a[0] == "info":
            out = "29.8.0"
        elif a[0] == "exec" and a[-1].endswith("wireguard.conf"):
            rc = 1 if self.proxy_exits else 0
            out = json.dumps({"server_key": self.server_key, "client_key": self.client_key})
        elif a[0] == "exec" and a[-1].endswith(".pem"):
            out = "-----BEGIN CERTIFICATE-----\nMIIfake\n-----END CERTIFICATE-----\n"
        elif a[:2] == ["inspect", "-f"] and "State.Running" in a[2]:
            out = "false" if self.proxy_exits else "true"
        elif a[:2] == ["inspect", "-f"]:
            out = "172.30.0.2"
        elif a[0] == "cp" and Path(a[1]).is_dir():
            src = Path(a[1])
            call.boot = {
                str(p.relative_to(src)): (stat.S_IMODE(p.stat().st_mode), p.read_bytes())
                for p in src.rglob("*")
                if p.is_file()
            }
        elif a[:2] == ["start", "-a"]:
            rc = 7
        return subprocess.CompletedProcess(a, rc, out, "")

    def argvs(self) -> list[list[str]]:
        return [c.args for c in self.calls]

    def index(self, *prefix: str) -> int:
        for i, c in enumerate(self.calls):
            if c.args[: len(prefix)] == list(prefix):
                return i
        raise AssertionError(f"no docker call starting with {prefix}: {self.argvs()}")


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    monkeypatch.setattr("wirecheck.strict.shutil.which", lambda name: "/usr/local/bin/docker")
    monkeypatch.setattr("wirecheck.strict.time.sleep", lambda s: None)
    staging = tmp_path / "staging"
    staging.mkdir()
    monkeypatch.setattr("wirecheck.strict.tempfile.mkdtemp", lambda prefix="": str(staging))
    work = tmp_path / "work"
    work.mkdir()
    (work / "main.py").write_text("print('hi')\n")
    auth = tmp_path / "auth.json"
    auth.write_text(FILE_SECRET)
    return {"staging": staging, "work": work, "auth": auth, "session": tmp_path / "session"}


def _run(env: dict[str, Any], fake: FakeDocker, monkeypatch: pytest.MonkeyPatch) -> int:
    monkeypatch.setattr(strict, "_docker", fake)
    return strict.run(
        ["claude", "-p", "say OK"],
        env["session"],
        workdir=env["work"],
        credentials={"CLAUDE_CODE_OAUTH_TOKEN": SECRET},
        files={"/home/agent/.codex/auth.json": env["auth"]},
        identities_file=None,
    )


def test_run_keeps_secrets_out_of_argv_and_cleans_up(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = FakeDocker()
    assert _run(env, fake, monkeypatch) == 7  # the agent's exit code

    secrets = [SECRET, FILE_SECRET, "rt-FILE-SECRET", fake.client_key, fake.server_key]
    for argv in fake.argvs():
        for s in secrets:
            assert all(s not in a for a in argv), f"secret in argv: {argv}"

    # the credential value reaches docker only through the environment of the tool's `create`
    with_env = [c for c in fake.calls if c.env and c.env.get("CLAUDE_CODE_OAUTH_TOKEN") == SECRET]
    assert len(with_env) == 1
    create = with_env[0].args
    assert create[0] == "create" and "NET_ADMIN" in create
    i = create.index("CLAUDE_CODE_OAUTH_TOKEN")
    assert create[i - 1] == "-e"
    assert create[-3:] == ["claude", "-p", "say OK"]

    # tunnel key, CA and files arrive by `docker cp`, from 0600 files
    boot = next(c.boot for c in fake.calls if c.boot)
    assert boot["client.key"] == (0o600, fake.client_key.encode() + b"\n")
    assert boot["files/0"] == (0o600, FILE_SECRET.encode())
    assert boot["files.tsv"][1] == b"0\t/home/agent/.codex/auth.json\n"
    assert boot["server.pub"][1].decode().strip() == strict.wg_public_key(fake.server_key)
    assert boot["endpoint"][1] == b"172.30.0.2:51820\n"
    assert "server_key" not in json.dumps({k: v[1].decode() for k, v in boot.items()})

    # cleanup: tool removed, then proxy stopped (flushes events), then removed, then both networks
    rm_tool = fake.index("rm", "-f", next(a for a in create if a.endswith("-tool")))
    stop_proxy = fake.index("stop")
    assert rm_tool < stop_proxy
    assert sum(1 for a in fake.argvs() if a[:2] == ["network", "rm"]) == 2
    assert not env["staging"].exists()
    assert stat.S_IMODE(env["session"].stat().st_mode) == 0o700


@pytest.mark.parametrize(
    ("fail_on", "proxy_exits"),
    [(["cp"], False), (["start", "-a"], False), (["network", "connect"], False), (None, True)],
)
def test_cleanup_runs_when_a_step_fails(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch, fail_on: list[str] | None, proxy_exits: bool
) -> None:
    fake = FakeDocker(fail_on=fail_on, proxy_exits=proxy_exits)
    with pytest.raises(strict.StrictError):
        _run(env, fake, monkeypatch)
    argvs = fake.argvs()
    proxy = next(a[2] for a in argvs if a[0] == "create" and a[2].endswith("-proxy"))
    assert ["rm", "-f", proxy] in argvs
    assert sum(1 for a in argvs if a[:2] == ["network", "rm"]) == 2
    if any(a[0] == "create" and a[2].endswith("-tool") for a in argvs):
        assert any(a[:2] == ["rm", "-f"] and a[2].endswith("-tool") for a in argvs)
    assert not env["staging"].exists()
    for argv in argvs:
        assert all(SECRET not in a for a in argv)


def test_cleanup_continues_when_a_cleanup_step_fails(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = FakeDocker(fail_on=["stop"])
    assert _run(env, fake, monkeypatch) == 7
    argvs = fake.argvs()
    assert any(a[:2] == ["rm", "-f"] and a[2].endswith("-proxy") for a in argvs)
    assert sum(1 for a in argvs if a[:2] == ["network", "rm"]) == 2


def test_tool_create_cmd_passes_names_only() -> None:
    names = strict.Names.new()
    argv = strict.tool_create_cmd(
        names, "img:1", ["codex", "exec", "hi"], ["OPENAI_API_KEY", "X_TOKEN"], False
    )
    assert argv[argv.index("OPENAI_API_KEY") - 1] == "-e"
    assert not any("=" in a and a.split("=")[0] in ("OPENAI_API_KEY", "X_TOKEN") for a in argv)
    assert "-t" not in argv and argv[-4:] == ["img:1", "codex", "exec", "hi"]
    assert "-t" in strict.tool_create_cmd(names, "img:1", ["sh"], [], True)
    env = strict.docker_env({"OPENAI_API_KEY": "sk-x"})
    assert env["OPENAI_API_KEY"] == "sk-x" and "PATH" in env


def test_proxy_create_cmd_mounts_identities_read_only(tmp_path: Path) -> None:
    ids = tmp_path / "ids.json"
    ids.write_text("{}")
    argv = strict.proxy_create_cmd(strict.Names.new(), "img:1", tmp_path / "s", ids, 501, 20)
    assert f"{ids.resolve()}:{strict.IDENTITIES_MOUNT}:ro" in argv
    assert f"WIRECHECK_IDENTITIES_FILE={strict.IDENTITIES_MOUNT}" in argv
    assert f"{(tmp_path / 's').resolve()}:/session" in argv
    assert "501:20" in argv and argv[-1] == "img:1"
    plain = strict.proxy_create_cmd(strict.Names.new(), "img:1", tmp_path / "s", None, 501, 20)
    assert not any("IDENTITIES_FILE" in a for a in plain)


@pytest.mark.parametrize(
    ("cmd", "creds", "files", "message"),
    [
        ([], {}, {}, "no command"),
        (["x"], {"A=B": "v"}, {}, "not a valid"),
        (["x"], {"TOKEN X": "v"}, {}, "not a valid"),
        (["x"], {"": "v"}, {}, "not a valid"),
        (["x"], {}, {"relative/auth.json": Path(__file__)}, "absolute"),
        (["x"], {}, {"/a\tb": Path(__file__)}, "absolute"),
        (["x"], {}, {"/wirecheck-boot/x": Path(__file__)}, "reserved"),
        (["x"], {}, {"/home/agent/a": Path("/nonexistent/auth.json")}, "not found"),
    ],
)
def test_validate_rejects_bad_input(
    cmd: list[str], creds: dict[str, str], files: dict[str, Path], message: str
) -> None:
    with pytest.raises(strict.StrictError, match=message):
        strict.validate(cmd, creds, files)
    if creds:
        with pytest.raises(strict.StrictError):
            strict.tool_create_cmd(strict.Names.new(), "img", ["x"], list(creds), False)


def test_docker_missing_or_stopped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("wirecheck.strict.shutil.which", lambda name: None)
    with pytest.raises(strict.StrictError, match="needs Docker"):
        strict.check_docker()
    monkeypatch.setattr("wirecheck.strict.shutil.which", lambda name: "/usr/local/bin/docker")
    monkeypatch.setattr(
        strict,
        "_docker",
        lambda args, **kw: subprocess.CompletedProcess(args, 1, "", "Cannot connect to the Docker daemon"),
    )
    with pytest.raises(strict.StrictError, match="not reachable.*Cannot connect"):
        strict.check_docker()


def test_wg_public_key_rfc7748_vector() -> None:
    priv = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    pub = bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    assert strict.wg_public_key(base64.b64encode(priv).decode()) == base64.b64encode(pub).decode()


def test_image_tag_follows_sources(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pkg = tmp_path / "wirecheck"
    (pkg / "strict_assets" / "proxy").mkdir(parents=True)
    (pkg / "strict_assets" / "proxy" / "Dockerfile").write_text("FROM x\n")
    (pkg / "capture_addon.py").write_text("v = 1\n")
    monkeypatch.setattr(strict, "PACKAGE", pkg)
    monkeypatch.setattr(strict, "ASSETS", pkg / "strict_assets")
    t1 = strict.image_tag("proxy")
    assert t1 == strict.image_tag("proxy") and t1.startswith("wirecheck-strict-proxy:")
    (pkg / "capture_addon.py").write_text("v = 2\n")  # the addon changed: the proxy image must too
    assert strict.image_tag("proxy") != t1


# --- integration ------------------------------------------------------------------------------------


def _docker_ok() -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


PROBE = r"""
echo "UID=$(id -u)"
echo "ROUTE=$(ip route get 1.1.1.1 2>&1 | head -1)"
echo "TOKEN_LEN=${#WIRECHECK_PROBE_TOKEN}"
echo "FILE=$(stat -c '%a %U' /home/agent/.probe/auth.json) $(cat /home/agent/.probe/auth.json)"
echo "WORK=$(cat /work/hello.txt)"; echo changed > /work/hello.txt
curl -sS -o /dev/null -w 'P1 status=%{http_code}\n' https://example.com/wirecheck-probe || echo "P1 failed"
curl -sv -o /dev/null -w 'P2 status=%{http_code} local=%{local_ip}\n' https://1.1.1.1/wirecheck-probe-tcp 2>&1 \
    | grep -E 'issuer:|^P2'
printf wirecheck-udp-probe | nc -u -w 1 1.1.1.1 443; echo "UDP rc=$?"
ip route replace default dev eth0 2>&1; echo "ROUTE_CHANGE rc=$?"
ip link set wg0 down 2>&1; echo "LINK_DOWN rc=$?"
curl -sS --max-time 5 --interface eth0 -o /dev/null https://1.1.1.1/ 2>&1; echo "ETH0 rc=$?"
exit 0
"""


@pytest.mark.skipif(not _docker_ok(), reason="Docker is not available")
def test_strict_run_end_to_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    created: list[strict.Names] = []
    new = strict.Names.new

    def record() -> strict.Names:
        created.append(new())
        return created[-1]

    monkeypatch.setattr(strict.Names, "new", staticmethod(record))
    work = tmp_path / "work"
    work.mkdir()
    (work / "hello.txt").write_text("hello\n")
    probe_file = tmp_path / "probe_auth.json"
    probe_file.write_text('{"probe": true}')
    ids = tmp_path / "identities.json"
    ids.write_text("[]")
    session = tmp_path / "session"

    rc = strict.run(
        ["sh", "-c", PROBE],
        session,
        workdir=work,
        credentials={"WIRECHECK_PROBE_TOKEN": "fake-probe-value"},
        files={"/home/agent/.probe/auth.json": probe_file},
        identities_file=ids,
    )
    out = capfd.readouterr().out
    assert rc == 0, out
    lines = {k: v for k, _, v in (line.partition("=") for line in out.splitlines())}
    assert lines["UID"] == "1001", out  # the agent is not root
    assert "dev wg0" in lines["ROUTE"], out  # the kernel routes everything into the tunnel
    assert lines["TOKEN_LEN"] == str(len("fake-probe-value"))
    assert lines["FILE"] == '600 agent {"probe": true}'
    assert lines["WORK"] == "hello"
    assert (work / "hello.txt").read_text() == "hello\n"  # a copy, not a mount

    events = [json.loads(x) for x in (session / "events.jsonl").read_text().splitlines()]
    http = [(e["host"], e["path"]) for e in events if e.get("kind") == "http"]
    # (1) HTTPS to example.com, sent by a client that knows nothing about a proxy, was decrypted
    assert ("example.com", "/wirecheck-probe") in http, events
    # (2) a direct TCP connection to 1.1.1.1:443 went through the tunnel and was decrypted...
    assert ("1.1.1.1", "/wirecheck-probe-tcp") in http, events
    assert "issuer: CN=mitmproxy" in out and "local=10.0.0.1" in out, out
    # ...and so did UDP: the proxy recorded both by original destination
    flows = [json.loads(x) for x in (session / "flows.jsonl").read_text().splitlines()]
    conns = {(f["proto"], f["dst"]) for f in flows if f["kind"] == "conn"}
    assert ("tcp", "1.1.1.1:443") in conns and ("udp", "1.1.1.1:443") in conns, flows
    assert any(f["kind"] == "dns" and f["name"] == "example.com" for f in flows)
    # bypass via the container's own interface fails (no route out of the internal network)
    assert lines["ETH0 rc"] != "0", out
    # (3) the unprivileged user cannot change the route or take the tunnel down
    assert lines["ROUTE_CHANGE rc"] != "0" and lines["LINK_DOWN rc"] != "0", out
    assert out.count("Operation not permitted") >= 2, out

    # nothing left behind
    (names,) = created
    ps = subprocess.run(
        ["docker", "ps", "-a", "-q", "--filter", f"label={strict.LABEL}={names.run_id}"],
        capture_output=True,
        text=True,
    )
    nets = subprocess.run(
        ["docker", "network", "ls", "-q", "--filter", f"label={strict.LABEL}={names.run_id}"],
        capture_output=True,
        text=True,
    )
    assert ps.stdout.strip() == "" and nets.stdout.strip() == ""
    assert os.environ.get("WIRECHECK_PROBE_TOKEN") is None
