"""Strict mode: run the agent in a Linux container whose only route out is a WireGuard tunnel to a
second container running mitmproxy (`--mode wireguard`) with the same capture addon as quick mode.

Layout (all names are unique per run, and everything is removed when the run ends):
- an `internal` Docker network (no route out) and a normal bridge network;
- the proxy container on both; it writes redacted events into the bind-mounted session directory;
- the tool container on the internal network only. Its entry script, as root, makes a WireGuard
  interface to the proxy the default route and trusts the proxy's CA certificate, then drops to an
  unprivileged user with no capabilities, who runs the command in a *copy* of the working directory.

Secrets never appear in any process argv: credential values reach `docker create` through its
environment (`-e NAME`, name only), and the tunnel key and `files` reach the container by `docker cp`
from 0600 files in a private temp directory. The proxy's CA private key never leaves the proxy.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

PACKAGE = Path(__file__).parent
ASSETS = PACKAGE / "strict_assets"
IMAGE_REPO = "wirecheck-strict"
LABEL = "wirecheck.strict"

AGENT_HOME = "/home/agent"  # the unprivileged user's home inside the tool container
AGENT_WORKDIR = "/work"  # where the copy of `workdir` lives and the command starts
BOOT_DIR = "/wirecheck-boot"  # tunnel key, CA cert and files; the entry script deletes it
PROXY_CONF = "/tmp/wirecheck-conf"  # mitmproxy confdir inside the proxy container
SESSION_MOUNT = "/session"
IDENTITIES_MOUNT = "/run/wirecheck/identities.json"
WORKDIR_MOUNT = "/run/wirecheck/work"
WG_PORT = 51820
PROXY_START_TIMEOUT = 60.0

ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")


class StrictError(RuntimeError):
    """Strict mode cannot run (Docker missing, image build failed, proxy did not start, bad input)."""


@dataclass(frozen=True)
class Names:
    run_id: str
    proxy: str
    tool: str
    net_internal: str
    net_external: str

    @classmethod
    def new(cls) -> Names:
        rid = secrets.token_hex(4)
        p = f"wirecheck-{rid}"
        return cls(rid, f"{p}-proxy", f"{p}-tool", f"{p}-internal", f"{p}-external")


# --- docker invocation (every call goes through here, so tests can record argv) -------------------


def _docker(
    args: Sequence[str],
    *,
    env: Mapping[str, str] | None = None,
    capture: bool = True,
    check: bool = True,
    timeout: float | None = 120,
) -> subprocess.CompletedProcess[str]:
    """Run `docker <args>`. With capture=False, output goes straight to our stdout/stderr."""
    try:
        proc = subprocess.run(
            ["docker", *args],
            env=dict(env) if env is not None else None,
            capture_output=capture,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        raise StrictError("strict mode needs Docker, and `docker` is not on PATH") from None
    except subprocess.TimeoutExpired:
        raise StrictError(f"`docker {args[0]}` did not finish within {timeout:.0f} s") from None
    if check and proc.returncode != 0:
        detail = (proc.stderr or "").strip()[-500:] if capture else ""
        raise StrictError(f"`docker {args[0]}` failed (exit {proc.returncode}): {detail}")
    return proc


def check_docker() -> None:
    if shutil.which("docker") is None:
        raise StrictError(
            "strict mode needs Docker, and `docker` is not on PATH. Install Docker Desktop "
            "(or Docker Engine on Linux), or use quick mode."
        )
    proc = _docker(["info", "--format", "{{.ServerVersion}}"], check=False, timeout=30)
    if proc.returncode != 0 or not proc.stdout.strip():
        detail = (proc.stderr or "").strip().splitlines()
        raise StrictError(
            "strict mode needs a running Docker daemon, and it is not reachable"
            + (f" ({detail[-1]})" if detail else "")
            + ". Start Docker Desktop (or the docker service) and retry."
        )


# --- input validation and staging -----------------------------------------------------------------


def validate(cmd: Sequence[str], credentials: Mapping[str, str], files: Mapping[str, Path]) -> None:
    if not cmd:
        raise StrictError("no command to run")
    for name, value in credentials.items():
        # A name with `=` would put a value into argv (`-e NAME=VALUE`); refuse anything odd.
        if not ENV_NAME.match(name):
            raise StrictError(f"credential name {name!r} is not a valid environment variable name")
        if "\0" in value:
            raise StrictError(f"credential {name} contains a NUL byte")
    for dest, src in files.items():
        if not dest.startswith("/") or any(c in dest for c in "\t\n\r\0"):
            raise StrictError(f"container path {dest!r} must be absolute, on one line")
        if dest.rstrip("/") in ("", BOOT_DIR) or dest.startswith(BOOT_DIR + "/"):
            raise StrictError(f"container path {dest!r} is reserved")
        if not Path(src).is_file():
            raise StrictError(f"file to copy for {dest} not found: {src}")


def _write_private(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def wg_public_key(private_b64: str) -> str:
    raw = base64.b64decode(private_b64)
    pub = X25519PrivateKey.from_private_bytes(raw).public_key()
    return base64.b64encode(pub.public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()


def stage_boot(
    root: Path,
    *,
    client_key: str,
    server_pub: str,
    endpoint: str,
    ca_pem: str,
    files: Mapping[str, Path],
) -> Path:
    """Write what the tool container's entry script needs into root/boot (0700, files 0600)."""
    boot = root / "boot"
    boot.mkdir(mode=0o700)
    _write_private(boot / "client.key", client_key.encode() + b"\n")
    _write_private(boot / "server.pub", server_pub.encode() + b"\n")
    _write_private(boot / "endpoint", endpoint.encode() + b"\n")
    _write_private(boot / "ca.pem", ca_pem.encode())
    if files:
        (boot / "files").mkdir(mode=0o700)
        manifest = []
        for i, (dest, src) in enumerate(files.items()):
            _write_private(boot / "files" / str(i), Path(src).read_bytes())
            manifest.append(f"{i}\t{dest}\n")
        _write_private(boot / "files.tsv", "".join(manifest).encode())
    return boot


# --- images ---------------------------------------------------------------------------------------


def _image_inputs(kind: str) -> dict[str, Path]:
    """Build-context path -> source file. The proxy image gets the wirecheck package source too
    (every file but caches and these assets), so it runs the same capture addon as quick mode."""
    inputs = {p.name: p for p in sorted((ASSETS / kind).iterdir()) if p.is_file()}
    if kind == "proxy":
        for p in sorted(PACKAGE.rglob("*")):
            rel = p.relative_to(PACKAGE)
            if p.is_file() and rel.parts[0] != ASSETS.name and "__pycache__" not in rel.parts:
                inputs[f"wirecheck/{rel.as_posix()}"] = p
    return inputs


VERSION_RE = re.compile(r"[0-9][0-9A-Za-z.\-+]{0,40}")


def image_tag(kind: str, build_args: dict[str, str] | None = None) -> str:
    h = hashlib.sha256()
    for rel, src in sorted(_image_inputs(kind).items()):
        h.update(rel.encode() + b"\0" + src.read_bytes() + b"\0")
    for k, v in sorted((build_args or {}).items()):
        h.update(f"{k}={v}".encode() + b"\0")
    return f"{IMAGE_REPO}-{kind}:{h.hexdigest()[:16]}"


def ensure_image(kind: str, build_args: dict[str, str] | None = None) -> str:
    """Reuse the image whose tag matches the current sources and build arguments, or build it."""
    build_args = build_args or {}
    for k, v in build_args.items():
        if not VERSION_RE.fullmatch(v):
            raise StrictError(f"invalid version for {k}: {v!r}")
    tag = image_tag(kind, build_args)
    if _docker(["image", "inspect", tag], check=False).returncode == 0:
        return tag
    print(f"wirecheck: building strict-mode {kind} image {tag} (once per version)", file=sys.stderr)
    with tempfile.TemporaryDirectory(prefix="wirecheck-build-") as ctx:
        for rel, src in _image_inputs(kind).items():
            dst = Path(ctx) / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)
        proc = _docker(
            [
                "build",
                "--label",
                f"{LABEL}=image",
                *[a for k, v in sorted(build_args.items()) for a in ("--build-arg", f"{k}={v}")],
                "-t",
                tag,
                ctx,
            ],
            capture=True,
            check=False,
            timeout=1800,
        )
    if proc.returncode != 0:
        tail = "\n".join((proc.stdout + proc.stderr).strip().splitlines()[-15:])
        raise StrictError(f"building the strict-mode {kind} image failed:\n{tail}")
    return tag


# --- docker command builders (pure: unit-tested for what reaches argv) ----------------------------


def proxy_create_cmd(
    names: Names,
    image: str,
    session_dir: Path,
    identities_file: Path | None,
    uid: int,
    gid: int,
    workdir: Path | None = None,
) -> list[str]:
    for p in (session_dir, identities_file, workdir):
        if p is not None and ":" in str(p):
            raise StrictError(f"cannot mount a path containing ':' into Docker: {p}")
    cmd = [
        "create",
        "--name",
        names.proxy,
        "--label",
        f"{LABEL}={names.run_id}",
        "--init",
        "--hostname",
        "wirecheck-proxy",
        "--network",
        names.net_external,
        "--user",
        f"{uid}:{gid}",
        "-e",
        "HOME=/tmp",
        "-e",
        "LOGNAME=wirecheck-proxy",
        "-e",
        f"WIRECHECK_EVENTS={SESSION_MOUNT}/events.jsonl",
        "-e",
        f"WIRECHECK_FLOWS={SESSION_MOUNT}/flows.jsonl",
        "-v",
        f"{session_dir.resolve()}:{SESSION_MOUNT}",
    ]
    if identities_file is not None:
        cmd += [
            "-v",
            f"{identities_file.resolve()}:{IDENTITIES_MOUNT}:ro",
            "-e",
            f"WIRECHECK_IDENTITIES_FILE={IDENTITIES_MOUNT}",
        ]
    if workdir is not None:
        # read-only, so the file, .env and git detectors index what the agent was given; the agent's own
        # environment holds only the credentials, so the environment-value detector is off
        cmd += ["-v", f"{workdir.resolve()}:{WORKDIR_MOUNT}:ro", "-e", f"WIRECHECK_CWD={WORKDIR_MOUNT}"]
    cmd += ["-e", "WIRECHECK_SKIP_ENV=1"]
    if "WIRECHECK_EXTRA_IDENTITIES" in os.environ:
        cmd += ["-e", "WIRECHECK_EXTRA_IDENTITIES"]  # name only: the value comes from our environment
    return [*cmd, image]


def tool_create_cmd(
    names: Names, image: str, cmd: Sequence[str], credential_names: Sequence[str], tty: bool
) -> list[str]:
    args = [
        "create",
        "--name",
        names.tool,
        "--label",
        f"{LABEL}={names.run_id}",
        "--init",
        "--hostname",
        "wirecheck-agent",
        "--network",
        names.net_internal,
        "--cap-add",
        "NET_ADMIN",
        "--security-opt",
        "no-new-privileges",
        "-i",
    ]
    if tty:
        args.append("-t")
    for name in credential_names:
        if not ENV_NAME.match(name):
            raise StrictError(f"credential name {name!r} is not a valid environment variable name")
        args += ["-e", name]  # name only: docker reads the value from its own environment
    return [*args, image, *cmd]


def docker_env(credentials: Mapping[str, str]) -> dict[str, str]:
    """Environment for the one `docker create` that starts the agent: ours plus the credentials."""
    return {**os.environ, **credentials}


# --- proxy startup --------------------------------------------------------------------------------


def _wait_for_proxy(container: str, timeout: float = PROXY_START_TIMEOUT) -> tuple[dict[str, str], str]:
    """Return (wireguard keys, CA certificate PEM) once mitmproxy has written them."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        conf = _docker(["exec", container, "cat", f"{PROXY_CONF}/wireguard.conf"], check=False)
        ca = _docker(["exec", container, "cat", f"{PROXY_CONF}/mitmproxy-ca-cert.pem"], check=False)
        if conf.returncode == 0 and ca.returncode == 0 and "BEGIN CERTIFICATE" in ca.stdout:
            with contextlib.suppress(ValueError):
                keys = json.loads(conf.stdout)
                if isinstance(keys, dict) and keys.get("server_key") and keys.get("client_key"):
                    wg = {"server_key": str(keys["server_key"]), "client_key": str(keys["client_key"])}
                    return wg, ca.stdout
        state = _docker(["inspect", "-f", "{{.State.Running}}", container], check=False)
        if state.stdout.strip() != "true":
            logs = _docker(["logs", "--tail", "20", container], check=False)
            raise StrictError(
                f"the proxy container exited during startup:\n{(logs.stdout + logs.stderr)[-1500:]}"
            )
        time.sleep(0.3)
    raise StrictError(f"the proxy did not write its WireGuard keys within {timeout:.0f} s")


def _container_ip(container: str, network: str) -> str:
    fmt = f'{{{{(index .NetworkSettings.Networks "{network}").IPAddress}}}}'
    ip = _docker(["inspect", "-f", fmt, container]).stdout.strip()
    if not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", ip):
        raise StrictError(f"could not find the proxy's address on {network} (got {ip!r})")
    return ip


# --- the run --------------------------------------------------------------------------------------


def run(
    cmd: list[str],
    session_dir: Path,
    *,
    workdir: Path,
    credentials: dict[str, str],
    files: dict[str, Path],
    identities_file: Path | None,
    versions: dict[str, str] | None = None,
) -> int:
    """Run `cmd` in strict mode and return its exit code. Events go to session_dir/events.jsonl
    (capture_addon) and session_dir/flows.jsonl (every tunnelled connection and DNS query); the proxy
    log goes to session_dir/proxy.log. Raises StrictError if strict mode cannot run."""
    validate(cmd, credentials, files)
    if not workdir.is_dir():
        raise StrictError(f"working directory not found: {workdir}")
    if identities_file is not None and not identities_file.is_file():
        raise StrictError(f"identities file not found: {identities_file}")
    check_docker()
    proxy_image = ensure_image("proxy")
    tool_image = ensure_image("tool", versions)
    session_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

    names = Names.new()
    staging = Path(tempfile.mkdtemp(prefix="wirecheck-strict-"))  # mode 0700
    networks: list[str] = []
    containers: list[str] = []
    try:
        networks.append(names.net_internal)
        _docker(["network", "create", "--internal", "--label", f"{LABEL}={names.run_id}", names.net_internal])
        networks.append(names.net_external)
        _docker(["network", "create", "--label", f"{LABEL}={names.run_id}", names.net_external])

        containers.append(names.proxy)
        _docker(
            proxy_create_cmd(
                names, proxy_image, session_dir, identities_file, os.getuid(), os.getgid(), workdir=workdir
            )
        )
        _docker(["network", "connect", names.net_internal, names.proxy])
        _docker(["start", names.proxy])
        keys, ca_pem = _wait_for_proxy(names.proxy)
        endpoint = f"{_container_ip(names.proxy, names.net_internal)}:{WG_PORT}"

        boot = stage_boot(
            staging,
            client_key=keys["client_key"],
            server_pub=wg_public_key(keys["server_key"]),
            endpoint=endpoint,
            ca_pem=ca_pem,
            files=files,
        )
        del keys

        tty = sys.stdin.isatty() and sys.stdout.isatty()
        containers.insert(0, names.tool)  # removed first, before the proxy is stopped
        _docker(
            tool_create_cmd(names, tool_image, cmd, list(credentials), tty),
            env=docker_env(credentials),
        )
        _docker(["cp", str(boot), f"{names.tool}:{BOOT_DIR}"])
        shutil.rmtree(boot, ignore_errors=True)
        _docker(["cp", f"{workdir.resolve()}/.", f"{names.tool}:{AGENT_WORKDIR}"], timeout=1800)
        return _docker(["start", "-a", "-i", names.tool], capture=False, check=False, timeout=None).returncode
    finally:
        _cleanup(names, containers, networks, staging, session_dir)


def _cleanup(
    names: Names, containers: list[str], networks: list[str], staging: Path, session_dir: Path
) -> None:
    """Remove everything this run created. Each step runs even if an earlier one fails."""
    if names.tool in containers:
        with contextlib.suppress(Exception):
            _docker(["rm", "-f", names.tool], check=False, timeout=60)
    if names.proxy in containers:
        time.sleep(0.5)  # let in-flight responses reach the addon
        with contextlib.suppress(Exception):
            _docker(["stop", "-t", "10", names.proxy], check=False, timeout=60)  # addon flushes on exit
        with contextlib.suppress(Exception):
            logs = _docker(["logs", names.proxy], check=False, timeout=60)
            (session_dir / "proxy.log").write_text(logs.stdout + logs.stderr)
        with contextlib.suppress(Exception):
            _docker(["rm", "-f", names.proxy], check=False, timeout=60)
    for net in networks:
        with contextlib.suppress(Exception):
            _docker(["network", "rm", net], check=False, timeout=60)
    shutil.rmtree(staging, ignore_errors=True)
