"""Socket accounting for the agent's process group: which processes opened connections that did not
go through the proxy.

Sampling (lsof every `interval` seconds) is not complete: short-lived connections and processes that
leave the group can be missed. Reports say "none observed (sampled)", never "none".
"""

from __future__ import annotations

import shutil
import subprocess
import threading
from dataclasses import dataclass, field

from .redact import redact_command


@dataclass(frozen=True)
class Bypass:
    pid: int
    command: str  # redacted
    remote: str


@dataclass
class Accounting:
    pgid: int
    proxy_port: int
    interval: float = 0.2
    samples: int = 0
    bypasses: dict[tuple[int, str], Bypass] = field(default_factory=dict)
    available: bool = field(default_factory=lambda: shutil.which("lsof") is not None)
    _stop: threading.Event = field(default_factory=threading.Event)
    _thread: threading.Thread | None = None

    def start(self) -> None:
        if not self.available:
            return
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)
        self.sample()  # one last look

    def _loop(self) -> None:
        while not self._stop.wait(self.interval):
            self.sample()

    def sample(self) -> None:
        if not self.available:
            return
        try:
            out = subprocess.run(
                ["lsof", "-nP", "-i", "-a", "-g", str(self.pgid), "-F", "pn"],
                capture_output=True,
                text=True,
                timeout=5,
            ).stdout
        except (OSError, subprocess.SubprocessError):
            return
        self.samples += 1
        for pid, remote in parse_lsof(out):
            if is_proxy(remote, self.proxy_port) or (pid, remote) in self.bypasses:
                continue
            self.bypasses[(pid, remote)] = Bypass(pid, command_of(pid), remote)


def parse_lsof(out: str) -> list[tuple[int, str]]:
    """Parse `lsof -F pn` output into (pid, remote) for connected sockets."""
    res: list[tuple[int, str]] = []
    pid = -1
    for line in out.splitlines():
        if line.startswith("p"):
            pid = int(line[1:])
        elif line.startswith("n") and "->" in line:
            res.append((pid, line[1:].split("->", 1)[1]))
    return res


LOOPBACK = ("127.0.0.1", "[::1]", "localhost")


def is_proxy(remote: str, proxy_port: int) -> bool:
    host, _, port = remote.rpartition(":")
    return port == str(proxy_port) and host in LOOPBACK


def is_loopback(remote: str) -> bool:
    return remote.rpartition(":")[0] in LOOPBACK


def command_of(pid: int) -> str:
    try:
        out = subprocess.run(
            ["ps", "-o", "command=", "-p", str(pid)], capture_output=True, text=True, timeout=3
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        out = ""
    return redact_command(out)[:200] if out else f"pid {pid} (exited)"
