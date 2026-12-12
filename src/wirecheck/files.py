"""Repository-file detector: did a file from the working tree leave in outbound text?

The working tree is indexed once at session start as hashes of its non-trivial lines (content stays in
memory only as hashes). A file counts as sent when at least THRESHOLD of its distinct non-trivial lines
appear in one outbound body. Git-ignored files such as `.env` are indexed too: they matter most.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
from collections import Counter
from pathlib import Path

THRESHOLD = 0.30
MIN_LINE = 12
MIN_LINES_PER_FILE = 2
MAX_FILE_BYTES = 256 * 1024
MAX_FILES = 3000
SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".mypy_cache",
    ".ruff_cache", ".pytest_cache", ".next", "target", ".tox", ".idea", ".vscode",
}  # fmt: skip
HIGH_RISK = re.compile(
    r"(^|/)(\.env[^/]*|.*\.pem|.*\.key|id_rsa[^/]*|.*credentials[^/]*|.*secrets?[^/]*)$", re.I
)
WORDY = re.compile(r"[A-Za-z0-9]")


def _h(line: str) -> bytes:
    return hashlib.blake2b(line.encode(), digest_size=8).digest()


LINE_NO = re.compile(r"^\s*\d{1,7}(?:\u2192|\t|\s*\|)")  # agent file-read output: "    12→code", "12\tcode"


def _norm(line: str) -> str | None:
    s = LINE_NO.sub("", line, count=1).strip()
    if len(s) < MIN_LINE or len(WORDY.findall(s)) < 6:
        return None
    return s


class FileIndex:
    def __init__(self, root: Path | None) -> None:
        self.files: list[tuple[str, int, bool]] = []  # (relative path, distinct lines, high risk)
        self.index: dict[bytes, list[int]] = {}
        self.truncated = False
        if root is None or not root.is_dir():
            return
        count = 0
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for name in filenames:
                if count >= MAX_FILES:
                    self.truncated = True
                    return
                path = Path(dirpath) / name
                try:
                    if path.is_symlink() or path.stat().st_size > MAX_FILE_BYTES:
                        continue
                    data = path.read_bytes()
                except OSError:
                    continue
                if b"\0" in data[:1024]:
                    continue
                hashes = {_h(n) for raw in data.decode(errors="replace").splitlines() if (n := _norm(raw))}
                if len(hashes) < MIN_LINES_PER_FILE:
                    continue
                rel = str(path.relative_to(root))
                fid = len(self.files)
                self.files.append((rel, len(hashes), bool(HIGH_RISK.search(rel))))
                for h in hashes:
                    self.index.setdefault(h, []).append(fid)
                count += 1

    def sent(self, blob: bytes) -> list[tuple[str, float, bool]]:
        """Files whose share of lines present in `blob` reaches THRESHOLD."""
        if not self.index:
            return []
        seen: set[bytes] = set()
        for text in _texts(blob):
            for raw in text.splitlines():
                n = _norm(raw)
                if n:
                    seen.add(_h(n))
        hits: Counter[int] = Counter()
        for h in seen:
            for fid in self.index.get(h, ()):
                hits[fid] += 1
        out = []
        for fid, n_hit in hits.items():
            rel, total, risky = self.files[fid]
            frac = n_hit / total
            if frac >= THRESHOLD:
                out.append((rel, round(frac, 2), risky))
        return sorted(out)


def _texts(blob: bytes) -> list[str]:
    """Every string in a JSON body (so escaped newlines become real ones), else the raw text."""
    text = blob.decode(errors="replace")
    try:
        doc = json.loads(text)
    except ValueError:
        return [text, text.replace("\\n", "\n")]
    out: list[str] = []
    stack = [doc]
    nested = 0
    while stack:
        x = stack.pop()
        if isinstance(x, str):
            out.append(x)
            # tool output is often JSON inside a JSON string ({"output": "line\\nline"}): decode it too
            if nested < 1000 and len(x) > 2 and x[0] in "{[" and x[-1] in "}]":
                nested += 1
                with contextlib.suppress(ValueError, RecursionError):
                    stack.append(json.loads(x))
        elif isinstance(x, dict):
            stack.extend(x.values())
        elif isinstance(x, list):
            stack.extend(x)
    return out
