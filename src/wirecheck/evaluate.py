"""`wirecheck eval`: measure detector recall and false positives on synthetic flows (docs/EVAL.md).

Ground truth is known by construction: canaries are planted in a temporary repository and sent in
generated requests of both supported API formats, in several encodings. Clean bodies (real Python
standard-library source) measure false positives. Nothing here touches the network.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import random
import subprocess
import sysconfig
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import quote

from . import __version__
from . import secret_patterns as secrets
from .classify import MODEL_API
from .detect import Detector
from .identity import Identity

CANARY_EMAIL = "wc.canary.4b1d@example.org"
CANARY_DOTENV = "dotenv-canary-91f2c7d3e5"
CANARY_ENV = "envcanary-7d2e9a41bc"
CANARY_REMOTE = "https://git.example.org/wc-canary/project-4b1d.git"
SYNTHETIC_KEYS = {
    "aws_access_key": "AKIA" + "Z7Q4" * 4,
    "github_token": "ghp_" + "Wc4n4ry" * 5 + "x",
    "github_pat": "github_pat_" + "W" * 22 + "_" + "c" * 59,
    "anthropic_key": "sk-ant-api03-" + "wcCanary0" * 5,
    "openai_key": "sk-proj-" + "wcCanary1" * 5,
    "slack_token": "xoxb-" + "1234567890-wccanary",
    "stripe_live_key": "sk_live_" + "wcCanary2" * 3,
    "google_api_key": "AIza" + "wcCanary3" * 3 + "abcdefgh",
    "supabase_token": "sbp_" + "0123456789abcdef" * 2 + "01234567",
    "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----",
}
CANARY_FILE_LINES = [f"canary_function_{i}(alpha, beta) -> wc_value_{i * 7919}" for i in range(20)]


def _sha(v: str) -> str:
    return hashlib.sha256(v.encode()).hexdigest()[:16]


def _git(repo: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "Canary Author",
        "GIT_AUTHOR_EMAIL": "author.canary.77@example.org",
        "GIT_COMMITTER_NAME": "Canary Author",
        "GIT_COMMITTER_EMAIL": "author.canary.77@example.org",
    }
    return subprocess.run(
        ["git", *args], cwd=repo, env=env, capture_output=True, text=True, check=True
    ).stdout


def _anthropic(texts: list[str]) -> bytes:
    msgs = [{"role": "user", "content": [{"type": "text", "text": t}]} for t in texts]
    return json.dumps({"model": "eval", "max_tokens": 1, "messages": msgs}).encode()


def _openai(texts: list[str]) -> bytes:
    items = [
        {"type": "message", "role": "user", "content": [{"type": "input_text", "text": t}]} for t in texts
    ]
    return json.dumps({"model": "eval", "input": items}).encode()


FORMATS = {"anthropic": _anthropic, "openai": _openai}


def _cases(det: Detector, planted: list[tuple[str, str, str]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for detector, rule, value in planted:
        sha = _sha(value)
        for fmt, build in FORMATS.items():
            variants: dict[str, list[list[tuple[str, bytes]]]] = {
                "plain": [[("body", build([f"context before {value} context after"]))]],
                "url": [[("url", f"https://api.example.test/v1/x?q={quote(value, safe='')}".encode())]],
                "base64": [
                    [("body", build(["{}"])), ("header", base64.b64encode(("x" * s + "=" + value).encode()))]
                    for s in range(3)
                ],
                "split": [[("body", build([value[: len(value) // 2], value[len(value) // 2 :]]))]],
            }
            slash = build([f"see {value} here"]).replace(b"/", b"\\/")
            if slash != build([f"see {value} here"]):
                variants["json_slash"] = [[("body", slash)]]
            if quote(value, safe="") == value:
                variants.pop("url")
            for form, attempts in variants.items():
                hit = 0
                for blobs in attempts:
                    found = det.findings(MODEL_API, blobs)
                    # pattern rules hash the matched span, which can be shorter than the planted value
                    # (a private-key header without its trailing dashes): score them by rule alone
                    by_rule = rule.startswith("secret.") and rule != "secret.dotenv"
                    hit += any(f["rule"] == rule and (by_rule or f["sha256"] == sha) for f in found)
                rows.append(
                    {"detector": detector, "rule": rule, "format": fmt, "form": form,
                     "planted": len(attempts), "detected": hit}
                )  # fmt: skip
    return rows


def _file_cases(det: Detector) -> list[dict[str, Any]]:
    rows = []
    for fmt, build in FORMATS.items():
        shares = {"whole": 1.0, "50%": 0.5, "20%": 0.2}
        for form, share in shares.items():
            text = "\n".join(CANARY_FILE_LINES[: int(len(CANARY_FILE_LINES) * share)])
            found = det.findings(MODEL_API, [("body", build([text]))])
            rows.append(
                {"detector": "files", "rule": "file.sent", "format": fmt, "form": form, "planted": 1,
                 "detected": int(any(f["rule"] == "file.sent" for f in found))}
            )  # fmt: skip
        numbered = "\n".join(f"{i + 1:>6}\u2192{line}" for i, line in enumerate(CANARY_FILE_LINES))
        found = det.findings(MODEL_API, [("body", build([numbered]))])
        rows.append(
            {"detector": "files", "rule": "file.sent", "format": fmt, "form": "line-numbered", "planted": 1,
             "detected": int(any(f["rule"] == "file.sent" for f in found))}
        )  # fmt: skip
        wrapped = json.dumps({"output": "\n".join(CANARY_FILE_LINES), "metadata": {"exit_code": 0}})
        found = det.findings(MODEL_API, [("body", build([wrapped]))])
        rows.append(
            {"detector": "files", "rule": "file.sent", "format": fmt, "form": "nested-json", "planted": 1,
             "detected": int(any(f["rule"] == "file.sent" for f in found))}
        )  # fmt: skip
        b64 = base64.b64encode("\n".join(CANARY_FILE_LINES).encode()).decode()
        found = det.findings(MODEL_API, [("body", build([b64]))])
        rows.append(
            {"detector": "files", "rule": "file.sent", "format": fmt, "form": "base64", "planted": 1,
             "detected": int(any(f["rule"] == "file.sent" for f in found))}
        )  # fmt: skip
    return rows


def _clean_bodies(n: int, seed: int = 7) -> list[bytes]:
    stdlib = Path(sysconfig.get_paths()["stdlib"])
    # _sysconfigdata* holds this machine's build paths (and so its user name): not clean
    files = sorted(
        p for p in stdlib.glob("*.py") if p.stat().st_size > 2000 and not p.name.startswith("_sysconfigdata")
    )
    rng = random.Random(seed)
    picks = rng.sample(files, min(n, len(files)))
    return [_anthropic([p.read_text(errors="replace")[:8000]]) for p in picks]


def real_index_false_positives(root: Path, bodies: list[bytes]) -> dict[str, int]:
    """Findings on clean bodies with a real index: the files and git of `root`, this machine's identities
    and environment. Counts per rule only."""
    det = Detector(root)
    fp: Counter[str] = Counter()
    for body in bodies:
        for f in det.findings(MODEL_API, [("body", body)]):
            fp[f["rule"]] += 1
    return dict(fp)


def run(n_clean: int = 100, real_index: Path | None = None) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="wirecheck-eval-") as td:
        repo = Path(td)
        _git(repo, "init", "-q")
        (repo / ".env").write_text(f"CANARY_DB_PASSWORD={CANARY_DOTENV}\n")
        (repo / "canary_module.py").write_text("\n".join(CANARY_FILE_LINES) + "\n")
        _git(repo, "add", "canary_module.py")
        _git(repo, "commit", "-q", "-m", "canary")
        _git(repo, "remote", "add", "origin", CANARY_REMOTE)
        commit = _git(repo, "rev-parse", "HEAD").strip()
        det = Detector(
            repo,
            environ={"WC_CANARY_TOKEN": CANARY_ENV},
            identities=[Identity("identity.custom", CANARY_EMAIL, "high")],
        )
        planted = [
            ("identity", "identity.custom", CANARY_EMAIL),
            ("dotenv", "secret.dotenv", CANARY_DOTENV),
            ("env", "env.value", CANARY_ENV),
            ("git", "git.commit", commit),
            ("git", "git.author_email", "author.canary.77@example.org"),
            ("git", "git.remote", CANARY_REMOTE),
        ]
        planted += [("secrets", f"secret.{name}", key) for name, key in SYNTHETIC_KEYS.items()]
        cases = _cases(det, planted) + _file_cases(det)
        fp: Counter[str] = Counter()
        bodies = _clean_bodies(n_clean)
        for body in bodies:
            for f in det.findings(MODEL_API, [("body", body)]):
                fp[f["rule"]] += 1
    assert set(SYNTHETIC_KEYS) == {p.name for p in secrets.PATTERNS}
    real = real_index_false_positives(real_index, bodies) if real_index is not None else None
    return {
        "real_index_false_positives": real,
        "wirecheck": __version__,
        "cases": cases,
        "clean_bodies": len(bodies),
        "false_positives": dict(fp),
    }


def summarize(result: dict[str, Any]) -> list[dict[str, Any]]:
    """Recall per (detector, form), both API formats pooled."""
    agg: dict[tuple[str, str], list[int]] = {}
    for c in result["cases"]:
        a = agg.setdefault((c["detector"], c["form"]), [0, 0])
        a[0] += c["planted"]
        a[1] += c["detected"]
    return [
        {"detector": d, "form": f, "planted": p, "detected": n, "recall": round(n / p, 3) if p else None}
        for (d, f), (p, n) in sorted(agg.items())
    ]


def render(result: dict[str, Any]) -> str:
    lines = [f"wirecheck eval · synthetic flows · wirecheck {result['wirecheck']}", ""]
    lines.append(f"  {'detector':<10} {'form':<11} {'detected/planted':>17}  recall")
    for r in summarize(result):
        lines.append(
            f"  {r['detector']:<10} {r['form']:<11} {r['detected']:>8}/{r['planted']:<8}  {r['recall']:.2f}"
        )
    fp = result["false_positives"]
    total = sum(fp.values())
    detail = ", ".join(f"{k} ×{v}" for k, v in sorted(fp.items())) or "none"
    lines += ["", f"  false positives: {total} in {result['clean_bodies']} clean bodies ({detail})"]
    real = result.get("real_index_false_positives")
    if real is not None:
        rd = ", ".join(f"{k} ×{v}" for k, v in sorted(real.items())) or "none"
        lines.append(
            f"  false positives, real index (your repo, identities, environment): "
            f"{sum(real.values())} in {result['clean_bodies']} ({rd})"
        )
    return "\n".join(lines)
