"""Command line: `wirecheck run -- <agent> ...` and `wirecheck show [session]`."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, launcher, summary


def _session_dir(ref: str) -> Path:
    root = launcher.HOME / "sessions"
    if ref == "last":
        dirs = sorted(p for p in root.glob("*") if p.is_dir()) if root.exists() else []
        if not dirs:
            sys.exit("wirecheck: no sessions yet")
        return dirs[-1]
    d = root / ref
    if not d.is_dir():
        sys.exit(f"wirecheck: no session {ref}")
    return d


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="wirecheck", description="See what your AI coding agent sends, and to whom."
    )
    p.add_argument("--version", action="version", version=f"wirecheck {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="run a command through wirecheck (quick mode)")
    r.add_argument("--json", action="store_true", help="print the summary as JSON")
    r.add_argument("command", nargs=argparse.REMAINDER, help="-- then the command to run")
    s = sub.add_parser("show", help="show the summary of a session")
    s.add_argument("session", nargs="?", default="last")
    s.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    if args.cmd == "run":
        cmd = args.command[1:] if args.command[:1] == ["--"] else args.command
        if not cmd:
            p.error("give the command after --, e.g. wirecheck run -- claude -p 'say OK'")
        session, rc, _, _ = launcher.run(cmd)
        out = summary.load(session.dir)
        print(file=sys.stderr)
        if args.json:
            print(json.dumps(summary.to_json(out), indent=2))
        else:
            print(summary.render(out), file=sys.stderr)
            print(
                f"\n  session {session.id} (redacted events only): wirecheck show {session.id}",
                file=sys.stderr,
            )
        return rc

    d = _session_dir(args.session)
    out = summary.load(d)
    print(json.dumps(summary.to_json(out), indent=2) if args.json else summary.render(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
