"""Command line.

wirecheck run [--strict] -- <agent> ...   run an agent and report what it sends, and to whom
wirecheck show [session|last]             terminal summary of a session
wirecheck report [session] --html FILE    shareable, redacted HTML report
wirecheck diff A B                        what changed between two sessions
wirecheck check [session] [--policy P]    declared vs observed
wirecheck eval                            detector recall and false positives (synthetic flows)
wirecheck sessions                        list sessions
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, launcher, summary


def _session_dir(ref: str) -> Path:
    root = launcher.HOME / "sessions"
    dirs = sorted(p for p in root.glob("*") if p.is_dir()) if root.exists() else []
    if ref == "last" or ref.startswith("last~"):
        back = int(ref.partition("~")[2] or 0)
        if len(dirs) <= back:
            sys.exit("wirecheck: not enough sessions yet")
        return dirs[-1 - back]
    d = root / ref
    if d.is_dir():
        return d
    matches = [p for p in dirs if p.name.startswith(ref)]
    if len(matches) == 1:
        return matches[0]
    sys.exit(f"wirecheck: no session {ref}")


def _dump(obj: object) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="wirecheck", description="See what your AI coding agent sends, and to whom."
    )
    p.add_argument("--version", action="version", version=f"wirecheck {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="run a command through wirecheck")
    r.add_argument(
        "--strict", action="store_true", help="run inside a container whose only exit is the proxy"
    )
    r.add_argument(
        "--agent-version",
        metavar="X.Y.Z",
        help="strict mode: agent version to install in the container (default: the one installed here)",
    )
    r.add_argument("--json", action="store_true", help="print the summary as JSON")
    r.add_argument(
        "--quiet", action="store_true", help="print nothing after the run (for shell wrappers and the app)"
    )
    r.add_argument("command", nargs=argparse.REMAINDER, help="-- then the command to run")

    s = sub.add_parser("show", help="show the summary of a session")
    s.add_argument("session", nargs="?", default="last")
    s.add_argument("--json", action="store_true")

    rep = sub.add_parser("report", help="write a shareable HTML report (redacted data only)")
    rep.add_argument("session", nargs="?", default="last")
    rep.add_argument("--html", required=True, metavar="FILE")

    d = sub.add_parser("diff", help="what changed between two sessions")
    d.add_argument("a")
    d.add_argument("b", nargs="?", default="last")
    d.add_argument("--json", action="store_true")

    c = sub.add_parser("check", help="compare a session with the tool's documented destinations")
    c.add_argument("session", nargs="?", default="last")
    c.add_argument("--policy", help="built-in name (claude-code, codex) or a YAML file; default: by tool")
    c.add_argument("--json", action="store_true")

    e = sub.add_parser("eval", help="measure detectors on synthetic flows")
    e.add_argument("--clean", type=int, default=100, help="number of clean bodies for false positives")
    e.add_argument(
        "--real-index",
        nargs="?",
        const=".",
        metavar="DIR",
        help="also count false positives against DIR's files and git, your identities and environment",
    )
    e.add_argument("--json", action="store_true")

    ss = sub.add_parser("sessions", help="list sessions")
    ss.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    if args.cmd == "run":
        cmd = args.command[1:] if args.command[:1] == ["--"] else args.command
        if not cmd:
            p.error("give the command after --, e.g. wirecheck run -- claude -p 'say OK'")
        if args.strict:
            session, rc = launcher.run_strict(cmd, agent_version=args.agent_version)
        else:
            session, rc, _, _ = launcher.run(cmd)
        out = summary.load(session.dir)
        if args.quiet:
            return rc
        print(file=sys.stderr)
        if args.json:
            _dump(summary.to_json(out))
        else:
            print(summary.render(out), file=sys.stderr)
            print(
                f"\n  session {session.id} (redacted events only): wirecheck show {session.id}",
                file=sys.stderr,
            )
        return rc

    if args.cmd == "eval":
        from . import evaluate

        result = evaluate.run(
            n_clean=args.clean, real_index=Path(args.real_index) if args.real_index else None
        )
        if args.json:
            _dump({**result, "summary": evaluate.summarize(result)})
        else:
            print(evaluate.render(result))
        return 0

    if args.cmd == "sessions":
        from . import policy

        root = launcher.HOME / "sessions"
        rows = []
        for sd in sorted(root.glob("*")) if root.exists() else []:
            if sd.is_dir():
                sj = summary.to_json(summary.load(sd))
                rows.append(
                    {
                        "id": sd.name,
                        "mode": sj["mode"],
                        "tool": sj["tool"],
                        "started": sj["meta"].get("started"),
                        "finished": (sd / "accounting.json").exists(),
                        "updated": max(
                            (f.stat().st_mtime for f in sd.iterdir() if f.is_file()), default=None
                        ),
                        "requests": sj["requests"],
                        "findings": len(sj["findings"]),
                        "warnings": len(policy.warnings(sj)),
                        "bypass": len(sj["bypass"] or []),
                    }
                )
        if args.json:
            _dump(rows)
        else:
            for row in rows:
                print(
                    f"{row['id']}  {row['mode']:<6} {row['tool']:<28} {row['requests']:>4} requests  "
                    f"{row['findings']} findings"
                )
        return 0

    if args.cmd == "diff":
        from . import diff

        a, b = (summary.to_json(summary.load(_session_dir(x))) for x in (args.a, args.b))
        changes = diff.compare(a, b)
        if args.json:
            _dump(changes.to_json())
        else:
            print(diff.render(changes))
        return 0

    data = summary.to_json(summary.load(_session_dir(args.session)))

    if args.cmd == "check":
        from . import policy

        try:
            manifest = (
                policy.load_manifest(args.policy) if args.policy else policy.pick_manifest(data["tool"])
            )
        except FileNotFoundError as exc:
            sys.exit(f"wirecheck: {exc}")
        if manifest is None:
            sys.exit(f"wirecheck: no built-in policy for {data['tool']!r}; pass --policy")
        verdicts = policy.check(data, manifest)
        if args.json:
            _dump([v.__dict__ | {"violation": v.violation} for v in verdicts])
        else:
            print(policy.render(verdicts, manifest, data["meta"].get("controls", [])))
        return 1 if any(v.violation for v in verdicts) else 0

    if args.cmd == "report":
        from . import report

        Path(args.html).write_text(report.render_html(data))
        print(f"wrote {args.html} (redacted data only)", file=sys.stderr)
        return 0

    if args.json:
        from . import policy

        data["warnings"] = policy.warnings(data)
    print(
        json.dumps(data, indent=2, ensure_ascii=False)
        if args.json
        else summary.render(summary.load(_session_dir(args.session)))
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
