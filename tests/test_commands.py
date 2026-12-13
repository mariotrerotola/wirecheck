"""diff, check (policy), eval and the command line, on synthetic data."""

import json
from pathlib import Path
from typing import Any

import pytest

from wirecheck import cli, diff, evaluate, launcher, policy, summary


def _data(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "tool": "claude-cli 2.1.314",
        "endpoints": {
            "api.anthropic.com /v1/messages": {
                "class": "model_api",
                "count": 2,
                "header_names": ["content-type", "user-agent"],
                "user_agents": ["claude-cli/2.1.314 (external, cli)"],
            },
            "api.anthropic.com /api/event_logging/v2/batch": {"class": "telemetry", "count": 4},
        },
        "findings": [
            {
                "rule": "identity.account_email",
                "destination": "api.anthropic.com /v1/messages",
                "severity": "medium",
            }
        ],
        "model_calls": [
            {"t": 1, "model": "m", "system_bytes": 9000, "tools_bytes": 60000, "tool_names": ["Bash", "Read"]}
        ],
        "bypass": [],
        "meta": {"controls": []},
    }
    base.update(over)
    return base


def test_diff_reports_new_endpoint_header_ua_finding_and_context() -> None:
    a = _data()
    b = json.loads(json.dumps(a))
    b["tool"] = "claude-cli 2.1.335"
    b["endpoints"]["api.anthropic.com /v1/messages"]["header_names"].append("x-new-header")
    b["endpoints"]["api.anthropic.com /v1/messages"]["user_agents"] = ["claude-cli/2.1.335 (u***@e***.com)"]
    b["endpoints"]["http-intake.logs.us5.datadoghq.com /api/v2/logs"] = {"class": "telemetry", "count": 1}
    b["findings"].append({"rule": "secret.dotenv", "destination": "x /y", "severity": "high"})
    b["model_calls"][0]["tools_bytes"] = 90000
    b["model_calls"][0]["tool_names"].append("WebFetch")
    text = diff.render(diff.compare(a, b))
    assert "+ endpoint http-intake.logs.us5.datadoghq.com /api/v2/logs [telemetry]" in text
    assert "x-new-header" in text
    assert "user-agent on api.anthropic.com /v1/messages" in text
    assert "+ finding HIGH secret.dotenv → x /y" in text
    assert "context tools_bytes: 60,000 → 90,000 (+50%)" in text
    assert "+ model tools: WebFetch" in text


def test_diff_ignores_small_size_changes_and_reports_no_change() -> None:
    a = _data()
    b = json.loads(json.dumps(a))
    b["model_calls"][0]["system_bytes"] = 9300  # +3%: below the 10% threshold
    d = diff.compare(a, b)
    assert d.empty
    assert "no differences detected" in diff.render(d)


def test_check_flags_undeclared_and_should_be_off() -> None:
    m = policy.load_manifest("claude-code")
    data = _data()
    data["endpoints"]["api.anthropic.com /api/claude_code_penguin_mode"] = {"class": "unknown", "count": 1}
    data["endpoints"]["mcp.example.com /mcp"] = {"class": "mcp", "count": 3}
    data["endpoints"]["tracker.example.net /collect"] = {"class": "unknown", "count": 1}
    data["endpoints"]["api.figma.com /.well-known/oauth-authorization-server"] = {
        "class": "unknown",
        "count": 1,
    }
    data["endpoints"]["registry.npmjs.org /chrome-devtools-mcp"] = {"class": "update", "count": 1}
    data["meta"] = {"controls": ["DISABLE_TELEMETRY"]}
    verdicts = {v.endpoint: v for v in policy.check(data, m)}
    assert verdicts["api.anthropic.com /v1/messages"].kind == "ok"
    assert verdicts["api.anthropic.com /api/event_logging/v2/batch"].kind == "should_be_off"
    assert verdicts["api.anthropic.com /api/claude_code_penguin_mode"].kind == "undocumented"
    assert not verdicts["api.anthropic.com /api/claude_code_penguin_mode"].violation
    assert verdicts["mcp.example.com /mcp"].kind == "yours"
    assert not verdicts["mcp.example.com /mcp"].violation
    assert verdicts["tracker.example.net /collect"].kind == "undeclared"
    assert verdicts["registry.npmjs.org /chrome-devtools-mcp"].kind == "yours"
    assert verdicts["api.figma.com /.well-known/oauth-authorization-server"].kind == "yours"
    text = policy.render(list(verdicts.values()), m, ["DISABLE_TELEMETRY"])
    assert "SHOULD BE OFF" in text and "2 violation(s)" in text


def test_controls_record_names_only_and_codex_config(tmp_path: Path) -> None:
    (tmp_path / ".codex").mkdir()
    (tmp_path / ".codex" / "config.toml").write_text(
        '[analytics]\nenabled = false\n[otel]\nmetrics_exporter = "none"\n'
    )
    out = policy.controls({"DISABLE_TELEMETRY": "1", "DO_NOT_TRACK": "", "SECRET": "x"}, home=tmp_path)
    assert out == ["DISABLE_TELEMETRY", "codex:analytics.enabled=false", "codex:otel.metrics_exporter=none"]


def test_manifests_load_and_pick_by_tool() -> None:
    assert policy.builtin_names() == ["claude-code", "codex"]
    picked = policy.pick_manifest("codex_cli_rs 0.174.0")
    assert picked is not None and picked.tool == "codex"
    claude = policy.pick_manifest("claude-cli 2.1.314")
    assert claude is not None and claude.tool == "claude-code"


def test_eval_meets_its_decision_rule_on_supported_forms() -> None:
    result = evaluate.run(n_clean=20)
    rows = {(r["detector"], r["form"]): r for r in evaluate.summarize(result)}
    for det in ("identity", "dotenv", "env", "git"):
        assert rows[(det, "plain")]["recall"] == 1.0
        assert rows[(det, "base64")]["recall"] == 1.0
    assert rows[("secrets", "plain")]["recall"] == 1.0
    assert rows[("files", "whole")]["recall"] == 1.0
    assert rows[("files", "20%")]["recall"] == 0.0  # below the threshold, by design
    assert sum(result["false_positives"].values()) == 0


def _fake_session(home: Path, sid: str, tool_ua: str) -> Path:
    d = home / "sessions" / sid
    d.mkdir(parents=True)
    ev = [
        {"kind": "session", "schema": 2, "searched": {"identity.custom": 1}},
        {
            "kind": "http",
            "host": "api.anthropic.com",
            "path": "/api/event_logging/v2/batch",
            "class": "telemetry",
            "headers": {"user-agent": tool_ua},
            "findings": [],
        },
    ]
    (d / "events.jsonl").write_text("\n".join(json.dumps(e) for e in ev))
    (d / "meta.json").write_text(json.dumps({"mode": "quick", "controls": ["DISABLE_TELEMETRY"]}))
    return d


def test_cli_show_diff_check_report_sessions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(launcher, "HOME", tmp_path)
    _fake_session(tmp_path, "20260101-000000-aaaa", "claude-cli/2.1.314")
    _fake_session(tmp_path, "20260102-000000-bbbb", "claude-cli/2.1.335")
    assert cli.main(["show"]) == 0
    assert "claude-cli" in capsys.readouterr().out
    assert cli.main(["diff", "20260101", "last"]) == 0
    assert "user-agent" in capsys.readouterr().out
    assert cli.main(["check", "last"]) == 1  # telemetry sent although DISABLE_TELEMETRY was set
    assert "SHOULD BE OFF" in capsys.readouterr().out
    out = tmp_path / "r.html"
    assert cli.main(["report", "last", "--html", str(out)]) == 0
    assert out.read_text().lstrip().lower().startswith("<!doctype html>")
    capsys.readouterr()
    assert cli.main(["sessions"]) == 0
    assert capsys.readouterr().out.count("quick") == 2
    assert summary.load(tmp_path / "sessions" / "20260101-000000-aaaa").schema == 2


def test_tool_from_codex_user_agents_and_first_call_skips_warmup() -> None:
    m = summary.TOOL_UA.search("codex_exec/0.177.1 (Mac OS 27.3.0; arm64) unknown")
    assert m and m.group(1) == "codex_exec"
    assert summary.TOOL_UA.search("codex-mcp-client/0.177.1") is None
    calls = [{"t": 1, "warmup": True, "input_bytes": 2}, {"t": 2, "input_bytes": 9000}, {"t": 3}]
    assert summary.first_call(calls) == calls[1]
    assert summary.first_call([{"t": 1, "warmup": True}]) == {"t": 1, "warmup": True}
    assert summary.first_call([]) is None


def test_strict_network_section_from_flows(tmp_path: Path) -> None:
    d = _fake_session(tmp_path, "20260103-000000-cccc", "claude-cli/2.1.314")
    (d / "meta.json").write_text(json.dumps({"mode": "strict"}))
    flows = [
        {"kind": "dns", "name": "api.anthropic.com", "type": "A"},
        {"kind": "dns", "name": "tracker.example.net", "type": "A"},
        {"kind": "conn", "proto": "udp", "dst": "10.0.0.53:53"},
        {"kind": "conn", "proto": "udp", "dst": "1.1.1.1:443"},
        {"kind": "conn", "proto": "tcp", "dst": "160.79.104.10:443"},
        {"kind": "conn", "proto": "tcp", "dst": "203.0.113.7:22"},
    ]
    (d / "flows.jsonl").write_text("\n".join(json.dumps(f) for f in flows))
    s = summary.load(d)
    text = summary.render(s)
    assert "NETWORK" in text
    assert "resolved, no HTTP request seen: tracker.example.net" in text
    assert "UDP (not DNS) → 1.1.1.1:443 ×1" in text
    assert "TCP, not port 443 → 203.0.113.7:22 ×1" in text
    assert summary.to_json(s)["network"]["tcp_connections"] == 2


def test_strict_records_only_forwarded_off_switches(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from wirecheck import strict

    seen: dict[str, Any] = {}

    def fake_run(cmd: list[str], session_dir: Path, **kw: Any) -> int:
        seen.update(kw)
        return 0

    monkeypatch.setattr(launcher, "HOME", tmp_path)
    monkeypatch.setattr(strict, "run", fake_run)
    monkeypatch.setattr(launcher, "_claude_access_token", lambda: None)
    monkeypatch.setattr(launcher, "installed_version", lambda tool: "9.9.9")
    monkeypatch.setenv("HOME", str(tmp_path))  # no ~/.codex/config.toml
    monkeypatch.setenv("DISABLE_TELEMETRY", "1")
    session, rc = launcher.run_strict(["claude", "-p", "x"], cwd=tmp_path)
    meta = json.loads((session.dir / "meta.json").read_text())
    assert rc == 0
    assert "DISABLE_TELEMETRY" in meta["controls"]
    assert set(meta["controls"]) <= set(seen["credentials"])
    assert seen["credentials"]["DISABLE_TELEMETRY"] == "1"
    assert not any(c.startswith("codex:") for c in meta["controls"])
    assert seen["versions"] == {"CLAUDE_CODE_VERSION": "9.9.9"}


def test_strict_rejects_bad_agent_version() -> None:
    from wirecheck import strict

    with pytest.raises(strict.StrictError):
        strict.ensure_image("tool", {"CODEX_VERSION": "1.0; rm"})


def test_warnings_only_for_unexpected_destinations_and_secrets() -> None:
    f = [
        # what the developer asked for: their data to the model API -> no warning
        {"rule": "file.sent", "destination": "api.anthropic.com /v1/messages", "severity": "medium"},
        # their own name inside their own token to an MCP server -> the credential, no warning
        {
            "rule": "identity.git_name",
            "destination": "api.mobbin.com /mcp",
            "where": "credential",
            "severity": "info",
        },
        # a file sent to a third-party MCP server -> warning
        {"rule": "file.sent", "destination": "mcp.example.com /mcp", "where": "body", "severity": "high"},
        # a secret to the vendor -> warning even though the host is first-party
        {"rule": "secret.aws_key", "destination": "api.anthropic.com /v1/messages", "severity": "high"},
    ]
    w = policy.warnings(_data(findings=f))
    assert [(x["rule"], x["destination"].split()[0]) for x in w] == [
        ("file.sent", "mcp.example.com"),
        ("secret.aws_key", "api.anthropic.com"),
    ]
    assert "not a" in w[0]["reason"] and w[1]["reason"] == "secret sent"
    # unknown tool: no vendor list to judge by, so only secrets warn
    assert [x["rule"] for x in policy.warnings(_data(tool="mystery 1.0", findings=f))] == ["secret.aws_key"]


def test_cli_sessions_json_show_warnings_and_quiet_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(launcher, "HOME", tmp_path)
    d = _fake_session(tmp_path, "20260101-000000-aaaa", "claude-cli/2.1.314")
    assert cli.main(["sessions", "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert rows[0]["id"] == d.name and rows[0]["finished"] is False and rows[0]["warnings"] == 0
    assert isinstance(rows[0]["updated"], float)
    (d / "accounting.json").write_text("{}")
    assert cli.main(["sessions", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["finished"] is True
    assert cli.main(["show", "last", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["warnings"] == []

    class S:
        id = "x"
        dir = d

    monkeypatch.setattr(launcher, "run", lambda cmd: (S, 7, None, None))
    assert cli.main(["run", "--quiet", "--", "true"]) == 7
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == ""
