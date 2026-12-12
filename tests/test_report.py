import copy
import html
import re
from typing import Any

import pytest

from wirecheck import __version__, summary
from wirecheck.report import render_html

ALL_SECTIONS = [
    "IDENTITY",
    "SECRETS",
    "FILES",
    "ENV",
    "GIT",
    "CONTEXT",
    "MODEL",
    "TELEMETRY",
    "MCP",
    "MODEL API",
    "CONFIG",
    "UNKNOWN",
    "TLS",
    "NO REPLY",
    "BYPASS",
    "LOCAL",
]
EVIL_HOST = 'evil"host.example'


def _finding(rule: str, severity: str, preview: str, dest: str, cls: str, **kw: Any) -> dict[str, Any]:
    return {
        "rule": rule,
        "severity": severity,
        "base": severity,
        "sha256": "ab" * 32,
        "preview": preview,
        "destination": dest,
        "class": cls,
        "count": kw.get("count", 1),
        "encoding": kw.get("encoding", "plain"),
        "where": kw.get("where", "body"),
    }


def realistic() -> dict[str, Any]:
    return {
        "tool": "claude-cli 2.0.14",
        "mode": "quick",
        "schema": 2,
        "requests": 42,
        "hosts": ["api.anthropic.com", "statsig.anthropic.com", EVIL_HOST],
        "by_class": {
            "model_api": {"api.anthropic.com /v1/messages": 9},
            "telemetry": {"statsig.anthropic.com /v1/rgstr": 5},
            "error_reporting": {"o1.ingest.sentry.io /api/{n}/envelope/": 2},
            "mcp": {"mcp.example.com /sse": 3},
            "config": {"api.anthropic.com /api/oauth/profile": 1},
            "update": {"storage.googleapis.com /claude-code-dist/stable": 1},
            "unknown": {f"{EVIL_HOST} /collect": 4},
        },
        "endpoints": {},
        "findings": [
            # deliberately unsorted: the report must sort by severity
            _finding("git.branch", "low", "fea***", "api.anthropic.com /v1/messages", "model_api"),
            _finding(
                "identity.account_email",
                "info",
                "s***@e***.org",
                "api.anthropic.com /api/oauth/profile",
                "auth",
                where="credential",
            ),
            _finding(
                "identity.account_email",
                "high",
                "s***@e***.org",
                "statsig.anthropic.com /v1/rgstr",
                "telemetry",
                count=5,
            ),
            _finding(
                "secret.dotenv",
                "high",
                "<script>alert(1)</script>",
                f"{EVIL_HOST} /collect",
                "unknown",
                encoding="base64",
                where="header",
            ),
            _finding("file.sent", "medium", "src/app.py", "api.anthropic.com /v1/messages", "model_api"),
            _finding("env.value", "medium", "HOME=/U***", "api.anthropic.com /v1/messages", "model_api"),
        ],
        "searched": {"identity.account_email": 1, "secret.dotenv": 3, "file.sent": 120},
        "model_calls": [
            {
                "model": "claude-later",
                "t": 9.0,
                "api": "anthropic",
                "system_bytes": 1,
                "tools_bytes": 1,
                "history_bytes": 1,
                "last_user_bytes": 1,
            },
            {
                "model": "claude-sonnet-x",
                "t": 1.5,
                "api": "anthropic",
                "input_tokens": 18234,
                "system_bytes": 12000,
                "system_msg_bytes": 0,
                "tools_bytes": 30000,
                "tool_names": ["Bash", "Read", "Edit"],
                "history_bytes": 2048,
                "last_user_bytes": 300,
            },
        ],
        "incomplete": {"api.anthropic.com /v1/messages": 1},
        "ws_models": {"gpt-5-codex (reasoning: high)": 2},
        "tls_failed": {"pinned.example.com": 3},
        "bypass": [{"command": "/usr/bin/node cli.js", "pid": 123, "remote": "203.0.113.5:443"}],
        "local": [{"command": "node", "pid": 124, "remote": "127.0.0.1:9229"}],
        "accounting": {"available": True, "interval": 0.2, "samples": 90, "elapsed": 18.25},
        "meta": {"mode": "quick"},
    }


def _sections(page: str) -> list[str]:
    return re.findall(r"<section[^>]*><h2>([^<]+)</h2>", page)


def test_realistic_report_has_every_section_in_order() -> None:
    page = render_html(realistic())
    assert _sections(page) == ALL_SECTIONS
    assert page.startswith("<!doctype html>")
    assert "default-src 'none'; style-src 'unsafe-inline'" in page
    assert "<script" not in page.lower().replace("&lt;script", "")


def test_header_values_tally_and_mode_line() -> None:
    page = render_html(realistic())
    header = page.split("</header>")[0]
    assert "claude-cli 2.0.14" in header
    assert "quick mode" in header and "42 requests" in header and "3 hosts" in header
    assert "18.2s elapsed" in header
    assert "what this machine&#x27;s setup sends" in header
    tally = dict(re.findall(r'<span class="sev sev-(\w+)">\w+</span> (\d+)</li>', header))
    assert tally == {"high": "2", "medium": "2", "low": "1", "info": "1"}


def test_strict_mode_line_and_bypass() -> None:
    data = realistic()
    data["mode"] = "strict"
    page = render_html(data)
    assert "what this tool version sends in a clean container" in page
    assert "not possible by construction" in page


def test_findings_sorted_by_severity_with_model_context_marker() -> None:
    page = render_html(realistic())
    identity = page.split('<section id="identity">')[1].split("</section>")[0]
    sevs = re.findall(r'<span class="sev sev-(\w+)">', identity)
    assert sevs == ["high", "info"]
    rows = identity.split("<tr>")[2:]
    assert "(model context)" not in rows[0]  # telemetry destination
    assert "(model context)" not in rows[1]  # auth, but info severity
    assert "credential header (likely a login token)" in rows[1]
    git = page.split('<section id="git">')[1].split("</section>")[0]
    assert "(model context)" in git and "branch name" in git
    assert "×5" in identity


def test_all_values_are_escaped() -> None:
    page = render_html(realistic())
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert EVIL_HOST not in page
    assert "evil&quot;host.example" in page
    # the host appears in the header, the finding destination, and the UNKNOWN endpoint list
    assert page.count("evil&quot;host.example") >= 3


def test_hostile_keys_and_severity_cannot_inject_markup() -> None:
    data = realistic()
    data["findings"][0]["severity"] = '"><b>x'
    data["tls_failed"] = {"<i>sni</i>": 1}
    data["incomplete"] = {"<u>h</u> /p": 2}
    data["ws_models"] = {"<em>m</em>": 1}
    data["tool"] = "<b>tool</b>"
    page = render_html(data)
    for raw in ("<b>", "<i>", "<u>", "<em>"):
        assert raw not in page
    assert "&lt;i&gt;sni&lt;/i&gt;" in page and "&lt;b&gt;tool&lt;/b&gt;" in page


def test_context_uses_first_sent_call_and_draws_bar() -> None:
    page = render_html(realistic())
    ctx = page.split('<section id="context">')[1].split("</section>")[0]
    assert "claude-sonnet-x" in ctx and "18,234 input tokens" in ctx
    assert "system prompt 11.7 KB" in ctx and "tools 29.3 KB (3)" in ctx
    assert "2 model call(s) in total" in ctx
    widths = [float(w) for w in re.findall(r'style="width:([\d.]+)%"', ctx)]
    assert len(widths) == 4  # system messages are 0 bytes and get no segment
    assert sum(widths) == pytest.approx(100, abs=0.05)
    assert "last user turn: 300 B" in ctx


def test_context_bar_for_openai_responses_uses_disjoint_parts() -> None:
    data = realistic()
    data["model_calls"] = [
        {
            "api": "openai_responses",
            "t": 1,
            "model": "gpt-5-codex",
            "instructions_bytes": 1000,
            "system_msg_bytes": 500,
            "tools_bytes": 2000,
            "tool_names": ["shell"],
            "input_bytes": 1500,
            "last_user_bytes": 200,
        }
    ]
    ctx = render_html(data).split('<section id="context">')[1].split("</section>")[0]
    assert "other input: 800 B" in ctx
    widths = [float(w) for w in re.findall(r'style="width:([\d.]+)%"', ctx)]
    assert sum(widths) == pytest.approx(100, abs=0.05)
    assert widths[0] == pytest.approx(100 * 1000 / 4500, abs=0.01)


def test_context_without_sizes_has_no_bar() -> None:
    data = realistic()
    data["model_calls"] = [{"t": 0, "api": "openai_responses"}]
    ctx = render_html(data).split('<section id="context">')[1].split("</section>")[0]
    assert "model n/a" in ctx and 'class="bar"' not in ctx


def test_absence_wording_with_searched_data() -> None:
    data = realistic()
    data["findings"] = []
    data["bypass"] = []
    page = render_html(data)
    assert "none detected (searched: account email)" in page
    assert "none detected (3 patterns and .env values searched)" in page
    assert "none detected (120 files indexed, ≥30% of lines)" in page
    assert "none detected (nothing found locally to search for)" in page  # ENV and GIT
    assert "none observed (sampled every 0.2 s, 90 samples" in page
    assert "nothing was sent" not in page.lower()
    tally = dict(re.findall(r'<span class="sev sev-(\w+)">\w+</span> (\d+)</li>', page))
    assert tally == {"high": "0", "medium": "0", "low": "0", "info": "0"}


def test_empty_summary_report() -> None:
    page = render_html(summary.to_json(summary.Summary()))
    assert _sections(page) == [
        "IDENTITY",
        "SECRETS",
        "FILES",
        "ENV",
        "GIT",
        "TELEMETRY",
        "MCP",
        "MODEL API",
        "CONFIG",
        "UNKNOWN",
        "BYPASS",
    ]
    assert "unknown tool" in page and "0 requests" in page and "0 hosts" in page
    assert "elapsed n/a" in page
    assert page.count('<p class="none">not checked</p>') == 5  # schema 1, nothing searched
    assert "not checked: lsof not found" in page
    assert "nothing was sent" not in page.lower()
    tally = dict(re.findall(r'<span class="sev sev-(\w+)">\w+</span> (\d+)</li>', page))
    assert tally == {"high": "0", "medium": "0", "low": "0", "info": "0"}


def test_no_urls_or_external_references_in_template() -> None:
    empty = render_html(summary.to_json(summary.Summary()))
    for page in (empty, render_html(realistic())):
        assert "http://" not in page and "https://" not in page
        for marker in ("<script", "<link", "<img", "<iframe", "src=", "href=", "url(", "@import"):
            assert marker not in page.lower()


def test_urls_only_appear_inside_data_values() -> None:
    data = realistic()
    data["findings"][0]["preview"] = "https://example.com/x?y=1"
    page = render_html(data)
    assert page.count("https://") == 1
    data_free = page.replace(html.escape("https://example.com/x?y=1"), "")
    assert "http://" not in data_free and "https://" not in data_free


def test_footer_and_version() -> None:
    page = render_html(realistic())
    footer = page.split("<footer>")[1]
    assert (
        "Generated by wirecheck. Contains only redacted data: hashes, masked previews, hosts and sizes."
        in footer
    )
    assert __version__ in footer


def test_input_is_not_mutated() -> None:
    data = realistic()
    before = copy.deepcopy(data)
    render_html(data)
    assert data == before


def test_network_section_is_rendered_and_escaped() -> None:
    from wirecheck.report import render_html

    page = render_html(
        {
            "tool": "t",
            "mode": "strict",
            "network": {
                "dns": ["a.example", "<b>.example"],
                "resolved_no_http": ["<b>.example"],
                "udp": {"1.1.1.1:443": 2},
                "tcp_connections": 3,
                "tcp_non_443": {},
            },
        }
    )
    assert "<h2>NETWORK</h2>" in page
    assert "resolved, no HTTP request seen: &lt;b&gt;.example" in page
    assert "UDP (not DNS) → 1.1.1.1:443 ×2" in page
