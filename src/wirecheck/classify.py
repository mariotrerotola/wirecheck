"""Destination classes: what kind of thing a request is, from where it goes.

Rules are data. The first rule that matches wins; a JSON-RPC body marks an MCP call whatever the host.
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass

MODEL_API = "model_api"
TELEMETRY = "telemetry"
ERROR_REPORTING = "error_reporting"
MCP = "mcp"
CONFIG = "config"
UPDATE = "update"
AUTH = "auth"
UNKNOWN = "unknown"


@dataclass(frozen=True)
class Rule:
    host: str
    path: str
    cls: str


RULES: tuple[Rule, ...] = (
    # Anthropic / Claude Code
    Rule("api.anthropic.com", "/v1/messages*", MODEL_API),
    Rule("api.anthropic.com", "/api/event_logging/*", TELEMETRY),
    Rule("api.anthropic.com", "/api/eval/*", CONFIG),
    Rule("api.anthropic.com", "/api/claude_cli/*", CONFIG),
    Rule("api.anthropic.com", "/api/claude_code/*", CONFIG),
    Rule("api.anthropic.com", "/api/hello", CONFIG),
    Rule("api.anthropic.com", "/mcp-registry/*", CONFIG),
    Rule("api.anthropic.com", "/api/oauth/*", AUTH),
    Rule("api.anthropic.com", "/api/web/domain_info*", CONFIG),
    Rule("console.anthropic.com", "/v1/oauth/*", AUTH),
    Rule("mcp-proxy.anthropic.com", "*", MCP),
    Rule("statsig.anthropic.com", "*", TELEMETRY),
    # OpenAI / Codex
    Rule("chatgpt.com", "/backend-api/codex/responses*", MODEL_API),
    Rule("api.openai.com", "/v1/responses*", MODEL_API),
    Rule("chatgpt.com", "/backend-api/codex/analytics-events/*", TELEMETRY),
    Rule("ab.chatgpt.com", "/otlp/*", TELEMETRY),
    Rule("chatgpt.com", "/backend-api/ps/mcp*", MCP),
    Rule("chatgpt.com", "/backend-api/*", CONFIG),
    Rule("auth.openai.com", "*", AUTH),
    # shared services
    Rule("*.datadoghq.com", "*", TELEMETRY),
    Rule("*.ingest.sentry.io", "*", ERROR_REPORTING),
    Rule("*.ingest.*.sentry.io", "*", ERROR_REPORTING),
    Rule("sentry.io", "*", ERROR_REPORTING),
    Rule("*.statsig.com", "*", TELEMETRY),
    Rule("*.segment.io", "*", TELEMETRY),
    Rule("registry.npmjs.org", "*", UPDATE),
    Rule("storage.googleapis.com", "*", UPDATE),
)


def classify(host: str, path: str, body: bytes = b"") -> str:
    host = host.lower()
    for rule in RULES:
        if fnmatch.fnmatch(host, rule.host) and fnmatch.fnmatch(path, rule.path):
            return rule.cls
    if looks_like_jsonrpc(body) or path.rstrip("/").endswith("/mcp"):
        return MCP
    return UNKNOWN


def looks_like_jsonrpc(body: bytes) -> bool:
    head = body[:400]
    return b'"jsonrpc"' in head and b'"method"' in head
