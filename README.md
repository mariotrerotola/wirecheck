# wirecheck

See what your AI coding agent sends, and to whom.

```
uvx wirecheck run -- claude -p "say OK"
```

```
wirecheck · claude-code 2.1.314 · quick mode · 66 requests · 9 hosts · 14.2s

  IDENTITY   account email (s***@e***.com) → api.anthropic.com /v1/messages ×1 [plain in body]
  CONTEXT    first model call (…): 31,204 input tokens
             system prompt 8.8 KB · system messages 126.9 KB · tools 65.6 KB (14) · last user turn 657 B
  NO REPLY   http-intake.logs.….datadoghq.com /api/v2/logs ×1 (sent; no response recorded)
  TELEMETRY  api.anthropic.com /api/event_logging/v2/batch ×8
  MCP        15 calls to 5 hosts: …
  BYPASS     node (pid 4121) → 203.0.113.7:443
             content not visible in quick mode
```
*(shape of the output; numbers illustrative)*

## What it does

`wirecheck run -- <command>` starts a local proxy, runs the command with that proxy and a wirecheck
certificate set **for that process only**, and prints what left the machine:

- **IDENTITY**: your account email, git email and name, OS user name and hostname, searched for in every
  outbound request in plain, JSON-escaped, URL-encoded and base64 form.
- **CONTEXT**: for each model call, the API's own count of input tokens, and the size of the system prompt,
  tool definitions, system messages, history and the last user turn (your prompt plus whatever the agent
  injects into it).
- **NO REPLY**: requests that were sent but got no response before the agent exited (often telemetry).
- **TELEMETRY / MCP / CONFIG / UNKNOWN**: every destination, classified.
- **BYPASS**: processes in the agent's process tree that connected somewhere *without* going through the
  proxy, with PID and command line (secrets in the command line are masked).
- **TLS**: clients that refused the wirecheck certificate: named, content not visible.

Identity found inside a credential header (for example a login token issued by that same service) is
labelled as such: it is usually expected, not a leak.

## What it does not do

- It cannot see what happens on the vendor's servers.
- Quick mode is not complete: a process that ignores proxy settings is reported as a bypass but its content
  is not visible, and bypass detection samples sockets every 0.2 s, so short-lived connections can be missed.
  The report says "none observed (sampled)", never "nothing was sent".
- It never installs anything system-wide: no system proxy, no certificate in your keychain.

## Your data

wirecheck sees your prompts and tokens, and is built to store none of them. Detection runs inside the proxy process;
only redacted events are written, to `~/.wirecheck/sessions/<id>/` (directory mode 0700): destinations,
sizes, masked previews and hashes; key-like URL segments and your home directory are masked. Authorization
headers and cookies are never stored. The CA private key
lives in `~/.wirecheck/ca/` (mode 0600). wirecheck makes no network calls of its own.

## Status

Early. Tested on macOS with Claude Code 2.1.314 in non-interactive mode (`claude -p`). Interactive use
(the terminal is handed to the agent) is implemented but not yet tested; Codex under wirecheck is not tested
yet (the capture itself was verified in a spike). Strict mode (a container whose only way out is a
WireGuard tunnel to the proxy) is designed and was validated in a manual spike; it is not in this release.

## Development

```
uv sync
uv run pytest
uv run ruff check && uv run mypy
```
