# wirecheck

See what your AI coding agent sends, and to whom.

```
wirecheck run -- claude -p "Read calc.py and say in one word what it does"
```

```
wirecheck · claude-code 2.1.314 · quick mode · 62 requests · 6 hosts · 9.1s

  IDENTITY   HIGH   account email (s***@e***.com) → api.anthropic.com /v1/messages (model context) ×1 [plain in body]
             MEDIUM git name (S***) → api.anthropic.com /v1/messages (model context) ×1 [plain in body]
  SECRETS    none detected (11 patterns and .env values searched)
  FILES      MEDIUM file (calc.py (100% of lines)) → api.anthropic.com /v1/messages (model context) ×1 [lines in body]
  GIT        MEDIUM commit SHA (commit 7d0f2dd…) → api.anthropic.com /api/event_logging/v2/batch ×3 [plain in body]
  CONTEXT    first model call: 80,504 input tokens
             system prompt 8.8 KB · system messages 126.1 KB · tools 65.6 KB (14) · history 0 B · last user turn 1004 B
  TELEMETRY  api.anthropic.com /api/event_logging/v2/batch ×4
             http-intake.logs.us5.datadoghq.com /api/v2/logs ×1
  MCP        44 calls to 3 hosts: …
  BYPASS     node (pid 23551) → 203.0.113.7:443
             content not visible in quick mode; rerun with --strict
```
*(a real run on macOS, shortened; masked values, MCP host names and the bypass address replaced)*

## Install

```
uv tool install git+https://github.com/mariotrerotola/wirecheck
```

Python 3.12+. Strict mode needs Docker. Tested on macOS; the native app is in [`macos/`](macos/README.md).

![The wirecheck macOS app showing one Claude Code session: no data left for an unexpected destination, your data mapped to destinations, destinations grouped by purpose](docs/app.png)
*(the macOS app on a real Claude Code session; masked values, user names and MCP host names replaced)*

## What it found

Claude Code on macOS, December 2026, normal tasks, nothing planted. One machine: read these as examples
of what wirecheck shows, not as a survey.

- **Your account email and the files the agent reads go to `/v1/messages`**, in the model's context. That
  is what you asked for, so it is reported, not warned about.
- **Telemetry goes to `api.anthropic.com/api/event_logging` and to Datadog**
  (`http-intake.logs.us5.datadoghq.com`); Anthropic's documentation lists the Datadog hosts as optional
  telemetry. With `DISABLE_TELEMETRY=1`, telemetry, Datadog and feature-flag traffic disappeared (one run,
  quick and strict mode).
- **An MCP server started by the agent through `npx` connected straight to its service, ignoring the
  proxy.** Quick mode names it as a bypass (process, command line, token masked); strict mode makes it
  impossible.
- **2.1.314 → 2.1.346** (strict mode, same task): a new endpoint `/api/directory/server-urls`; new headers
  on `/v1/messages` (`anthropic-routing-hint`, `x-cc-atis`, `x-claude-1p-request-class`);
  `/mcp-registry/v0/servers` no longer called; system prompt 16% longer. Three runs of the same version
  gave identical diffs, so one run per version is a usable baseline. The two versions are 32 releases
  apart, so no change is attributed to a single release.
- **Warnings fired in 0 of 5 fresh sessions** (Claude Code and Codex, MCP servers on): wirecheck
  interrupts you for secrets and for data at unexpected hosts, not for normal work.

## Commands

| Command | What it answers |
|---|---|
| `wirecheck run -- <agent> …` | What did this run send, and to whom? (quick mode, your machine) |
| `wirecheck run --strict -- <agent> …` | The same, with nothing able to leave except through the proxy (Docker) |
| `wirecheck show [session]` | The summary again; `--json` for machines |
| `wirecheck diff A B` | What changed between two runs: two versions of the agent, or two setups |
| `wirecheck check [session]` | Does the traffic match what the vendor's documentation declares? |
| `wirecheck report [session] --html FILE` | A shareable, self-contained page (redacted data only) |
| `wirecheck eval` | How well do the detectors work? (synthetic flows, measured recall) |
| `wirecheck sessions` | List past runs; `--json` for the app |
| `wirecheck run --quiet -- <agent> …` | Same capture, nothing printed: for shell wrappers and the macOS app |

Sessions are named by time; `last` and `last~1` work everywhere.

**Warnings.** `show --json` lists `warnings`: findings worth interrupting you for. A finding is a
warning when it is not the credential the request authenticates with, and it is either a secret (any
destination) or your data going to a host that is not the agent vendor's. Your files and email going
to the model API are what you asked for, so they are findings, not warnings. Warning on every
finding ≥ medium would have fired in 16 of 20 real sessions; this rule fires in 0 of 5 fresh sessions
(Claude Code and Codex, MCP servers on) and in 5 of the 20 older ones, all recorded before two
classification fixes (docs/EVAL.md).

## macOS app

`macos/` holds a native SwiftUI app (macOS 14+) over the same engine: a window with every session
(your data → destination, warnings, destinations by purpose, connections the proxy could not see), a
menu bar summary, macOS notifications for new warnings, and a switch that runs `claude` / `codex`
through wirecheck from your shell. It writes `~/.wirecheck/shell/wirecheck.sh` and never edits your
shell profile; you add one `source` line. Build: `macos/build-app.sh` (see `macos/README.md`).

## What it reports

**Which of your data reached which destination.** Every finding is a pair (data, destination), and its
severity depends on both: your email sent to the model you are talking to is expected; the same email in a
telemetry batch to a third party is not.

| Data | How it is found |
|---|---|
| Identity: account email, git name and email, OS user, hostname | exact value: plain, URL-encoded, base64 |
| Secrets: AWS, GitHub, Anthropic, OpenAI, Slack, Stripe, Google, Supabase keys, private keys; values in `.env` files | patterns; exact values |
| Environment variables with distinctive values | exact value (the agents' own configuration variables are skipped) |
| Git: remote, repository, branch, recent commit SHAs, author email | exact value |
| Files in the working directory | ≥ 30% of a file's distinct lines sent, including the line-numbered form agents use when they read files |

| Destination class | Examples |
|---|---|
| model API, auth (first party) | `api.anthropic.com /v1/messages`, `chatgpt.com /backend-api/codex/responses` |
| telemetry, error reporting | `/api/event_logging`, Datadog, Sentry, `ab.chatgpt.com /otlp` |
| MCP, config, update, unknown | everything else, classified by rules kept as data |

A value found inside a credential header (a login token issued by that same service) is reported as `INFO`:
usually expected, not a leak.

It also reports **CONTEXT** (how big the first model call is, and of what: system prompt, tools, history,
your turn), **NO REPLY** (requests sent but unanswered when the agent exited), **TLS** (clients that refused
the wirecheck certificate) and **BYPASS** (processes that connected without the proxy).

## Two modes

**Quick mode** (default) runs the agent on your machine with a proxy and certificate set **for that process
only**, through environment variables. Nothing is installed system-wide. A process that ignores proxy
settings is reported as a bypass, by PID and command line, but its content is not visible; sockets are
sampled every 0.2 s, so short-lived connections can be missed. The report says "none observed (sampled)",
never "nothing was sent".

**Strict mode** (`--strict`, needs Docker) runs the agent in a container whose only route out is a
WireGuard tunnel to the proxy. Bypass is impossible by construction, and a NETWORK section names DNS
lookups, non-HTTP connections and names resolved without any HTTP request. Your working directory is copied
in (the agent's edits are discarded); credentials enter as environment values of one `docker create`, never
in a command line; Claude Code's access token is read from the macOS keychain, Codex's `auth.json` is copied
at mode 0600. The proxy sees your working directory read-only, so file, `.env` and git detection work.

What strict mode measures: the **same agent version you have installed** (detected with `--version`;
override with `--agent-version X.Y.Z`), in a **clean configuration**: none of your MCP servers, settings or
`CLAUDE.md` files outside the working directory. Off-switch environment variables you set (such as
`DISABLE_TELEMETRY`) are forwarded and recorded; Codex's `config.toml` is not copied. Codex's own sandbox
cannot run commands inside the container: pass `--sandbox danger-full-access` to `codex exec` (the container
is the sandbox).

## Checking against the documentation

`wirecheck check` compares a run with a manifest of what the vendor's documentation declares
([claude-code](src/wirecheck/policies/claude-code.yaml), [codex](src/wirecheck/policies/codex.yaml)),
including the documented off-switches. Verdicts:

- **SHOULD BE OFF** (violation): traffic to a destination whose documented off-switch was set for this run.
- **UNDECLARED** (violation): a third-party host the documentation does not declare.
- **UNDOCUMENTED** (notice): a vendor endpoint that fits no documented category. Vendor docs describe
  categories, not endpoints, so this is not called a violation.
- **YOUR CONFIG**: MCP servers, their OAuth discovery and package fetches, which your configuration causes.

The exit code is 1 when there is a violation, so `check` can run in CI. Example, one run of Claude Code
2.1.314 with `DISABLE_TELEMETRY=1` (quick mode, and again in strict mode): telemetry, Datadog and
feature-flag traffic disappeared; `check` reported no violations and four undocumented `api.anthropic.com`
endpoints.

The Claude Code manifest is taken from its data-usage and environment-variable pages. The Codex off-switch
keys (`analytics.enabled`, `otel.metrics_exporter`) come from a summary of its configuration reference and
have **not** been exercised yet: treat Codex `SHOULD BE OFF` verdicts as unverified.

## How good are the detectors?

Measured, not claimed: `wirecheck eval` plants canaries in a temporary repository, sends them in generated
requests of both API formats, and counts what is found. Method, prediction and decision rule were written
before the first run: [docs/EVAL.md](docs/EVAL.md).

| Detector | Detected | Not detected (measured recall 0) |
|---|---|---|
| identity, `.env`, env, git | plain, URL-encoded, base64: recall 1.00 | value split across two messages; `\/`-escaped JSON (git remote) |
| secret patterns | plain: 1.00 | base64, URL-encoded, split |
| files | whole, ≥ 50% of lines, line-numbered, JSON inside a JSON string: 1.00 | 20% of lines (below the threshold, by design), base64 |

False positives: 0 in 100 clean bodies (Python standard-library source), both against the canary index and
against a real one (`wirecheck eval --real-index .`: your repository, identities and environment).

One gap was found in real traffic, not by the synthetic set: Claude Code sends files it reads with line
numbers, which the first version missed. It is fixed, and the form is now part of `eval`.

## Your data

wirecheck sees your prompts and tokens and is built to store none of them. Detection runs inside the proxy;
only redacted events are written, to `~/.wirecheck/sessions/<id>/` (mode 0700): destinations, sizes, masked
previews and hashes. Key-like URL segments, your home directory and any value a detector matched are
masked everywhere, including in User-Agent headers. Authorization headers and cookies are never stored.
The CA private key lives in `~/.wirecheck/ca/` (mode 0600). wirecheck makes no network calls of its own.

It cannot see what happens on the vendor's servers.

## Status

Version 0.0.1. Tested on macOS (Docker Desktop for strict mode) with Claude Code 2.1.314 and Codex CLI
0.177.1, non-interactive (`claude -p`, `codex exec`) in quick and strict mode; Claude Code also interactive in
quick mode (driven through a real terminal, 71 requests captured). Not yet tested: interactive Codex,
interactive strict mode, native Linux, Windows. `codex exec` waits for standard input when it is not a
terminal: pass `</dev/null` when scripting.

## Development

```
uv sync
uv run pytest
uv run ruff check && uv run mypy
```
