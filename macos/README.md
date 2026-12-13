# wirecheck for macOS

A native SwiftUI app over the wirecheck engine (the Python CLI). The app never captures traffic itself:
it reads what the engine reports (`wirecheck sessions --json`, `wirecheck show <id> --json`), which is
redacted, and refreshes every 3 seconds.

- **Window:** every session; for each, warnings, your data → destination (values masked), destinations
  by purpose, and connections the proxy could not see (quick mode).
- **Menu bar:** today's sessions and warnings, running sessions, the latest runs.
- **Notifications:** when a session's warning count goes up (not for history when the app opens).
- **Shell wrapper:** Settings → "Run claude/codex through wirecheck" writes
  `~/.wirecheck/shell/wirecheck.sh`. Add the line shown there to `~/.zshrc` yourself; the app never edits
  your profile. Skip once with `WIRECHECK_OFF=1 claude …`.

## Build

```
swift test                                   # WirecheckCore tests
./build-app.sh                               # build/wirecheck.app, ad-hoc signed
ENGINE=/path/to/wirecheck SIGN="Apple Development" ./build-app.sh
open build/wirecheck.app
```

The engine is looked for in: Settings → Engine, `$WIRECHECK_ENGINE`, the `ENGINE` baked in at build
time, `~/.local/bin`, `/opt/homebrew/bin`, `/usr/local/bin`. From a checkout, `uv sync` creates
`../.venv/bin/wirecheck`.

## Status (v0, 2026-12-12)

Verified on this Mac: the window lists 27 real sessions, shows a session's data, destinations and the
bypass of a stdio MCP server; a run started while the app was open (a synthetic GitHub token sent with
`curl` to example.com) appeared with its warning within one refresh. Not verified: notification
delivery (macOS asks for permission on first launch), the menu bar panel, the wrapper toggles (they
would write the file above; not exercised here), distribution (needs a Developer ID certificate;
the build is signed with a development certificate or ad hoc).

Next: Network Extension (metadata only) so connections outside the proxy and desktop apps are counted;
lab verdicts per agent version (see the repository's planning notes).
