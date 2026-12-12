# Tool image for `wirecheck` strict mode: the agent CLIs plus what the entry script needs to make a
# WireGuard tunnel to the proxy container the only route out. Agent versions are build arguments.
FROM node:22-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends curl netcat-openbsd iproute2 wireguard-tools ca-certificates git ripgrep && apt-get clean
# agent versions: wirecheck passes the versions installed on your machine (or --agent-version)
ARG CLAUDE_CODE_VERSION=2.1.314
ARG CODEX_VERSION=0.177.1
RUN npm install -g "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}" "@openai/codex@${CODEX_VERSION}" \
 && npm cache clean --force
RUN useradd --create-home --uid 1001 --shell /bin/bash agent && mkdir /work && chown agent:agent /work
COPY entry.sh /usr/local/bin/wirecheck-entry
ENTRYPOINT ["/bin/sh", "/usr/local/bin/wirecheck-entry"]
