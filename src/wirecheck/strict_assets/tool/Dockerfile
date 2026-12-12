# Tool image for `wirecheck` strict mode: the agent CLIs plus what the entry script needs to make a
# WireGuard tunnel to the proxy container the only route out. The first RUN line is the one verified
# in the strict-mode spike (keep it byte-identical to reuse its cached layer).
FROM node:22-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends curl netcat-openbsd iproute2 wireguard-tools ca-certificates git ripgrep && rm -rf /var/lib/apt/lists/* \
 && npm install -g @anthropic-ai/claude-code@2.1.314 @openai/codex@0.174.0-alpha.17 && npm cache clean --force
RUN useradd --create-home --uid 1001 --shell /bin/bash agent && mkdir /work && chown agent:agent /work
COPY entry.sh /usr/local/bin/wirecheck-entry
ENTRYPOINT ["/bin/sh", "/usr/local/bin/wirecheck-entry"]
