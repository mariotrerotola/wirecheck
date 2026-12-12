# Proxy image for `wirecheck` strict mode: mitmproxy in WireGuard mode running the same capture addon
# as quick mode. wirecheck assembles the build context (this file, flow_addon.py and a copy of the
# wirecheck package source in wirecheck/) and tags the image by a hash of all of them.
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends git && apt-get clean \
    && pip install --no-cache-dir "mitmproxy==12.3.1"
COPY wirecheck /opt/wirecheck/wirecheck
COPY flow_addon.py /opt/wirecheck/flow_addon.py
# git for the git detector, reading the agent's directory mounted read-only (owned by another uid)
ENV PYTHONPATH=/opt/wirecheck PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0=*
ENTRYPOINT ["mitmdump", "--mode", "wireguard", "--set", "confdir=/tmp/wirecheck-conf", \
            "--set", "stream_large_bodies=64m", \
            "-s", "/opt/wirecheck/wirecheck/capture_addon.py", "-s", "/opt/wirecheck/flow_addon.py", "-q"]
