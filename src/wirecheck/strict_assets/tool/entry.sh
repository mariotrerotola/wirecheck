#!/bin/sh
# wirecheck strict mode, tool container entry point. Runs once as root, then becomes the agent.
#
# 1. Make a WireGuard tunnel to the proxy container the only route out (the container sits on an
#    internal Docker network only, so there is no other way out).
# 2. Trust the proxy's CA (the certificate only; its private key never enters this container).
# 3. Install the files wirecheck copied in (e.g. an agent's auth file) with mode 0600.
# 4. Drop to the unprivileged user `agent` with an empty capability bounding set and no_new_privs,
#    so the agent cannot change routes, interfaces or DNS, and cannot regain privileges.
set -eu
B=/wirecheck-boot
if [ ! -s "$B/client.key" ]; then
    echo "wirecheck: tunnel keys missing; this image is started by wirecheck strict mode" >&2
    exit 125
fi

ip link add wg0 type wireguard
wg set wg0 private-key "$B/client.key" peer "$(cat "$B/server.pub")" \
    endpoint "$(cat "$B/endpoint")" allowed-ips 0.0.0.0/0
ip address add 10.0.0.1/32 dev wg0
ip link set wg0 up
ip route replace default dev wg0
printf 'nameserver 10.0.0.53\n' > /etc/resolv.conf

install -m 0644 "$B/ca.pem" /usr/local/share/ca-certificates/wirecheck.crt
install -m 0644 "$B/ca.pem" /etc/wirecheck-ca.pem
update-ca-certificates > /dev/null 2>&1

if [ -f "$B/files.tsv" ]; then
    tab=$(printf '\t')
    while IFS="$tab" read -r n dest; do
        mkdir -p "$(dirname "$dest")"
        install -m 0600 -o agent -g agent "$B/files/$n" "$dest"
    done < "$B/files.tsv"
fi
rm -rf "$B"
chown -R agent:agent /home/agent /work

unset HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY http_proxy https_proxy all_proxy no_proxy
export HOME=/home/agent USER=agent LOGNAME=agent \
    NODE_EXTRA_CA_CERTS=/etc/wirecheck-ca.pem \
    CODEX_CA_CERTIFICATE=/etc/wirecheck-ca.pem \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt \
    CURL_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
cd /work
exec setpriv --reuid=agent --regid=agent --init-groups --inh-caps=-all --bounding-set=-all \
    --no-new-privs -- "$@"
