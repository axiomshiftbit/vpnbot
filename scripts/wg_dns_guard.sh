#!/bin/sh
# Service-network access from WireGuard and AmneziaWG clients.
iptables-restore --wait 5 --noflush <<'WG_DNS_RULES' || exit 1
*filter
:VPNBOT_WG_DOCKER - [0:0]
-F VPNBOT_WG_DOCKER
-A VPNBOT_WG_DOCKER -d 10.10.0.5/32 -p udp --dport 53 -j ACCEPT
-A VPNBOT_WG_DOCKER -d 10.10.0.5/32 -p tcp --dport 53 -j ACCEPT
-A VPNBOT_WG_DOCKER -j DROP
COMMIT
WG_DNS_RULES
iptables -C FORWARD -i wg0 -d 10.10.0.0/16 -j VPNBOT_WG_DOCKER 2>/dev/null \
    || iptables -I FORWARD 1 -i wg0 -d 10.10.0.0/16 -j VPNBOT_WG_DOCKER || exit 1
# На рестарте существующего контейнера могли сохраниться старые общие разрешения.
if [ -n "${1:-}" ]; then
    while iptables -D FORWARD -s "$1" -d 10.10.0.5 -j ACCEPT 2>/dev/null; do :; done
fi
