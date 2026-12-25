#!/bin/sh
# Run on a Linux test host with CAP_NET_ADMIN and permission to create a network namespace.
set -eu
base=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
unshare -n sh -eu -c '
    guard=$1/scripts/wg_dns_guard.sh
    tmp=$(mktemp -d)
    trap '\''rm -rf "$tmp"'\'' EXIT
    sed "s|^LOG=/logs/block_torrent$|LOG=$tmp/torrent.log|" "$1/scripts/block_torrent.sh" > "$tmp/torrent.sh"
    subnet=10.245.0.0/24
    printf "[Interface]\nAddress = %s\n" "$subnet" > "$tmp/wg0.conf"
    iptables -A FORWARD -s "$subnet" -d 10.10.0.5 -j ACCEPT
    iptables -A FORWARD -s "$subnet" -d 10.10.0.0/16 -j REJECT
    iptables -A FORWARD -i tun0 -j ACCEPT
    iptables -A OUTPUT -p tcp --dport 19999 -j DROP
    for attempt in 1 2; do
        sh "$guard" "$subnet"
        # off — соседям открыт маршрут мимо tun0, on (и запуск без слова) — закрыт.
        for state in off off on "" on off; do
            sh "$1/scripts/block_exchange.sh" "$state" "$tmp/wg0.conf"
            routes=$(ip rule | grep -c "from $subnet to $subnet lookup main" || true)
            blocks=$(iptables -S FORWARD | grep -cE -- "-i wg0 -o wg0 -j (REJECT|DROP)" || true)
            if [ "$state" = off ]; then [ "$routes $blocks" = "1 0" ]; else [ "$routes $blocks" = "0 1" ]; fi
        done
        sh "$tmp/torrent.sh" on
        sh "$tmp/torrent.sh" off
        for fw in iptables ip6tables; do
            "$fw" -C INPUT -i wg0 -j DROP
            [ "$("$fw" -S INPUT | grep -c -- "-i wg0 -j DROP")" -eq 1 ]
        done
        iptables -C FORWARD -i wg0 -d 10.10.0.0/16 -j VPNBOT_WG_DOCKER
        if iptables -C FORWARD -s "$subnet" -d 10.10.0.5 -j ACCEPT 2>/dev/null; then exit 1; fi
        if iptables -S FORWARD | grep -qE -- "(--bit|--string|--hex-string)"; then exit 1; fi
        iptables -C OUTPUT -p tcp --dport 19999 -j DROP
        iptables -C FORWARD -i tun0 -j ACCEPT
        for proto in tcp udp; do iptables -C VPNBOT_WG_DOCKER -d 10.10.0.5/32 -p "$proto" --dport 53 -j ACCEPT; done
        [ "$(iptables -S VPNBOT_WG_DOCKER | tail -1)" = "-A VPNBOT_WG_DOCKER -j DROP" ]
        [ "$(iptables -S VPNBOT_WG_DOCKER | grep -c "^-A ")" -eq 3 ]
        [ "$(iptables -S FORWARD | grep -c -- "-j VPNBOT_WG_DOCKER")" -eq 1 ]
    done
' wg-dns-test "$base"
echo 'wg_dns_guard_test OK'
