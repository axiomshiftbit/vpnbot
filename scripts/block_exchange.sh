#!/bin/sh
# Изоляция клиентов WireGuard: on — соседи закрыты (по умолчанию), off — открыты.
# start_wg.sh уводит весь трафик клиентов в tun0, поэтому для обмена нужен свой
# маршрут: одного снятого правила мало.
subnet=$(awk -F' *= *' '$1 == "Address" {print $2; exit}' "${2:-/etc/wireguard/wg0.conf}")
rule="FORWARD -i wg0 -o wg0 -j"
[ -n "$subnet" ] && while ip rule del from "$subnet" to "$subnet" lookup main 2>/dev/null; do :; done
if [ "${1:-on}" = off ]; then
    for target in REJECT DROP; do
        while iptables -D $rule $target 2>/dev/null; do :; done
    done
    [ -n "$subnet" ] && ip rule add from "$subnet" to "$subnet" lookup main
else
    # DROP — для хостов без модуля REJECT.
    for target in REJECT DROP; do iptables -C $rule $target 2>/dev/null && exit 0; done
    iptables -I $rule REJECT 2>/dev/null || iptables -I $rule DROP
fi
