#!/bin/sh
if [ "${1:-on}" = off ]; then
    while iptables -D FORWARD -i wg0 -o wg0 -j REJECT 2>/dev/null; do :; done
else
    iptables -C FORWARD -i wg0 -o wg0 -j REJECT 2>/dev/null || iptables -I FORWARD -i wg0 -o wg0 -j REJECT
fi
