#!/bin/sh
# Обмен между устройствами клиентов OpenConnect. Закрыт, пока владелец не открыл
# его в меню (oc_exchange_open). Выполняют start_oc.sh и бот после смены настройки.
dir=${1:-/etc/ocserv}
device=$(awk -F= '/^[[:space:]]*device[[:space:]]*=/ {gsub(/[[:space:]"]/, "", $2); print $2; exit}' "$dir/ocserv.conf")
[ -n "$device" ] || exit 1
rule="FORWARD -i $device+ -o $device+ -j"
if grep -Eq '"oc_exchange_open"[[:space:]]*:[[:space:]]*1' "$dir/pac.json" 2>/dev/null; then
    for target in REJECT DROP; do
        while iptables -D $rule $target 2>/dev/null; do :; done
    done
    exit 0
fi
# DROP — для хостов без модуля REJECT, как в start_oc.sh.
for target in REJECT DROP; do iptables -C $rule $target 2>/dev/null && exit 0; done
iptables -A $rule REJECT 2>/dev/null || iptables -A $rule DROP
