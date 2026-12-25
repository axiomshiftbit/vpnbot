#!/bin/sh
INTERFACE=$(route 2>/dev/null | grep '^default' | grep -o '[^ ]*$')
# route (net-tools) может отсутствовать или ещё не видеть default (гонка на
# старте сети контейнера) — берём дефолтный интерфейс через ip. Пустой
# INTERFACE означал MASQUERADE, который не встал: туннель поднимается, клиенты
# подключаются, наружу трафик не ходит — и ни строки в логе, потому что
# `2>/dev/null || true` гасил и вывод, и код возврата.
[ -z "$INTERFACE" ] && INTERFACE=$(ip route show default 2>/dev/null | awk '{print $5; exit}')
[ -n "$INTERFACE" ] || echo "WARN: default interface not detected — NAT rules will NOT be applied" >&2
cat /ssh/key.pub > /root/.ssh/authorized_keys
# Ключ узла выдаёт контейнер php (ssh/hosts/<сервис>): бот сверяет его
# отпечаток перед каждой командой. Случайный ключ бот не примет.
# Каталог подключён, а ключа ещё нет — php не успел его создать: ждём.
hostkey_wait=0; while [ -d /hostkey ] && [ ! -s /hostkey/ssh_host_ed25519_key.pub ] && [ "$hostkey_wait" -lt 60 ]; do sleep 1; hostkey_wait=$((hostkey_wait + 1)); done
cp -p /hostkey/ssh_host_ed25519_key /hostkey/ssh_host_ed25519_key.pub /etc/ssh/ 2>/dev/null || ssh-keygen -A
# Без exec: `exec cmd &` порождает подоболочку, которую exec собой и
# заменяет, то есть это обычный фоновый запуск, но читается как «заменить
# текущий процесс» (то же пояснение есть в start_wp.sh).
/usr/sbin/sshd -D -e "$@" &
# Интерфейсы клиентов создаёт ocserv с префиксом device из ocserv.conf.
# Закрываем от них службы контейнера и сеть сборки, сохраняя DNS AdGuard.
VPN_DEVICE=$(awk -F= '/^[[:space:]]*device[[:space:]]*=/ {gsub(/[[:space:]"]/, "", $2); print $2; exit}' /etc/ocserv/ocserv.conf)
if [ -z "$VPN_DEVICE" ]; then
    echo 'FATAL: ocserv device is empty — client isolation cannot be installed' >&2
    exit 1
fi
# REJECT нужны дополнительные модули ядра (их нет на части хостов), DROP
# изолирует клиентов так же, только без ответа об отказе. Если не встало ни то,
# ни другое — служба не запускается.
oc_guard() {
    iptables "$@" && return 0
    reject=0; n=$#; i=0
    for arg in "$@"; do
        [ "$i" -eq 0 ] && set --
        i=$((i + 1))
        if [ "$i" -eq "$n" ] && [ "$arg" = REJECT ]; then reject=1; set -- "$@" DROP; else set -- "$@" "$arg"; fi
    done
    if [ "$reject" = 1 ] && iptables "$@"; then
        echo 'WARN: REJECT is unavailable; ocserv clients are isolated with DROP' >&2
        return 0
    fi
    echo 'FATAL: ocserv client firewall was not installed' >&2; exit 1
}
oc_guard -A INPUT -i "${VPN_DEVICE}+" -j REJECT
oc_guard -A FORWARD -i "${VPN_DEVICE}+" -d 10.10.0.5 -p udp --dport 53 -j ACCEPT
oc_guard -A FORWARD -i "${VPN_DEVICE}+" -d 10.10.0.5 -p tcp --dport 53 -j ACCEPT
oc_guard -A FORWARD -i "${VPN_DEVICE}+" -d 10.10.0.0/16 -j REJECT
iptables -t nat -A POSTROUTING --destination 10.10.0.5 -j ACCEPT
iptables -t nat -A POSTROUTING -o $INTERFACE -j MASQUERADE
# MSS clamp (как в start_ipsec.sh): MTU туннеля меньше, чем у внешней сети, и
# при потерянных ICMP «fragmentation needed» крупные TCP-пакеты пропадают —
# страницы начинают грузиться и «висят». SYN получает MSS по MTU интерфейса,
# через который уйдёт пакет. Без модуля TCPMSS служба работает, как раньше.
iptables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu \
    || echo 'WARN: TCPMSS is unavailable; ocserv MSS clamp is not installed' >&2
sh /oc_exchange.sh || { echo 'FATAL: ocserv client isolation was not installed' >&2; exit 1; }
mkdir -p /logs
[ -f /logs/ocserv.log ] || : > /logs/ocserv.log
ocserv -f -c /etc/ocserv/ocserv.conf >>/logs/ocserv.log 2>&1 &
tail -f /dev/null
