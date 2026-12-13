#!/bin/sh
# TURN (vk-turn-proxy): DTLS от TURN-серверов VK -> WireGuard этого сервера.
# Бот пишет в /turn/target «wg» или «wg1»; при смене процесс перезапускается.
# Своей авторизации у TURN-моста нет: доступ даёт только ключ WireGuard.
#
# Запуск от root только для правил iptables внутри контейнера (как у dnstt):
# процессы nobody могут отвечать TURN-серверам VK и слать UDP в WireGuard,
# любые другие соединения (контейнеры, хост, интернет) отклоняются. Затем
# setpriv навсегда сбрасывает uid и все capabilities. Правила не встали —
# мост не запускается.
set -u
NOBODY=65534

# В общий каталог логов контейнер доступа не получает. Пишем только события
# жизненного цикла, без адресов клиентов и необработанного вывода сервера.
event() {
    echo "turn: $*"
    file=/state/turn.log
    [ -d /state ] && [ ! -L "$file" ] && { [ ! -e "$file" ] || [ -f "$file" ]; } || return 0
    (
        umask 077
        if [ "$(stat -c %s "$file" 2>/dev/null || echo 0)" -ge 1048576 ]; then : > "$file"; fi
        printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" >> "$file"
    ) 2>/dev/null || :
}

reject() {
    # REJECT нужен модуль ядра, которого на части хостов нет: тогда DROP.
    "$@" -j REJECT 2>/dev/null || "$@" -j DROP
}

guard() {
    set -e
    iptables -w -N TURN_OUT 2>/dev/null || true
    iptables -w -F TURN_OUT
    iptables -w -A TURN_OUT -o lo -j RETURN
    iptables -w -A TURN_OUT -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    for wg in 10.10.0.4 10.10.0.14; do
        iptables -w -A TURN_OUT -d "$wg" -p udp --dport 51820 -j RETURN
    done
    reject iptables -w -A TURN_OUT
    iptables -w -C OUTPUT -m owner --uid-owner "$NOBODY" -j TURN_OUT 2>/dev/null \
        || iptables -w -I OUTPUT 1 -m owner --uid-owner "$NOBODY" -j TURN_OUT
    if [ -e /proc/net/if_inet6 ]; then
        ip6tables -w -N TURN_OUT 2>/dev/null || true
        ip6tables -w -F TURN_OUT
        ip6tables -w -A TURN_OUT -o lo -j RETURN
        ip6tables -w -A TURN_OUT -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
        reject ip6tables -w -A TURN_OUT
        ip6tables -w -C OUTPUT -m owner --uid-owner "$NOBODY" -j TURN_OUT 2>/dev/null \
            || ip6tables -w -I OUTPUT 1 -m owner --uid-owner "$NOBODY" -j TURN_OUT
    fi
    set +e
}

if [ "$(id -u)" = 0 ]; then
    # Не «( guard ) || …»: в таком списке set -e внутри не действует.
    ( guard )
    if [ $? -ne 0 ]; then echo 'turn: egress guard not installed; refusing to start' >&2; exit 1; fi
    exec setpriv --reuid="$NOBODY" --regid="$NOBODY" --clear-groups \
        --inh-caps=-all --bounding-set=-all --no-new-privs /bin/sh "$0" "$@"
fi

target() {
    case "$(head -c 8 /turn/target 2>/dev/null | tr -d '\n')" in
        wg1) echo 10.10.0.14:51820 ;;
        *) echo 10.10.0.4:51820 ;;
    esac
}

child=
stop() {
    [ -n "$child" ] && kill "$child" 2>/dev/null
    event stopped
    exit 0
}
trap stop TERM INT

while :; do
    want=$(target)
    case "$want" in
        10.10.0.14:*) event "starting -> wg1" ;;
        *) event "starting -> wg" ;;
    esac
    turn-server -listen 0.0.0.0:56000 -connect "$want" &
    child=$!
    while kill -0 "$child" 2>/dev/null; do
        sleep 5
        if [ "$(target)" != "$want" ]; then
            event "target changed"
            kill "$child" 2>/dev/null
            break
        fi
    done
    wait "$child" 2>/dev/null
    event "exit $?"
    child=
    sleep 2
done
