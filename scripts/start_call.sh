#!/bin/sh
# whitelist-bypass: один creator на устройство (один creator обслуживает ровно
# одного joiner). Бот пишет /call/call.json и cookies-<платформа>.json; здесь
# только чтение. Активная ссылка звонка — /state/<id>.link: при перезапуске
# creator входит в тот же звонок, ссылка у пользователя не меняется.
# Трафик joiner'а в частные адреса creator блокирует сам (без
# --allow-private-dst и --allow-loopback): внутренние службы недоступны.
#
# Запуск от root только для правил iptables внутри контейнера (как у dnstt):
# процессам nobody закрыты частные и служебные адреса (остальные контейнеры,
# шлюз Docker, хост, metadata) и публичный адрес самого сервера — защита и на
# случай ошибки в creator. Затем setpriv навсегда сбрасывает uid и все
# capabilities. Правила не встали — звонки не создаются.
set -u
CONFIG=/call/call.json
STATE=/state
NOBODY=65534
pids=

reject() {
    # REJECT нужен модуль ядра, которого на части хостов нет: тогда DROP.
    "$@" -j REJECT 2>/dev/null || "$@" -j DROP
}

guard() {
    set -e
    iptables -w -N CALL_OUT 2>/dev/null || true
    iptables -w -F CALL_OUT
    # Встроенный DNS Docker (127.0.0.11) — через loopback контейнера.
    iptables -w -A CALL_OUT -o lo -j RETURN
    iptables -w -A CALL_OUT -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    for net in 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 \
               192.0.0.0/24 192.168.0.0/16 198.18.0.0/15 224.0.0.0/4 240.0.0.0/4; do
        reject iptables -w -A CALL_OUT -d "$net"
    done
    case "${IP:-}" in
        *[!0-9.]*|'') ;;
        *) reject iptables -w -A CALL_OUT -d "$IP" ;;
    esac
    iptables -w -C OUTPUT -m owner --uid-owner "$NOBODY" -j CALL_OUT 2>/dev/null \
        || iptables -w -I OUTPUT 1 -m owner --uid-owner "$NOBODY" -j CALL_OUT
    if [ -e /proc/net/if_inet6 ]; then
        ip6tables -w -N CALL_OUT 2>/dev/null || true
        ip6tables -w -F CALL_OUT
        ip6tables -w -A CALL_OUT -o lo -j RETURN
        ip6tables -w -A CALL_OUT -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
        for net in ::/128 ::1/128 ::ffff:0:0/96 64:ff9b::/96 fc00::/7 fe80::/10 ff00::/8; do
            reject ip6tables -w -A CALL_OUT -d "$net"
        done
        ip6tables -w -C OUTPUT -m owner --uid-owner "$NOBODY" -j CALL_OUT 2>/dev/null \
            || ip6tables -w -I OUTPUT 1 -m owner --uid-owner "$NOBODY" -j CALL_OUT
    fi
    set +e
}

if [ "$(id -u)" = 0 ]; then
    # Не «( guard ) || …»: в таком списке set -e внутри не действует.
    ( guard )
    if [ $? -ne 0 ]; then echo 'call: egress guard not installed; refusing to start' >&2; exit 1; fi
    exec setpriv --reuid="$NOBODY" --regid="$NOBODY" --clear-groups \
        --inh-caps=-all --bounding-set=-all --no-new-privs /bin/sh "$0" "$@"
fi

stamp() {
    cat "$CONFIG" /call/cookies-*.json 2>/dev/null | cksum
}

stop_all() {
    for pid in $pids; do kill "$pid" 2>/dev/null; done
    for pid in $pids; do wait "$pid" 2>/dev/null; done
    pids=
}
trap 'stop_all; exit 0' TERM INT

valid_link() {
    printf '%s' "$1" | grep -Eq '^(https://|wbstream://)[A-Za-z0-9._~:/?#=&%+-]{1,256}$'
}

start_all() {
    platform=$(jq -r '.platform // ""' "$CONFIG" 2>/dev/null)
    case "$platform" in
        vk) bin=headless-vk-creator; flag=--vk-link ;;
        telemost) bin=headless-telemost-creator; flag=--tm-link ;;
        wbstream) bin=headless-wbstream-creator; flag=--room ;;
        *) return ;;
    esac
    cookies=/call/cookies-$platform.json
    if [ ! -s "$cookies" ]; then
        echo "call: no cookies for $platform"
        return
    fi
    resources=$(jq -r '.resources // "moderate"' "$CONFIG")
    case "$resources" in default|moderate|unlimited) ;; *) resources=moderate ;; esac
    # Бот пишет устройства объектами {"id", "name"}; имя здесь не нужно.
    ids=$(jq -r '.devices[]? | (if type == "object" then .id else . end) | select(type == "string" and test("^[0-9a-f]{8}$"))' "$CONFIG" | head -n 16)
    # Ссылки и вывод удалённых устройств больше не нужны.
    for file in "$STATE"/*.link "$STATE"/*.out; do
        [ -e "$file" ] || continue
        id=$(basename "$file"); id=${id%.*}
        printf '%s\n' "$ids" | grep -qx "$id" || rm -f "$file"
    done
    for id in $ids; do
        link=$(head -c 300 "$STATE/$id.link" 2>/dev/null | head -n 1)
        set -- --cookies "$cookies" --write-file "$STATE/$id.link" --resources "$resources"
        if [ -n "$link" ] && valid_link "$link"; then set -- "$@" "$flag" "$link"; fi
        echo "call: device $id"
        # stdout creator (CALL CREATED, STATUS:AUTH_ERROR) — в state/<id>.out:
        # по нему бот показывает отказ cookies. Новые настройки или cookies
        # начинают файл заново, перезапуски после отказа дописывают; не больше 64 КиБ.
        out="$STATE/$id.out"
        size=0; [ -f "$out" ] && size=$(wc -c < "$out")
        if [ "$fresh" = 1 ] || [ $((size + 0)) -gt 65536 ]; then : > "$out"; fi
        "$bin" "$@" >> "$out" &
        pids="$pids $!"
    done
}

delay=5
fresh=1
while :; do
    current=$(stamp)
    started=$(date +%s)
    start_all
    fresh=0
    # Конфигурация или cookies сменились, либо любой creator завершился —
    # перезапускаем набор целиком (как upstream).
    changed=0
    while :; do
        sleep 5
        [ "$(stamp)" = "$current" ] || { changed=1; break; }
        alive=1
        for pid in $pids; do kill -0 "$pid" 2>/dev/null || alive=0; done
        [ -n "$pids" ] && [ "$alive" = 0 ] && break
    done
    stop_all
    # Creator падает при истёкших cookies или запрете платформы: пауза растёт
    # до 5 минут, чтобы не долбить API с адреса сервера (риск блокировки
    # аккаунта). Новые cookies или устройства, как и долгая работа, — сразу 5 с.
    [ "$changed" = 1 ] && fresh=1
    if [ "$changed" = 1 ] || [ $(( $(date +%s) - started )) -ge 600 ]; then delay=5
    else delay=$((delay * 2)); [ "$delay" -gt 300 ] && delay=300; fi
    waited=0
    while [ "$waited" -lt "$delay" ]; do
        sleep 5; waited=$((waited + 5))
        [ "$(stamp)" = "$current" ] || { delay=5; fresh=1; break; }
    done
done
