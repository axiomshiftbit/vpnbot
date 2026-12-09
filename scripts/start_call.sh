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
# Каталоги и такт переопределяет только тест (tests/start_call_test.py).
CALL_DIR=${CALL_DIR:-/call}
CONFIG=$CALL_DIR/call.json
STATE=${CALL_STATE:-/state}
TICK=${CALL_TICK:-5}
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

# Ссылки, токены и идентификаторы звонков — только у бота: файлы state 0600.
umask 077

stamp() {
    cat "$CONFIG" "$CALL_DIR"/cookies-*.json 2>/dev/null | cksum
}

# Не больше 255 повторов: regex musl (busybox grep) отвергает {1,256} — со
# старым пределом проверка ссылки всегда падала, и перезапуск создавал новый звонок.
LINK_RE='^(https://|wbstream://)[A-Za-z0-9._~:/?#=&%+-]{1,255}$'

# Вывод creator (оба потока) — через фильтр: ссылка приглашения, токен входа,
# идентификаторы звонка и комнаты не попадают ни в журнал Docker, ни в
# state/<id>.out. Файл ограничен 64 КиБ и во время работы: при переполнении
# начинается заново с отметки текущего запуска. «== start» и «== exit» —
# границы запуска: бот считает звонок готовым только внутри живого запуска.
redact() {
    awk -v out="$1" -v id="$2" -v max=65536 '
    function hide(s,   n, i, k) {
        gsub(/[A-Za-z][A-Za-z0-9+.-]*:\/\/[^ \t"<>]+/, "<link>", s)
        n = split("token call_id peer_id room_id room key-source join_link conference media_server", k, " ")
        for (i = 1; i <= n; i++) {
            gsub(k[i] "=\"[^\"]*\"", k[i] "=<hidden>", s)
            gsub(k[i] "=[^ \t,]+", k[i] "=<hidden>", s)
            gsub(k[i] ": *[^ \t,]+", k[i] ": <hidden>", s)
        }
        return s
    }
    # При переполнении последняя строка состояния (звонок создан, отказ входа)
    # переносится в новый файл: иначе живой звонок выглядел бы «создаётся».
    function put(s) {
        if (size + length(s) + 1 > max) {
            close(out); printf "== start\n" > out; size = 9
            if (keep != "") { print keep >> out; size += length(keep) + 1 }
        }
        print s >> out; fflush(out); size += length(s) + 1
        if (s ~ /CALL CREATED|STATUS:AUTH_ERROR:/) keep = s
    }
    BEGIN { printf "== start\n" >> out; fflush(out); size = 9; while ((getline l < out) > 0) size += length(l) + 1; close(out) }
    { line = hide($0); put(line); print "call " id ": " line > "/dev/stderr"; fflush("/dev/stderr") }
    '
}

# Одно правило выбора ссылки с ботом: последняя корректная строка файла.
# creator дописывает ссылку при каждом запуске — перед запуском файл сводится
# к одной строке (атомарно), чтобы не рос.
current_link() {
    tail -c 4096 "$1" 2>/dev/null | grep -E "$LINK_RE" | tail -n 1
}

# Устройство живёт в своём цикле: отказ одного не рвёт звонки остальных,
# пауза перед повтором тоже своя. TERM останавливает creator устройства.
run_device() {
    id=$1 fresh=1 delay=$TICK child= filter=
    link_file="$STATE/$id.link" out="$STATE/$id.out" pipe="$STATE/.$id.pipe"
    trap '[ -n "$child" ] && kill "$child" 2>/dev/null; [ -n "$child" ] && wait "$child" 2>/dev/null; [ -n "$filter" ] && wait "$filter" 2>/dev/null; rm -f "$pipe"; exit 0' TERM INT
    while :; do
        link=$(current_link "$link_file")
        if [ -n "$link" ]; then
            printf '%s\n' "$link" > "$link_file.tmp" && mv -f "$link_file.tmp" "$link_file"
        else
            rm -f "$link_file"
        fi
        set -- --cookies "$cookies" --write-file "$link_file" --resources "$resources"
        [ -n "$link" ] && set -- "$@" "$flag" "$link"
        echo "call: device $id"
        # Новые настройки или cookies начинают файл состояния заново.
        [ "$fresh" = 1 ] && : > "$out"
        fresh=0
        rm -f "$pipe"; mkfifo "$pipe" || return 1
        redact "$out" "$id" < "$pipe" &
        filter=$!
        started=$(date +%s)
        "$bin" "$@" > "$pipe" 2>&1 &
        child=$!
        wait "$child"; code=$?
        child=
        wait "$filter"; filter=
        rm -f "$pipe"
        printf '== exit %s\n' "$code" >> "$out"
        # Creator падает при истёкших cookies или запрете платформы: пауза растёт
        # до 5 минут, чтобы не долбить API с адреса сервера (риск блокировки
        # аккаунта). После долгой работы — снова короткая.
        if [ $(( $(date +%s) - started )) -ge 600 ]; then delay=$TICK
        else delay=$((delay * 2)); [ "$delay" -gt $((TICK * 60)) ] && delay=$((TICK * 60)); fi
        sleep "$delay" &
        child=$!; wait "$child"; child=
    done
}

stop_all() {
    for pid in $pids; do kill "$pid" 2>/dev/null; done
    for pid in $pids; do wait "$pid" 2>/dev/null; done
    pids=
}
trap 'stop_all; exit 0' TERM INT

start_all() {
    platform=$(jq -r '.platform // ""' "$CONFIG" 2>/dev/null)
    case "$platform" in
        vk) bin=headless-vk-creator; flag=--vk-link ;;
        telemost) bin=headless-telemost-creator; flag=--tm-link ;;
        wbstream) bin=headless-wbstream-creator; flag=--room ;;
        *) return ;;
    esac
    cookies=$CALL_DIR/cookies-$platform.json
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
        run_device "$id" &
        pids="$pids $!"
    done
}

# Конфигурация или cookies сменились — перезапускаем набор целиком.
while :; do
    current=$(stamp)
    start_all
    while :; do
        sleep "$TICK" &
        wait $!
        [ "$(stamp)" = "$current" ] || break
    done
    stop_all
done
