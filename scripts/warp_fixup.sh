#!/bin/sh
# Профили wgcf для кнопок бота, сторожа и персональных конфигураций.
# Без аргумента только проверяем и нормализуем новый профиль.
set -eu
umask 077
WGCF_CONF="${WGCF_CONF:-/etc/warp/wgcf-profile.conf}"
WGCF_IF=$(basename "$WGCF_CONF" .conf)
dir=$(dirname "$WGCF_CONF")

# Рукопожатие возможно и без Address или AllowedIPs. Проверяем также
# таблицу wg-quick и фактический выбор пути для DNS контейнера. route get
# только спрашивает ядро, никаких пакетов для проверки не отправляется.
routes_ready() {
    mark=$(wg show "$WGCF_IF" fwmark 2>/dev/null) || return 1
    case "$mark" in ''|off|0|0x0|*[!0-9a-fx]*) return 1 ;; esac
    ip -4 -o addr show dev "$WGCF_IF" scope global 2>/dev/null |
        grep -q ' inet ' || return 1
    ip -4 route show table "$mark" default dev "$WGCF_IF" 2>/dev/null |
        grep -q '^default ' || return 1
    ip -4 route get 1.1.1.1 2>/dev/null |
        awk -v dev="$WGCF_IF" '$2 == "dev" && $3 == dev { ok=1 } END { exit !ok }'
}
# date может выполниться раньше wg: рукопожатие на границе секунды — не «из будущего».
handshaken() {
    wg show "$WGCF_IF" latest-handshakes 2>/dev/null |
        awk -v now="$(date +%s)" '$2 > 0 && now-$2 > -5 && now-$2 < 300 { ok=1 } END { exit !ok }'
}

# Во время ожидания рукопожатия интерфейс уже существует. Сторож
# не должен снять его у кнопки, которая сейчас проверяет новый порт.
# Блокировка каталога снимается ядром и при аварийном выходе.
# down wait — кнопка бота: перебор портов у сторожа занимает блокировку до минуты,
# просим его прерваться и ждём. Иначе «остановить» отказывало в половине случаев.
cancel="${WARP_CANCEL:-/run/warp-cancel}"
case "${1:-}" in
    up|down)
        exec 9<"$dir"
        waited=0
        until flock -n 9; do
            [ "${2:-}" = wait ] || exit 2
            [ "$waited" -lt 20 ] || { rm -f "$cancel"; exit 2; }
            touch "$cancel" 2>/dev/null || true
            sleep 1
            waited=$((waited + 1))
        done
        rm -f "$cancel" ;;
esac

case "${1:-}" in
    ready) routes_ready && handshaken; exit $? ;;
    down)
        # После восстановления на диске уже может быть другой профиль.
        # Для снятия маршрутов wg-quick нужны только имя и метка интерфейса.
        # Не исполняем команды из копии и не даём SaveConfig её перезаписать.
        wg show "$WGCF_IF" >/dev/null 2>&1 || exit 0
        if [ "${2:-}" = stale ] && routes_ready && handshaken; then exit 2; fi
        tmp=$(mktemp -d "$dir/.wgcf.XXXXXXXX")
        trap 'rm -rf "$tmp"' EXIT
        printf '[Interface]\n' > "$tmp/$WGCF_IF.conf"
        wg-quick down "$tmp/$WGCF_IF.conf" >/dev/null 2>&1
        exit 0 ;;
    up|'') ;;
    *) exit 1 ;;
esac

# В старых профилях wgcf IPv6 шёл отдельной строкой, в новых через
# запятую. В wg-quick передаём только известные поля профиля wgcf.
normalize() {
    awk '
    function trim(s) { gsub(/^[ \t]+|[ \t]+$/, "", s); return s }
    function invalid() { bad=1; exit 1 }
    {
        sub(/\r$/, "")
        if (/^[ \t]*(#|$)/) { print; next }
        sub(/#.*/, "")
        line=trim($0)
        if (line == "[Interface]" && !section) {
            section=1; print line; print "ListenPort = 51820"; next
        }
        if (line == "[Peer]" && section == 1) { section=2; print line; next }
        pos=index(line, "=")
        if (!pos || !section) invalid()
        key=trim(substr(line,1,pos-1)); val=trim(substr(line,pos+1))
        if (val == "") invalid()
        if (section == 1 && (key == "DNS" || key == "ListenPort")) next
        if ((section == 1 && key == "Address") || (section == 2 && key == "AllowedIPs")) {
            n=split(val,parts,",")
            for (i=1;i<=n;i++) {
                v=trim(parts[i])
                if (v ~ /:/) continue
                if (key == "Address") {
                    if (v !~ /\//) v=v "/32"
                    if (++addr > 1 || v !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+$/) invalid()
                    if (split(v,a,/[.\/]/)==5 && (a[5]+0 < 1 || a[5]+0 > 32)) invalid()
                    for (j=1;j<=4;j++) if (a[j]+0 > 255 || a[j] ~ /^0[0-9]/) invalid()
                    if (a[1]+0 == 0 || a[1]+0 == 127 || a[1]+0 >= 224) invalid()
                } else if (v != "0.0.0.0/0" || ++route > 1) invalid()
                print key " = " v
            }
            next
        }
        if (++seen[key] > 1) invalid()
        if (section == 1 && key !~ /^(PrivateKey|MTU)$/) invalid()
        if (section == 2 && key !~ /^(PublicKey|Endpoint|PersistentKeepalive)$/) invalid()
        if (key ~ /^(PrivateKey|PublicKey)$/ && (length(val)!=44 || val !~ /^[A-Za-z0-9+\/]+=$/)) invalid()
        if (key == "MTU" && (val !~ /^[0-9]+$/ || val+0 < 576 || val+0 > 65535)) invalid()
        if (key == "PersistentKeepalive" && (val !~ /^[0-9]+$/ || val+0 > 65535)) invalid()
        if (key == "Endpoint" && (val !~ /^([A-Za-z0-9_.-]+|\[[0-9a-fA-F:]+\]):[1-9][0-9]*$/ ||
            substr(val,match(val,/:[0-9]+$/)+1)+0 > 65535)) invalid()
        print key " = " val
    }
    END {
        if (bad || !seen["PrivateKey"] || !seen["PublicKey"] || !seen["Endpoint"]) exit 1
        if (!seen["PersistentKeepalive"]) print "PersistentKeepalive = 25"
        if (!addr || !route) exit 42
    }' "$1"
}

# Если старый фильтр потерял строки IPv4, берём их из профиля того же
# устройства. Не регистрируем аккаунт и не заменяем прочие настройки.
repair() {
    account="$dir/wgcf-account.toml"
    [ -s "$account" ] && [ -f "$account" ] && [ ! -L "$account" ] || return 1
    wgcf generate --config "$account" --profile "$tmp/new" >/dev/null 2>&1 || return 1
    normalize "$tmp/new" > "$tmp/generated" || return 1
    if [ ! -s "$tmp/original" ]; then
        mv "$tmp/generated" "$profile"
        return
    fi
    awk '
        NR==FNR { field[$1]=$0; next }
        /^(PrivateKey|PublicKey|Address) = / && field[$1] != $0 { exit 1 }
        /^Address = / { address=1 }
        /^AllowedIPs = / { route=1 }
        /^\[Peer\]$/ && !address { print field["Address"] }
        { print }
        END { if (!route) print field["AllowedIPs"] }
    ' "$tmp/generated" "$tmp/partial" > "$profile"
}

[ ! -L "$WGCF_CONF" ] && { [ ! -e "$WGCF_CONF" ] || [ -f "$WGCF_CONF" ]; } || exit 1
tmp=$(mktemp -d "$dir/.wgcf.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
profile="$tmp/$WGCF_IF.conf"
status=42
if [ -f "$WGCF_CONF" ]; then
    cp "$WGCF_CONF" "$tmp/original"
    if [ -s "$tmp/original" ]; then
        status=0
        normalize "$tmp/original" > "$tmp/partial" || status=$?
    fi
fi
case "$status" in
    0) mv "$tmp/partial" "$profile" ;;
    42)
        if [ "${1:-}" != up ] || ! repair; then
            echo "[warp] incomplete IPv4 profile" >&2
            exit 1
        fi ;;
    *) echo "[warp] invalid wgcf profile" >&2; exit 1 ;;
esac

# Не затираем правки бота, сделанные во время запроса к Cloudflare.
save_profile() {
    if [ -f "$tmp/original" ]; then
        cmp -s "$tmp/original" "$WGCF_CONF" || return 1
    else
        [ ! -e "$WGCF_CONF" ] && [ ! -L "$WGCF_CONF" ] || return 1
    fi
    chmod 600 "$profile" && mv -f "$profile" "$WGCF_CONF"
}
if [ "${1:-}" != up ]; then
    save_profile
    exit 0
fi

# Пробуем порты на закрытой копии. Сохраняем только отвечающий вариант.
handshake() {
    wg-quick up "$profile" >/dev/null 2>&1 || return 1
    i=0
    if routes_ready; then
        while [ "$i" -lt "$tries" ] && [ ! -e "$cancel" ]; do
            if handshaken; then
                if routes_ready && save_profile; then return 0; fi
                break
            fi
            sleep 1
            i=$((i + 1))
        done
    fi
    wg-quick down "$profile" >/dev/null 2>&1 || exit 1
    [ "$i" -eq "$tries" ] || exit 1
    return 1
}
# Запросы рукопожатия идут раз в 5 с. Четыре порта вместе укладываются в минуту,
# после которой бот считает команду без вывода оборванной.
tries=12
set_port() {
    sed -i -E "s/^(Endpoint = .+):[0-9]+$/\1:$1/" "$profile"
}
fixed=$(jq -r '.warp_port // empty' "${WARP_PAC:-/config/pac.json}" 2>/dev/null || true)
case "$fixed" in
    2408|500|1701|4500)
        set_port "$fixed"
        handshake && exit 0
        echo "[warp] tunnel unavailable on selected UDP $fixed"
        exit 1 ;;
esac
current=$(sed -n 's/^Endpoint = .*:\([0-9][0-9]*\)$/\1/p' "$profile")
first=$current
handshake && exit 0
for port in 2408 500 1701 4500; do
    [ "$port" = "$first" ] && continue
    set_port "$port"
    echo "[warp] no handshake on UDP $current, trying endpoint port $port"
    handshake && exit 0
    current=$port
done
exit 1
