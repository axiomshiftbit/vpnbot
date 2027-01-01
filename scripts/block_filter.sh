#!/bin/sh
# Список блокировки для отдельных ссылок Hysteria, TUIC, AnyTLS, ShadowTLS,
# mieru и Shadowsocks. Их ядра не знают правил Xray, поэтому при непустом списке
# службы отдают трафик сюда: второй процесс Xray с теми же правилами, что и у
# VLESS. Отметка /block/active говорит службам, что выходить надо через фильтр.
# Список пуст — отметки нет, протоколы выходят сами, фильтр остановлен.
set -u
umask 022
ADDRESS=10.10.0.9
PORT=1082
API=127.0.0.1:1083
# Hysteria, Shadowsocks, AnyTLS, mieru, TUIC, ShadowTLS. Остальным фильтр закрыт.
BLOCK_SOURCES="10.10.0.17 10.10.0.6 10.10.0.22 10.10.0.23 10.10.0.24 10.10.0.25"
XRAY_CONFIG="${XRAY_CONFIG:-/xray.json}"
RUN="${BLOCK_RUN:-/run}"
READY="${BLOCK_READY:-/block/active}"
# Имя процесса без «xray»: основное ядро бот останавливает через pkill xray.
CORE="$RUN/block-filter"
CONFIG="$RUN/block-filter.json"
# Формат ядро узнаёт по расширению.
NEW="$RUN/block-filter.new.json"
BLOCK_RULES="$RUN/block-rules.json"
export XRAY_LOCATION_ASSET="$RUN/block-geodata"
. "${BLOCK_LIB:-/block_rules.sh}"

say() { echo "[block] $*" >&2; }
running() { [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; }
listening() { grep -qi "^ *[0-9]*: 09000A0A:$(printf '%04X' "$PORT") 00000000:0000 0A" /proc/net/tcp; }
# Только в подоболочке: exec нужен, чтобы сигнал получало само ядро.
core() { exec su -s /bin/sh -c "exec $CORE run $1 -config $2" nobody; }

# Частные адреса запрещает сам выход, уже после разрешения имени: иначе имя,
# указывающее на 10.10.0.0/16, открыло бы службы бота. IPv6 у отдельных
# протоколов нет, а у xr он бывает — оставляем им прежний IPv4.
# Последнее правило — с условием по адресу: имя под него сразу не подходит,
# и ядро узнаёт адрес, а затем проверяет запреты по IP и geoip.
filter_config() {
    jq -n --slurpfile rules "$BLOCK_RULES" --argjson assets "$1" --arg sources "$BLOCK_SOURCES" \
        --arg hosts "${VPNBOT_HOST_ADDRS:-}" --arg address "$ADDRESS" --argjson port "$PORT" --arg api "$API" "$BLOCK_USABLE"'
        def words: split("[ ,]+"; null) | map(select(length > 0));
        ($rules[0] | usable($assets)) as $rules
        | {
            log: {loglevel: "warning", access: "none"},
            api: {tag: "api", listen: $api, services: ["RoutingService"]},
            dns: {tag: "dns", servers: ["10.10.0.5"], queryStrategy: "UseIPv4"},
            inbounds: [{tag: "clients", listen: $address, port: $port, protocol: "socks", settings: {udp: true},
                sniffing: {enabled: true, destOverride: ["http", "tls", "quic"], routeOnly: true}}],
            outbounds: [
                {tag: "block", protocol: "blackhole"},
                {tag: "dns", protocol: "freedom", settings: {finalRules: [
                    {action: "allow", port: "53", ip: ["10.10.0.5"]}, {action: "block"}]}},
                {tag: "pass", protocol: "freedom", streamSettings: {sockopt: {domainStrategy: "ForceIPv4"}},
                    settings: {finalRules: [{action: "block", ip: ([
                        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
                        "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/3", "::/0"] + ($hosts | words))}]}}
            ],
            routing: {
                domainStrategy: "IPIfNonMatch",
                rules: ([{type: "field", inboundTag: ["dns"], outboundTag: "dns"}] + $rules
                    + [{type: "field", source: ($sources | words), ip: ["0.0.0.0/0"], outboundTag: "pass"}])
            }
        }'
}

start() {
    core '' "$CONFIG" >&2 &
    PID=$!
    tries=0
    until listening; do
        running && [ "$tries" -lt 60 ] || return 1
        tries=$((tries + 1))
        sleep 0.5
    done
}
stop() {
    running || return 0
    kill "$PID" 2>/dev/null
    wait "$PID" 2>/dev/null
    PID=''
}

# Новые правила: сначала проверка ядром, затем замена на ходу, без обрыва
# соединений. Не вышло — перезапуск. Не приняты — остаются прежние. Прочитанные
# файлы .dat ядро держит в памяти: при их обновлении нужен перезапуск.
apply() {
    if [ "$(cat "$BLOCK_RULES")" = '[]' ]; then
        rm -f "$READY" "$CONFIG"
        return 0
    fi
    for assets in true false; do
        filter_config "$assets" > "$NEW" || break
        if (core -test "$NEW") >/dev/null 2>&1; then
            mv -f "$NEW" "$CONFIG"
            seen=$(stat -c '%n %Y %s' "$GEODATA"/*.dat 2>/dev/null)
            [ "$seen" = "$DATS" ] && running && "$CORE" api adrules --server="$API" "$CONFIG" >/dev/null 2>&1 || stop
            DATS=$seen
            return 0
        fi
        say "WARNING: the core rejected the block list (.dat entries: $assets)"
    done
    say 'WARNING: the block list is NOT applied to separate protocols'
    running || rm -f "$READY" "$CONFIG"
}

main() {
    PID=''
    DATS=''
    idle=0
    pkill -x block-filter 2>/dev/null
    rm -f "$CONFIG" "$NEW"
    ln -sf /usr/bin/xray "$CORE"
    while :; do
        if block_changed; then apply; fi
        if [ -s "$CONFIG" ]; then
            idle=0
            if ! running; then
                start || say 'the filter did not start'
            fi
            # Отметку ставим после открытия порта: службы сразу уйдут сюда.
            if running && [ ! -e "$READY" ]; then echo "$ADDRESS:$PORT" > "$READY.new" && mv -f "$READY.new" "$READY"; fi
        elif running; then
            # Службы переключаются не мгновенно: дослуживаем их соединения.
            idle=$((idle + 1))
            [ "$idle" -lt 8 ] || stop
        fi
        sleep 2
    done
}
[ "${BLOCK_FILTER_TEST:-}" ] || main
