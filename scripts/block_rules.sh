#!/bin/sh
# Список блокировки бота для трафика, который идёт мимо основного Xray: прокси
# «полного WARP» (start_wp.sh) и фильтр отдельных протоколов (block_filter.sh).
# Правила берутся из того же xray.json. Правила с условиями (пользователь, вход,
# порт) сюда не относятся. Остальные идут в исходном порядке: «напрямую» раньше
# «block» остаётся исключением и здесь.
# Подключается через «.». Нужны BLOCK_SOURCES (к чьим соединениям применять),
# XRAY_CONFIG, BLOCK_RULES (куда писать) и XRAY_LOCATION_ASSET (копии .dat).
GEODATA="${GEODATA:-/logs/geodata}"
BLOCK_SEEN=""
BLOCK_USED=""
# Для jq: правила без записей .dat. Если ядро их не приняло, остаются обычные.
BLOCK_USABLE='def usable($assets): if $assets then . else map(
    (if .domain then .domain |= map(select(test("^(geosite|ext):") | not)) else . end)
    | (if .ip then .ip |= map(select(test("^(geoip|ext):") | not)) else . end)
    | select(.domain != [] and .ip != [])) end;'
block_rules() {
    jq -c --arg sources "$BLOCK_SOURCES" '
        [.routing.rules[]? | (
            if .outboundTag == "block" and .protocol == ["bittorrent"] and (has("domain") or has("ip") | not) then {protocol}
            elif (has("domain") or has("ip")) and (keys - ["type", "ruleTag", "outboundTag", "balancerTag", "domain", "ip"]) == []
            then with_entries(select(.key == "domain" or .key == "ip"))
            else empty end
        ) + {type: "field", source: ($sources | split(" ") | map(select(length > 0))),
             outboundTag: (if .outboundTag == "block" then "block" else "pass" end)}]
        | .[:((map(.outboundTag) | rindex("block")) // -1) + 1]' "$XRAY_CONFIG"
}
# Перечитать правила, если файл или .dat сменились. Код 0 — есть новые.
block_changed() {
    seen=$(stat -c '%n %Y %s' "$XRAY_CONFIG" "$GEODATA"/*.dat 2>/dev/null)
    [ "$seen" != "$BLOCK_SEEN" ] || return 1
    # Бот пишет файл на месте: недописанный jq не прочтёт, повторим через 2 с.
    rules=$(block_rules 2>/dev/null) || return 1
    [ -n "$rules" ] || return 1
    BLOCK_SEEN=$seen
    used=$rules
    case "$rules" in *'"geosite:'*|*'"geoip:'*|*'"ext:'*) used="$rules $(stat -c '%n %Y %s' "$GEODATA"/*.dat 2>/dev/null)" ;; esac
    [ "$used" != "$BLOCK_USED" ] || return 1
    BLOCK_USED=$used
    printf '%s\n' "$rules" > "$BLOCK_RULES"
    # Ядро здесь работает без root, а каталог .dat закрыт: копируем нужные файлы.
    rm -rf "$XRAY_LOCATION_ASSET"
    mkdir -p "$XRAY_LOCATION_ASSET"
    for dat in $(jq -r '[.[] | (.domain, .ip)[]? | if startswith("geosite:") then "geosite.dat" elif startswith("geoip:") then "geoip.dat"
            elif startswith("ext:") then split(":")[1] else empty end] | unique[] | select(contains("/") | not)' "$BLOCK_RULES"); do
        install -m 644 "$GEODATA/$dat" "$XRAY_LOCATION_ASSET/$dat" || true
    done
}
