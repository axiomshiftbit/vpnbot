#!/bin/sh
# Проверка живости WARP: exit 0 = здоров. ОБЩАЯ для watchdog'а в start_wp.sh
# и healthcheck'а контейнера (docker-compose.yml).
SOCKS_PORT="${SOCKS_PORT:-1080}"

# WARP выключен кнопкой бота: туннеля и не должно быть. Для healthcheck это
# здоровое состояние — иначе контейнер числился бы unhealthy всё время, пока
# выключатель стоит в «off». Сторож пробу в этом состоянии не вызывает.
if [ "${1:-}" != tunnel ] && [ "$(jq -r '.warpoff // empty' /config/pac.json 2>/dev/null)" = "1" ]; then
    exit 0
fi

trace() {
    if [ "$mode" = tunnel ]; then
        # Во время смены аккаунта сторож приостановлен, SOCKS ещё закрыт.
        # Явно привязываем запрос к новому интерфейсу, без системного прокси.
        curl -m 6 -fs4 --noproxy '*' --interface if!wgcf-profile "$2" 2>/dev/null
    else
        curl -m 6 -fs --noproxy '' -x "$1://127.0.0.1:$SOCKS_PORT" "$2" 2>/dev/null
    fi
}

mode=${1:-socks}
if command -v curl >/dev/null 2>&1; then
    # Вся цепочка: socks → DNS (socks5h, имя разрешает прокси) → туннель WARP.
    answer=$(trace socks5h https://www.cloudflare.com/cdn-cgi/trace) || answer=
    if [ -n "$answer" ]; then
        # Ответ получен — ему и верим, в том числе ответу «не WARP».
        printf '%s\n' "$answer" | grep -qE '^warp=(on|plus)[[:space:]]*$'
    else
        # Ответа нет вовсе: медленное соединение или сбой разрешения имени.
        # Вторая попытка идёт по адресу, без DNS — один такой сбой не должен
        # считаться отказом туннеля: три «отказа» подряд рвут рабочий туннель у
        # всех пользователей. Две попытки по 6 с укладываются в 15 с,
        # отведённые healthcheck в compose.
        answer=$(trace socks5 https://1.1.1.1/cdn-cgi/trace) || exit 1
        printf '%s\n' "$answer" | grep -qE '^warp=(on|plus)[[:space:]]*$'
    fi
else
    # На старом образе допустима только локальная проверка живости.
    # Подтверждать новый аккаунт без ответа Cloudflare нельзя.
    [ "$mode" != tunnel ] && sh /warp_fixup.sh ready
fi
