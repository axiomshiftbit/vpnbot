#!/bin/sh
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

# /telemt — bind-mount конфига (config/telemt). data/ хранит replay-кэш и
# fake-сертификаты telemt. /logs — для просмотра журнала в боте.
mkdir -p /telemt/data /logs
# Журнал читает только root. Ссылки с
# секретами, которые прежние версии писали при старте, вычищаем.
(umask 077; [ -f /logs/telemt ] || : > /logs/telemt)
chmod 600 /logs/telemt
if grep -q 'secret=' /logs/telemt; then
    # Не меняем inode отдельно примонтированного файла.
    clean=$(mktemp) || exit 1
    sed -E 's/(secret=)[^&[:space:]]+/\1[redacted]/g' /logs/telemt > "$clean" &&
        cat "$clean" > /logs/telemt || { rm -f "$clean"; exit 1; }
    rm -f "$clean"
fi

state() { python3 /telemt_state.py "$@" 2>>/logs/telemt; }
state_watch=
watch_state() {
    if command -v python3 >/dev/null && [ -f /telemt_state.py ]; then
        if [ -z "$state_watch" ] || ! kill -0 "$state_watch" 2>/dev/null; then
            python3 /telemt_state.py watch >/dev/null 2>>/logs/telemt 7>&- &
            state_watch=$!
        fi
    fi
}
stop_core() {
    if command -v python3 >/dev/null && [ -f /telemt_state.py ]; then
        state stop >/dev/null
    else
        # Совместимость до обновления образа; квоты требуют нового helper.
        pkill -TERM -x telemt 2>/dev/null || true
        i=0
        while pgrep -x telemt >/dev/null && [ "$i" -lt 150 ]; do
            sleep 0.2; i=$((i+1))
        done
        ! pgrep -x telemt >/dev/null
    fi
}
shutdown() {
    trap '' TERM INT
    if [ -n "$state_watch" ]; then kill -TERM "$state_watch" 2>/dev/null || true; fi
    stop_result=0
    (flock -x 9 && stop_core) 9>/logs/.lock.telemt || stop_result=$?
    if [ -n "$state_watch" ]; then wait "$state_watch" 2>/dev/null || true; fi
    exit "$stop_result"
}
trap shutdown TERM INT

core_present() {
    # В отдельном PID namespace достаточно проверить имена процессов.
    for entry in /proc/[0-9]*/comm; do
        if IFS= read -r name 2>/dev/null < "$entry" && [ "$name" = telemt ]; then
            return 0
        fi
    done
    return 1
}

# Если процесс только появился, перепроверяем перед повторным запуском.
core_running() { core_present || pgrep -x telemt >/dev/null; }

core_enabled() {
    [ -s /telemt/telemt.toml ] || return 1
    # Старые установки без флага включены. Как у $(cat ...), допускаются
    # завершающие переводы строки, но не вторая команда или пустой флаг.
    if [ -e /telemt/service-enabled ]; then
        {
            IFS= read -r flag || [ -n "$flag" ] || return 1
            [ "$flag" = 1 ] || return 1
            while IFS= read -r flag || [ -n "$flag" ]; do
                [ -z "$flag" ] || return 1
            done
        } < /telemt/service-enabled || return 1
    fi
}

core_requested() {
    core_enabled || return 1
    # Для решения о запуске достаточно первого пользователя.
    awk '/^\[/ { users = ($0 == "[access.users]"); next }
         users && /^[^#[:space:]][^=]*=/ { found = 1; exit }
         END { exit !found }' /telemt/telemt.toml
}

# Секунда ожидания без запуска sleep: см. pause() в service_supervisor.sh.
idle=$(mktemp -u) && mkfifo "$idle" && exec 7<>"$idle"
rm -f "$idle"
pause() {
    for quarter in 1 2 3 4; do
        read -t 0.25 _ 2>/dev/null <&7
        [ $? -gt 128 ] || { sleep 1; return; }
    done
}

# Общая с restartTelemt блокировка исключает запуск старого TOML во время
# ротации доступа или пересоздания контейнера. Дочернее ядро не наследует lock.
# Отсутствующий service-enabled совместим с установками до выключателя.
# Каждую секунду смотрим на выключатель и процесс без запуска программ. Полная
# проверка под блокировкой (со списком пользователей) — сразу, если они не
# совпали, и раз в 5 с.
tick=0
while :; do
    watch_state
    tick=$((tick + 1))
    if [ $((tick % 5)) -ne 0 ]; then
        if core_enabled; then core_present; else ! core_present; fi && { pause; continue; }
    fi
    (
        flock -x 9 || exit 1
        if core_requested; then
            if ! core_running; then
                # Конфигурация прежней версии бота: show_link печатал ссылки с
                # секретами при каждом старте, пока бот не перепишет файл.
                if grep -q '^show_link = \[' /telemt/telemt.toml; then
                    sed -i 's/^show_link = \[.*\]$/[general.links]\nshow = []/' /telemt/telemt.toml
                    chmod 600 /telemt/telemt.toml
                fi
                if command -v python3 >/dev/null && [ -f /telemt_state.py ]; then
                    state prepare >/dev/null || exit 1
                elif grep -q '^\[access.user_data_quota\]' /telemt/telemt.toml; then
                    echo 'TeleMT: quota support requires the updated image' >&2
                    exit 1
                fi
                # Как Bot::TELEMT_RUN: без ссылок новых пользователей в журнале.
                RUST_LOG=info,telemt::links=off telemt run --data-path /telemt/data /telemt/telemt.toml </dev/null >>/logs/telemt 2>&1 9>&- 7>&- &
            fi
        else
            if core_running; then stop_core; fi
        fi
    ) 9>/logs/.lock.telemt
    pause
done
