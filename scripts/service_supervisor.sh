#!/bin/sh
# Контейнер сохраняет SSH при intentional off; аварийный exit перезапускает
# только собственный процесс. PID + Linux starttime защищают от PID reuse.
set -u
umask 077
BASE=/run/vpnbot-services
HELPER=/service_daemon.sh
ACTION=${1:-}
NAME=${2:-}

fail() { echo 'Service operation failed' >&2; exit 1; }
case "$ACTION" in supervise|start|stop|restart|status|health) ;; *) fail;; esac
if [ "$ACTION" != supervise ] && [ "${3:-}" != --bounded ]; then
    # Общий предел включает ожидание lock, остановку и readiness.
    exec timeout 45 /bin/sh "$0" "$ACTION" "$NAME" --bounded
fi
[ ! -L "$BASE" ] && mkdir -p "$BASE" && chmod 700 "$BASE" || fail

read_identity() {
    case "$1" in ''|*[!0-9]*) return 1;; esac
    [ -r "/proc/$1/stat" ] || return 1
    read -r state < "/proc/$1/stat" || return 1
    state=${state##*) }
    # После последней закрывающей скобки идут состояние и числовые поля.
    # Поля 6 (session) и 22 (starttime) читаем без запуска awk на каждый PID.
    IFS=' ' read -r status _ _ proc_session _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ proc_start _ <<EOF
$state
EOF
    [ "$status" != Z ] || return 1
    case "$proc_start" in ''|*[!0-9]*) return 1;; esac
}

identity() {
    read_identity "$1" && printf '%s\n' "$proc_start"
}

select_service() {
    NAME=$1
    case "$NAME" in adguard|ssserver|sslocal|ck-server|simple-tls|naive|trusttunnel|dnstt) ;; *) return 1;; esac
    DIR=$BASE/$NAME
    [ ! -L "$DIR" ] && { [ -d "$DIR" ] || { mkdir -p "$DIR" && chmod 700 "$DIR"; }; }
}

lock_service() {
    exec 9>"$DIR/lock" || return 1
    tries=0
    until flock -n 9; do
        tries=$((tries + 1)); [ "$tries" -lt 75 ] || return 1
        sleep .2
    done
}

alive() {
    [ -r "$DIR/pid" ] && read -r PID START < "$DIR/pid" || return 1
    [ -n "$START" ] && read_identity "$PID" && [ "$proc_start" = "$START" ]
}

plugin_children() {
    [ -s "$DIR/plugin-executable" ] || return 0
    read -r plugin_executable < "$DIR/plugin-executable" || return 1
    for directory in /proc/[0-9]*; do
        child_pid=${directory##*/}
        read_identity "$child_pid" || continue
        child_session=$proc_session
        child_start=$proc_start
        # setsid создал отдельную сессию только для этого сервиса. После
        # SIGKILL родителя plugin может стать orphan, сохранив session ID.
        [ "$child_session" = "$PID" ] && [ "$child_pid" != "$PID" ] && [ "$child_start" -ge "$START" ] || continue
        [ "$(readlink "$directory/exe" 2>/dev/null)" = "$plugin_executable" ] || continue
        [ "$(identity "$child_pid")" = "$child_start" ] || continue
        printf '%s %s\n' "$child_pid" "$child_start"
    done
}

append_sockets() {
    # Один stat на группу дескрипторов. Даже при тысячах соединений
    # в awk попадают только inode сокетов ядра (%f = S_IFSOCK | mode).
    # Закрывшийся между find и stat сокет не подтверждает готовность.
    sockets=$(find "/proc/$1/fd" -mindepth 1 -maxdepth 1 -exec stat -Lc '%f %i' {} + 2>/dev/null |
        awk '$1 ~ /^c...$/ && $2 ~ /^[0-9]+$/ {print $2}')
    inodes="$inodes
$sockets"
}

ready() {
    alive || return 1
    expected=$(sh "$HELPER" executable "$NAME") || return 1
    [ "$(readlink "/proc/$PID/exe" 2>/dev/null)" = "$expected" ] || return 1
    # Сокет принадлежит именно этому процессу; другой listener не даёт READY.
    inodes=' '
    append_sockets "$PID"
    if [ -s "$DIR/plugin-executable" ]; then
        children=$(plugin_children) || return 1
        [ -n "$children" ] || return 1
        # Child identity проверяется до и после чтения его дескрипторов.
        old_ifs=$IFS; IFS='
'
        for child in $children; do
            IFS=$old_ifs; read -r child_pid child_start <<EOF
$child
EOF
            append_sockets "$child_pid"
            [ "$(identity "$child_pid")" = "$child_start" ] || return 1
            IFS='
'
        done
        IFS=$old_ifs
    fi
    [ -s "$DIR/ports" ] || return 1
    set --
    for table in /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6; do
        [ ! -r "$table" ] || set -- "$@" "$table"
    done
    [ "$#" -gt 0 ] || return 1
    printf '%s\n' "$inodes" | awk 'FILENAME=="-" {if (NF) owned[$1]=1; next}
        FILENAME==ARGV[2] {
            split($0,parts,":"); required[parts[1] ":" sprintf("%04X",parts[2]+0)]=1; next
        }
        FNR>1 && ($10 in owned) &&
        ($4=="0A" || (FILENAME ~ /udp/ && $4=="07")) {
            split($2,address,":"); found[(FILENAME ~ /udp/?"udp:":"tcp:") address[2]]=1
        }
        END {for (key in required) if (!found[key]) exit 1}' - "$DIR/ports" "$@" 2>/dev/null || return 1
    alive
}

stopped() {
    # desired=off records intent; it is not evidence that a failed/interrupted
    # stop has removed the old process and its independently living plugin.
    [ ! -L "$DIR/pid" ] || return 1
    [ -e "$DIR/pid" ] || return 0
    [ -f "$DIR/pid" ] && awk 'NR!=1 || NF!=2 || $1!~/^[0-9]+$/ || $2!~/^[0-9]+$/ || $1+0<1 || $2+0<1 {bad=1}
        END {exit bad || NR!=1}' "$DIR/pid" || return 1
    read -r PID START < "$DIR/pid" || return 1
    [ "$(identity "$PID")" != "$START" ] || return 1
    if [ -e "$DIR/plugin-executable" ] || [ -L "$DIR/plugin-executable" ]; then
        [ ! -L "$DIR/plugin-executable" ] && [ -f "$DIR/plugin-executable" ] && [ -s "$DIR/plugin-executable" ] || return 1
        awk 'NR!=1 || substr($0,1,1)!="/" {bad=1} END {exit bad || NR!=1}' "$DIR/plugin-executable" || return 1
    fi
    children=$(plugin_children) || return 1
    [ -z "$children" ]
}

stop_daemon() {
    if alive; then
        # Только PID, полученный при нашем запуске, с тем же starttime.
        kill -TERM "$PID" 2>/dev/null || true
        tries=0; grace=50
        [ "$NAME" != adguard ] || grace=80
        while alive && [ "$tries" -lt "$grace" ]; do sleep .1; tries=$((tries + 1)); done
        if alive; then
            kill -KILL "$PID" 2>/dev/null || true
            tries=0
            while alive && [ "$tries" -lt 20 ]; do sleep .1; tries=$((tries + 1)); done
        fi
        alive && return 1
        wait "$PID" 2>/dev/null || true
        # Завершённого потомка pgrep видит, пока supervisor его не снял (см.
        # pause()): бот сразу после остановки показал бы службу работающей.
        tries=0
        while [ -e "/proc/$PID" ] && [ "$tries" -lt 20 ]; do sleep .05; tries=$((tries + 1)); done
    fi
    # Старый plugin не должен держать порт после смерти ssserver/sslocal.
    if [ -r "$DIR/pid" ] && read -r PID START < "$DIR/pid"; then
        children=$(plugin_children) || return 1
        old_ifs=$IFS; IFS='
'
        for child in $children; do
            IFS=$old_ifs; read -r child_pid child_start <<EOF
$child
EOF
            if [ "$(identity "$child_pid")" = "$child_start" ]; then
                kill -TERM "$child_pid" 2>/dev/null || true
                tries=0
                while [ "$(identity "$child_pid")" = "$child_start" ] && [ "$tries" -lt 20 ]; do sleep .1; tries=$((tries + 1)); done
                if [ "$(identity "$child_pid")" = "$child_start" ]; then
                    kill -KILL "$child_pid" 2>/dev/null || true
                    tries=0
                    while [ "$(identity "$child_pid")" = "$child_start" ] && [ "$tries" -lt 20 ]; do sleep .1; tries=$((tries + 1)); done
                    [ "$(identity "$child_pid")" != "$child_start" ] || return 1
                fi
                wait "$child_pid" 2>/dev/null || true
            fi
            IFS='
'
        done
        IFS=$old_ifs
    fi
    rm -f "$DIR/pid"
    sh "$HELPER" stopped "$NAME"
}

start_daemon() {
    if ready; then return 0; fi
    stop_daemon || return 1
    sh "$HELPER" enabled "$NAME" || return 1
    rm -f "$DIR/ports" "$DIR/plugin-executable"
    # Закрываем lock/guardian descriptors до exec: демон не удерживает locks.
    nohup setsid sh "$HELPER" run "$NAME" 9>&- 8>&- 7>&- </dev/null >>"$DIR/launcher.log" 2>&1 &
    PID=$!
    START=$(identity "$PID") || return 1
    printf '%s %s\n' "$PID" "$START" > "$DIR/pid" || return 1
    tries=0
    while [ "$tries" -lt 100 ]; do
        ready && return 0
        alive || break
        sleep .2; tries=$((tries + 1))
    done
    stop_daemon || true
    return 1
}

# Список блокировки появился или опустел уже после запуска ssserver: выход
# выбирается при старте (service_daemon.sh), поэтому его нужно перезапустить.
filter_changed() {
    [ "${DIR##*/}" = ssserver ] || return 1
    if [ -e /block/active ]; then [ ! -e "$DIR/filter" ]; else [ -e "$DIR/filter" ]; fi
}

# Секунда ожидания без запуска sleep: встроенный read ждёт на канале, куда
# никто не пишет, и по тайм-ауту возвращает код больше 128. Любой другой код
# (оболочка без read -t, ошибка канала) — обычный sleep. Ждём долями: гибель
# дочернего процесса запускает отсчёт read в ash заново, и целая секунда каждый
# раз откладывала бы перезапуск упавшей службы.
pause() {
    for quarter in 1 2 3 4; do
        read -t 0.25 _ 2>/dev/null <&7
        [ $? -gt 128 ] || { sleep 1; return; }
    done
}

guardian_alive() {
    [ -r "$BASE/guardian" ] && read -r guardian_pid guardian_start < "$BASE/guardian" || return 1
    [ -n "$guardian_start" ] && read_identity "$guardian_pid" && [ "$proc_start" = "$guardian_start" ]
}

if [ "$ACTION" = supervise ]; then
    case "$NAME" in
        ad) members=adguard;; ss) members='ssserver ck-server simple-tls';;
        proxy) members=sslocal;; np) members=naive;; tt) members=trusttunnel;; dnstt) members=dnstt;;
        *) fail;;
    esac
    exec 8>"$BASE/guardian.lock" || fail
    flock -n 8 || fail
    rm -f "$BASE/idle" && mkfifo "$BASE/idle" && exec 7<>"$BASE/idle" || fail
    printf '%s %s\n' "$$" "$(identity "$$")" > "$BASE/guardian"
    printf '%s\n' "$members" > "$BASE/members"
    for member in $members; do
        select_service "$member" && lock_service || fail
        case "$member" in
            adguard|ssserver|sslocal) echo on > "$DIR/desired";;
            *) if sh "$HELPER" enabled "$member"; then echo on > "$DIR/desired"; else echo off > "$DIR/desired"; fi;;
        esac
        flock -u 9
    done
    # docker stop завершает только управляемые PID; SSH не получает service-stop.
    shutdown() {
        trap '' TERM INT
        for member in $members; do
            if select_service "$member" && lock_service; then
                echo off > "$DIR/desired"; stop_daemon || true; flock -u 9
            fi
        done
        rm -f "$BASE/guardian"
        exit 0
    }
    trap shutdown TERM INT
    # ready() проверяет сокеты и plugin и порождает десятки процессов: раз в
    # секунду это 5–9% CPU на каждый контейнер. Падение процесса ловит дешёвая
    # alive() каждую секунду, потерю listener'а — полная проверка раз в
    # READY_EVERY секунд.
    READY_EVERY=15
    tick=0
    while :; do
        tick=$((tick + 1))
        for member in $members; do
            # Без lock разрешено только пропустить лишнюю работу. Перед
            # действием повторно читаем состояние под тем же lock, что у бота.
            DIR=$BASE/$member
            if [ $((tick % READY_EVERY)) -ne 0 ] && [ ! -L "$DIR" ] \
                && [ -f "$DIR/desired" ] && [ ! -L "$DIR/desired" ] \
                && read -r desired < "$DIR/desired"; then
                if [ "$desired" = off ] && [ ! -e "$DIR/pid" ] && [ ! -L "$DIR/pid" ]; then continue; fi
                if [ "$desired" = on ] && [ -f "$DIR/pid" ] && [ ! -L "$DIR/pid" ] && alive && ! filter_changed; then continue; fi
            fi
            if select_service "$member" && lock_service; then
                read -r desired < "$DIR/desired" || desired=off
                if [ "$desired" = on ]; then
                    if alive && filter_changed; then stop_daemon || true; fi
                    if [ $((tick % READY_EVERY)) -eq 0 ] || ! alive; then
                        ready || start_daemon || true
                    fi
                fi
                flock -u 9
            fi
        done
        pause
    done
fi

guardian_alive || fail
[ -r "$BASE/members" ] && read -r members < "$BASE/members" || fail
if [ "$ACTION" = health ]; then
    for member in $members; do
        select_service "$member" && lock_service || fail
        read -r desired < "$DIR/desired" || fail
        if [ "$desired" = off ]; then stopped || fail; else ready || fail; fi
        flock -u 9
    done
    exit 0
fi
case " $members " in *" $NAME "*) ;; *) fail;; esac
select_service "$NAME" && lock_service || fail
case "$ACTION" in
    stop)
        echo off > "$DIR/desired"
        stop_daemon || fail
        echo "VPNBOT_SERVICE_STOPPED:$NAME";;
    start|restart)
        echo on > "$DIR/desired"
        if [ "$ACTION" = restart ]; then stop_daemon || fail; fi
        start_daemon || fail
        echo "VPNBOT_SERVICE_READY:$NAME";;
    status)
        read -r desired < "$DIR/desired" || fail
        if [ "$desired" = off ]; then stopped || fail; exit 3; fi
        ready || fail;;
esac
