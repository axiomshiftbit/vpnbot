#!/bin/sh
# Файлы PKI и PSK создаются редиректом, то есть с umask-правами (0644), а
# chmod 600 идёт ПОСЛЕ — для ca.key через всю генерацию 3072-битного ключа и
# выпуск сертификата. Каталог смонтирован на хост, окно измеряется секундами.
# Явные chmod +x на хуках ниже от umask не страдают.
umask 077
# strongSwan (IKEv1 для L2TP/IPsec + IKEv2 EAP-MSCHAPv2) + xl2tpd entrypoint.
# - Все персистентные артефакты (PSK, PKI, secrets, chap-secrets, swanctl.conf)
#   живут на bind mount /config/ipsec — их правит бот из php-контейнера.
# - Конфиги в /etc/* (xl2tpd, ppp options, charon logging) НЕ персистентны и
#   переписываются на каждом старте: единственный source of truth — этот скрипт.
# - Клиенты за DNAT всегда работают через NAT-T — ESP/50 наружу не нужен,
#   nft-конфиг хоста открывает только udp IKE/NAT-T (по умолчанию 500/4500,
#   меняются ботом через IPSECIKEPORT/IPSECNATTPORT).
# - L2TP требует на ХОСТЕ загруженный модуль l2tp_ppp (modprobe l2tp_ppp +
#   /etc/modules-load.d/vpnbot-l2tp.conf). Без него IKEv2 работает, L2TP — нет.
#
# Намеренно БЕЗ `set -e`: ошибки детектируем через проверку наличия файлов
# и явные log-записи (стиль start_ovpn.sh).

cat /ssh/key.pub > /root/.ssh/authorized_keys 2>/dev/null || true
# Ключ узла выдаёт контейнер php (ssh/hosts/<сервис>): бот сверяет его
# отпечаток перед каждой командой. Случайный ключ бот не примет.
# Каталог подключён, а ключа ещё нет — php не успел его создать: ждём.
hostkey_wait=0; while [ -d /hostkey ] && [ ! -s /hostkey/ssh_host_ed25519_key.pub ] && [ "$hostkey_wait" -lt 60 ]; do sleep 1; hostkey_wait=$((hostkey_wait + 1)); done
{ cp -p /hostkey/ssh_host_ed25519_key /hostkey/ssh_host_ed25519_key.pub /etc/ssh/ 2>/dev/null || ssh-keygen -A; } >/dev/null 2>&1 || true
/usr/sbin/sshd -D -e "$@" &

CONF=/config/ipsec
PKI=$CONF/pki
LOG=/logs/ipsec.log
INTERFACE=$(route 2>/dev/null | grep '^default' | grep -o '[^ ]*$')
# route (net-tools) может отсутствовать или ещё не видеть default (гонка на
# старте сети контейнера) — берём дефолтный интерфейс через ip. Пустой
# INTERFACE означал MASQUERADE, который не встал: туннель поднимается, клиенты
# подключаются, наружу трафик не ходит — и ни строки в логе, потому что
# `2>/dev/null || true` гасил и вывод, и код возврата.
[ -z "$INTERFACE" ] && INTERFACE=$(ip route show default 2>/dev/null | awk '{print $5; exit}')
[ -n "$INTERFACE" ] || echo "WARN: default interface not detected — NAT rules will NOT be applied" >&2

L2TP_SUBNET="${L2TPSUBNET:-10.9.1.0/24}"
IKEV2_SUBNET="${IKEV2SUBNET:-10.9.2.0/24}"
# Порты charon (общие для L2TP и IKEv2 — charon один). Задаются ботом в .env
# (IPSECIKEPORT/IPSECNATTPORT); DNAT в nft хоста порт-в-порт правится вручную.
IKE_PORT="${IPSECIKEPORT:-500}"
NATT_PORT="${IPSECNATTPORT:-4500}"
L2TP_BASE=$(echo "$L2TP_SUBNET" | cut -d/ -f1 | cut -d. -f1-3)
DNS=10.10.0.5

mkdir -p "$PKI" /logs /var/run/l2tp-sessions /etc/swanctl/x509ca /etc/swanctl/x509 /etc/swanctl/private
# pppd >= 2.5.3 проверяет владельца и весь путь до chap-secrets. Bind mount
# из checkout с umask 002 (каталог 0775) иначе делает все пароли недоступными
# для аутентификации, даже когда сам chap-secrets имеет права 0600.
chown 0:0 "$CONF" "$PKI"
chmod 0700 "$CONF" "$PKI"
: >> "$LOG"
: >> /logs/l2tp.log
: >> /logs/ipsec-connections.log

log() { echo "[start_ipsec $(date +%H:%M:%S)] $*" >> "$LOG"; }

# /dev/ppp нужен pppd; на голом контейнере его нет. CAP_MKNOD есть по
# умолчанию; открытие устройства разрешает device_cgroup_rules в compose.
# Создаём сами: device-маппинг требовал бы готовый узел на хосте.
[ -c /dev/ppp ] || mknod /dev/ppp c 108 0 2>>"$LOG" || log "mknod /dev/ppp FAILED"

# Явная диагностика отсутствия kernel-модуля: xl2tpd молча не сможет
# создавать сессии, а так причина сразу видна в логе и в меню бота.
if [ ! -d /sys/module/l2tp_ppp ]; then
    log "WARN: kernel module l2tp_ppp is NOT loaded on the host — L2TP will not work."
    log "WARN: run on host: modprobe l2tp_ppp && echo l2tp_ppp > /etc/modules-load.d/vpnbot-l2tp.conf"
fi

# ─── PSK (общий для всех L2TP/IPsec-клиентов) ────────────────────────────
if [ ! -s "$CONF/psk" ]; then
    log "generate PSK"
    openssl rand -base64 24 > "$CONF/psk" 2>>"$LOG" || log "PSK generation FAILED"
    chmod 600 "$CONF/psk" 2>/dev/null
fi
PSK=$(cat "$CONF/psk" 2>/dev/null)

# ─── PKI: собственный CA + серверный серт для IKEv2 ──────────────────────
# CA на 10 лет; клиенты получают ca.crt внутри профиля (.mobileconfig/.sswan)
# от бота. Никакой зависимости от домена/Let's Encrypt.
command -v pki >/dev/null 2>&1 || log "MISSING pki binary — strongswan package broken?"
# -s, а не -f: редирект `>` создаёт файл ДО запуска pki, поэтому при любой
# ошибке генерации (или отсутствии бинаря, см. проверку выше) на диске
# оставались два файла нулевой длины. С проверкой на существование блок больше
# никогда не выполнялся, каждый старт бессмысленно выпускал server.crt из
# пустого CA, и IKEv2 не поднимался вообще — лечилось только ручным rm.
# С -s пустышки считаются отсутствующими и перегенерируются сами.
if [ ! -s "$PKI/ca.key" ] || [ ! -s "$PKI/ca.crt" ]; then
    rm -f "$PKI/ca.key" "$PKI/ca.crt" "$PKI/server.key" "$PKI/server.crt"
    log "generate CA"
    pki --gen --type rsa --size 3072 --outform pem > "$PKI/ca.key" 2>>"$LOG" \
        || log "CA key FAILED"
    pki --self --ca --lifetime 3650 --in "$PKI/ca.key" \
        --dn "CN=vpnbot-ipsec-ca" --outform pem > "$PKI/ca.crt" 2>>"$LOG" \
        || log "CA cert FAILED"
fi

# Серверный серт: SAN обязан содержать текущий публичный IP (identity, по
# которой коннектятся клиенты), иначе нативные клиенты рвут TLS-фазу IKE.
# При смене IP сервера серт перевыпускается автоматически (CA остаётся —
# развёрнутые клиентские профили продолжают работать).
SAN_OK=0
if [ -s "$PKI/server.crt" ] && [ -s "$PKI/server.key" ] && [ -n "$IP" ]; then
    if openssl x509 -in "$PKI/server.crt" -noout -checkip "$IP" >/dev/null 2>&1 \
        && openssl x509 -in "$PKI/server.crt" -noout -checkend 0 >/dev/null 2>&1; then
        # DNS SAN должен совпасть целиком: без regex, CN fallback и wildcard.
        if [ -z "$DOMAIN" ] || openssl x509 -in "$PKI/server.crt" -noout -ext subjectAltName 2>/dev/null \
            | tr ',' '\n' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | grep -Fxiq -- "DNS:$DOMAIN"; then
            SAN_OK=1
        fi
    fi
fi
if [ "$SAN_OK" != "1" ] && [ -s "$PKI/ca.key" ] && [ -n "$IP" ]; then
    log "issue server cert (SAN: $IP${DOMAIN:+, $DOMAIN})"
    pki --gen --type rsa --size 3072 --outform pem > "$PKI/server.key" 2>>"$LOG" \
        || log "server key FAILED"
    # shellcheck disable=SC2086
    pki --pub --in "$PKI/server.key" 2>>"$LOG" | pki --issue --lifetime 3650 \
        --cacert "$PKI/ca.crt" --cakey "$PKI/ca.key" \
        --dn "CN=$IP" --san "$IP" ${DOMAIN:+--san "$DOMAIN"} \
        --flag serverAuth --flag ikeIntermediate \
        --outform pem > "$PKI/server.crt" 2>>"$LOG" \
        || log "server cert FAILED"
fi
chmod 600 "$PKI/ca.key" "$PKI/server.key" 2>/dev/null

# swanctl читает текущие файлы bind mount и после восстановления бэкапа.
# Отдельные копии оставляли прежний CA/ключ до пересоздания контейнера.
ln -sfn "$PKI/ca.crt"     /etc/swanctl/x509ca/ca.crt       2>>"$LOG" || log "PKI link FAILED"
ln -sfn "$PKI/server.crt" /etc/swanctl/x509/server.crt     2>>"$LOG" || log "PKI link FAILED"
ln -sfn "$PKI/server.key" /etc/swanctl/private/server.key 2>>"$LOG" || log "PKI link FAILED"

# users_ikev2.json includes durable pending revocations. Rebuild derived
# secrets before any daemon can reuse credentials from an interrupted update.
if ! python3 /ipsec_credentials.py; then
    echo "FATAL: IPsec credential preparation failed" >&2
    exit 1
fi

# ─── swanctl.conf (правится редко; создаём только если нет) ──────────────
# conn l2tp: IKEv1 + PSK, transport mode на udp/1701 — поверх ходит xl2tpd.
# conn ikev2: cert-auth сервера + EAP-MSCHAPv2, пул адресов, IKE-фрагментация
# ОБЯЗАТЕЛЬНА (nft на хосте дропает IP-фрагменты).
# Гейт на непустой $IP: `id = ` без значения — синтаксическая ошибка, из-за
# которой swanctl --load-all не поднимет ОБА конна (и l2tp тоже).
if [ ! -f "$CONF/swanctl.conf" ] && [ -z "$IP" ]; then
    log "swanctl.conf SKIPPED: env IP is empty — fill IP in .env and restart"
fi
if [ ! -f "$CONF/swanctl.conf" ] && [ -n "$IP" ]; then
    log "create swanctl.conf"
    cat > "$CONF/swanctl.conf" <<EOF
connections {
    l2tp {
        version = 1
        local_addrs = %any
        # Хвост с modp1024 (DH group 2) — ради нативных клиентов: Windows и
        # macOS/iOS в IKEv1 для L2TP предлагают именно его, а strongSwan по
        # умолчанию его больше не предлагает. Порядок = предпочтение сервера,
        # поэтому клиент, умеющий modp2048, получит modp2048.
        proposals = aes256-sha256-modp2048,aes256-sha1-modp2048,aes128-sha1-modp2048,aes256-sha256-modp1024,aes256-sha1-modp1024,aes128-sha1-modp1024
        rekey_time = 8h
        local {
            auth = psk
        }
        remote {
            auth = psk
        }
        children {
            l2tp {
                local_ts = dynamic[udp/1701]
                remote_ts = dynamic
                mode = transport
                esp_proposals = aes256gcm16,aes128gcm16,aes256-sha256,aes256-sha1,aes128-sha1
                rekey_time = 1h
            }
        }
    }
    ikev2 {
        version = 2
        # AEAD (aes256gcm16/chacha20poly1305 + ecp384/ecp256/curve25519) в НАЧАЛЕ
        # — сервер предпочтёт их с современными нативными клиентами (iOS/macOS
        # шлют AES-GCM). Legacy-хвост оставлен как fallback: Windows с CBC-only
        # согласует aes256-sha256-modp2048. Аддитивно — ничего не ломается.
        proposals = aes256gcm16-prfsha384-ecp384,aes256gcm16-prfsha256-ecp256,aes256gcm16-prfsha256-curve25519,chacha20poly1305-prfsha256-curve25519,aes256-sha256-ecp256,aes256-sha256-modp2048,aes256-sha1-modp2048,aes128-sha256-modp2048,default
        fragmentation = yes
        dpd_delay = 30s
        pools = ikev2-pool
        # rekey инициируют клиенты: серверный rekey ломает нативный
        # Windows-клиент (он не отвечает и сессия рвётся).
        rekey_time = 0s
        local {
            auth = pubkey
            certs = server.crt
            id = $IP # managed-server-id
        }
        remote {
            auth = eap-mschapv2
            eap_id = %any
        }
        children {
            ikev2 {
                local_ts = 0.0.0.0/0
                esp_proposals = aes256gcm16-ecp384,aes256gcm16-ecp256,aes256gcm16,chacha20poly1305,aes256-sha256,aes256-sha1,aes128-sha256,default
                dpd_action = clear
                updown = /etc/ipsec-updown.sh
                rekey_time = 0s
            }
        }
    }
}
pools {
    ikev2-pool {
        addrs = $IKEV2_SUBNET
        dns = $DNS
    }
}
include /config/ipsec/secrets.conf
EOF
fi
# Миграции существующего swanctl.conf вынесены в отдельный скрипт: тот же
# набор правок обязан применяться и когда бот восстанавливает swanctl.conf из
# бэкапа (importIpsecPki), а контейнер при этом не пересоздаётся.
sh /ipsec_migrate.sh "$CONF/swanctl.conf"

rm -f /etc/swanctl/swanctl.conf
ln -s /run/swanctl-active.conf /etc/swanctl/swanctl.conf

# ─── charon: порты IKE/NAT-T (переписываем всегда) ───────────────────────
# Нативные клиенты снаружи умеют только 500/4500 — при нестандартных портах
# пользователь сам решает это DNAT'ом в nft (500/4500 → кастомные) либо
# клиентом strongSwan (умеет произвольный порт).
mkdir -p /etc/strongswan.d
cat > /etc/strongswan.d/vpnbot-ports.conf <<EOF
charon {
    port = $IKE_PORT
    port_nat_t = $NATT_PORT
}
EOF

# ─── charon logging → /logs/ipsec.log (переписываем всегда) ──────────────
cat > /etc/strongswan.d/vpnbot-logging.conf <<EOF
charon {
    filelog {
        vpnbot {
            path = $LOG
            time_format = %Y-%m-%d %H:%M:%S
            ike_name = yes
            default = 1
        }
    }
    syslog {
        daemon {
            default = -1
        }
    }
}
EOF

# ─── xl2tpd + pppd (переписываем всегда) ─────────────────────────────────
mkdir -p /etc/xl2tpd /etc/ppp
cat > /etc/xl2tpd/xl2tpd.conf <<EOF
[global]
port = 1701
ipsec saref = no

[lns default]
ip range = $L2TP_BASE.100-$L2TP_BASE.199
local ip = $L2TP_BASE.1
require chap = yes
refuse pap = yes
require authentication = yes
name = vpnbot-l2tp
pppoptfile = /etc/ppp/options.xl2tpd
length bit = yes
EOF

# mtu/mru 1280: IPsec(NAT-T)+L2TP+PPP съедают ~120 байт заголовков; c
# дефолтными 1500 крупные пакеты фрагментируются, а фрагменты nft хоста
# дропает. Дополнительно клампим MSS (iptables ниже).
cat > /etc/ppp/options.xl2tpd <<EOF
ms-dns $DNS
noccp
auth
mtu 1280
mru 1280
lcp-echo-failure 4
lcp-echo-interval 30
connect-delay 5000
require-mschap-v2
EOF

# chap-secrets живёт на bind mount (бот добавляет/блокирует юзеров); pppd
# перечитывает файл на каждом коннекте — reload не нужен.
[ -f "$CONF/chap-secrets" ] || { : > "$CONF/chap-secrets"; chmod 600 "$CONF/chap-secrets"; }
chown 0:0 "$CONF/chap-secrets"
chmod 0600 "$CONF/chap-secrets"
rm -f /etc/ppp/chap-secrets
ln -s "$CONF/chap-secrets" /etc/ppp/chap-secrets

# ─── ppp ip-up/ip-down: журнал подключений + карта живых сессий ──────────
# pppd вызывает их автоматически (env: PEERNAME, IPREMOTE, BYTES_*;
# PPPD_PID сохраняет pid pppd даже после завершения родителя ip-down).
cat > /etc/ppp/ip-up <<'HOOKEOF'
#!/bin/sh
LOG=/logs/ipsec-connections.log
SESS=/var/run/l2tp-sessions
PID=${PPPD_PID:-$PPID}
TS=$(date '+%Y-%m-%d %H:%M:%S')
mkdir -p "$SESS"
printf '%s UP   %-20s l2tp %s if=%s\n' \
    "$TS" "${PEERNAME:-unknown}" "${IPREMOTE:-$5}" "$1" >> "$LOG"
umask 077
printf '%s %s %s\n' "${IPREMOTE:-$5}" "$PID" "${PEERNAME:-unknown}" > "$SESS/${PEERNAME:-unknown}.$PID"
exit 0
HOOKEOF
cat > /etc/ppp/ip-down <<'HOOKEOF'
#!/bin/sh
LOG=/logs/ipsec-connections.log
SESS=/var/run/l2tp-sessions
PID=${PPPD_PID:-$PPID}
TS=$(date '+%Y-%m-%d %H:%M:%S')
printf '%s DOWN %-20s l2tp %s rx=%s tx=%s\n' \
    "$TS" "${PEERNAME:-unknown}" "${IPREMOTE:-$5}" \
    "${BYTES_RCVD:-0}" "${BYTES_SENT:-0}" >> "$LOG"
rm -f "$SESS/${PEERNAME:-unknown}.$PID"
# Compatibility with sessions established before these hooks were upgraded.
OLD="$SESS/${PEERNAME:-unknown}"
if [ -f "$OLD" ] && [ "$(awk '{print $2}' "$OLD")" = "$PID" ]; then rm -f "$OLD"; fi
exit 0
HOOKEOF
chmod +x /etc/ppp/ip-up /etc/ppp/ip-down

# ─── updown-хук charon: журнал подключений IKEv2 ─────────────────────────
# У IKEv2 нет ppp, поэтому события берём из плагина updown (он загружен по
# умолчанию). env-переменные — src/libcharon/plugins/updown/updown_listener.c:
#   PLUTO_VERB        up-client|down-client (+ -v6 для IPv6)
#   PLUTO_XAUTH_ID    EAP-identity, выставляется при COND_EAP_AUTHENTICATED —
#                     это и есть логин, независимо от того, совпал ли он с IKE-id
#   PLUTO_PEER        реальный адрес клиента
#   PLUTO_PEER_CLIENT виртуальный IP клиента с маской
# Формат строки СОВПАДАЕТ с ppp-хуками и openvpn: бот разбирает их одним
# регекспом (ipsecLastSeen/ovpnLogTail).
cat > /etc/ipsec-updown.sh <<'HOOKEOF'
#!/bin/sh
LOG=/logs/ipsec-connections.log
TS=$(date '+%Y-%m-%d %H:%M:%S')
CN=${PLUTO_XAUTH_ID:-${PLUTO_PEER_ID:-unknown}}
VIP=${PLUTO_PEER_CLIENT%%/*}
case "$PLUTO_VERB" in
    up-*)
        printf '%s UP   %-20s %s %s from %s\n' \
            "$TS" "$CN" "${PLUTO_CONNECTION:-ikev2}" "$VIP" "$PLUTO_PEER" >> "$LOG"
        ;;
    down-*)
        printf '%s DOWN %-20s %s %s from %s\n' \
            "$TS" "$CN" "${PLUTO_CONNECTION:-ikev2}" "$VIP" "$PLUTO_PEER" >> "$LOG"
        ;;
esac
exit 0
HOOKEOF
chmod +x /etc/ipsec-updown.sh

# Адреса PPP задаёт пул xl2tpd: ipcp-accept-* позволяли клиенту согласовать
# адрес служебного контейнера. Пакеты с посторонним source тоже отбрасываем.
# REJECT нужны дополнительные модули ядра (их нет на части хостов), DROP
# изолирует клиентов так же, только без ответа об отказе. Если не встало ни то,
# ни другое — служба не запускается.
ipsec_guard() {
    iptables "$@" && return 0
    reject=0; n=$#; i=0
    for arg in "$@"; do
        [ "$i" -eq 0 ] && set --
        i=$((i + 1))
        if [ "$i" -eq "$n" ] && [ "$arg" = REJECT ]; then reject=1; set -- "$@" DROP; else set -- "$@" "$arg"; fi
    done
    if [ "$reject" = 1 ] && iptables "$@"; then
        log 'WARN: REJECT is unavailable; IPsec clients are isolated with DROP'
        return 0
    fi
    log 'FATAL: IPsec client firewall was not installed'; exit 1
}
ipsec_guard -A FORWARD -i ppp+ ! -s "$L2TP_SUBNET" -j DROP
ipsec_guard -A INPUT -i ppp+ -j REJECT
# L2TP принимаем только внутри IPsec, в том числе из соседних контейнеров.
ipsec_guard -A INPUT -p udp --dport 1701 -m policy --dir in --pol ipsec -j ACCEPT
ipsec_guard -A INPUT -p udp --dport 1701 -j DROP

# Клиентам L2TP/IKEv2 нужен только DNS внутри сети сборки. Без этих правил
# MASQUERADE давал им доступ к SSH, Docker API и панели соседних контейнеров.
# INPUT отдельно закрывает службы самого IPsec-контейнера (включая SSH).
for CLIENT_SUBNET in "$L2TP_SUBNET" "$IKEV2_SUBNET"; do
    ipsec_guard -A INPUT -s "$CLIENT_SUBNET" -j REJECT
    ipsec_guard -A FORWARD -s "$CLIENT_SUBNET" -d "$DNS" -p udp --dport 53 -j ACCEPT
    ipsec_guard -A FORWARD -s "$CLIENT_SUBNET" -d "$DNS" -p tcp --dport 53 -j ACCEPT
    ipsec_guard -A FORWARD -s "$CLIENT_SUBNET" -d 10.10.0.0/16 -j REJECT
    # Устройства клиентов не видят друг друга, как в WireGuard и OpenVPN по умолчанию.
    ipsec_guard -A FORWARD -s "$CLIENT_SUBNET" -d "$L2TP_SUBNET" -j REJECT
    ipsec_guard -A FORWARD -s "$CLIENT_SUBNET" -d "$IKEV2_SUBNET" -j REJECT
done

# ─── NAT + MSS clamp ─────────────────────────────────────────────────────
iptables -t nat -A POSTROUTING -s "$L2TP_SUBNET"  -o "$INTERFACE" -j MASQUERADE 2>/dev/null || true
iptables -t nat -A POSTROUTING -s "$IKEV2_SUBNET" -o "$INTERFACE" -j MASQUERADE 2>/dev/null || true
iptables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true

# ─── Запуск демонов ──────────────────────────────────────────────────────
# Отдельный скрипт, чтобы бот мог рестартовать демоны без пересоздания
# контейнера: ssh ipsec 'pkill -9 charon; pkill -9 xl2tpd; sh /etc/run_ipsec_daemons.sh'
CHARON=""
for c in /usr/lib/ipsec/charon /usr/lib/strongswan/charon /usr/libexec/ipsec/charon; do
    [ -x "$c" ] && CHARON="$c" && break
done
[ -n "$CHARON" ] || log "MISSING charon binary — strongswan package broken?"

cat > /etc/run_ipsec_daemons.sh <<EOF
#!/bin/sh
# Generated by start_ipsec.sh — (re)start charon + xl2tpd.
python3 /protocol_modules.py ipsec-filter "$CONF/swanctl.conf" /run/swanctl-active.conf || exit 1
rm -f /var/run/charon.vici /var/run/charon.pid /var/run/xl2tpd.pid
[ -n "$CHARON" ] && "$CHARON" >/dev/null 2>&1 &
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    [ -S /var/run/charon.vici ] && break
    sleep 0.3
done
if [ -S /var/run/charon.vici ]; then
    swanctl --load-all --noprompt >> "$LOG" 2>&1 || exit 1
else
    echo "[run_ipsec \$(date +%H:%M:%S)] charon.vici did not appear — charon failed to start" >> "$LOG"
    exit 1
fi
if [ "\${IPSEC_L2TP_ENABLED:-1}" = 1 ]; then
    xl2tpd -D >>/logs/l2tp.log 2>&1 &
fi
EOF
chmod +x /etc/run_ipsec_daemons.sh

sh /etc/run_ipsec_daemons.sh

# Остановка контейнера (обновление, перезагрузка сервера). Без этого клиентам
# не уходило сообщение о закрытии, и телефон держал мёртвый туннель.
trap 'pkill -x xl2tpd; sleep 0.3; pkill -x charon; while pgrep -x charon >/dev/null; do sleep 0.2; done; exit 0' TERM
tail -f /dev/null &
wait $!
