ARG image=alpine:3.25
FROM $image AS xl2tpd_apk
ARG XL2TPD_VERSION=1.3.21
COPY dockerfile/download-file.sh dockerfile/build-backport.sh dockerfile/xl2tpd-short-packet.patch /build-tools/
RUN --mount=type=tmpfs,target=/home/build sh /build-tools/build-backport.sh xl2tpd "$XL2TPD_VERSION"

FROM $image

# Инвалидация кеша apk-слоя: передайте новое значение, чтобы пересборка
# обновила пакеты стабильной ветки: xl2tpd/openssl без --no-cache.
#   docker compose build --build-arg APK_REFRESH=$(date +%F) ipsec
# Дефолт статичный — обычный build переиспользует кеш.
ARG APK_REFRESH=2026-10-05
ARG STRONGSWAN_VERSION=6.2.0
# Архив проверен по PGP-подписи upstream (DF42C170B34DBA77).
ARG STRONGSWAN_SHA256=d67e527b9d5c4293e5f018e58736e2617f51a2c1761665ca1b6ff34cf3a0421c
COPY dockerfile/download-file.sh /build-tools/download-file.sh
COPY scripts/ipsec_credentials.py /ipsec_credentials.py

# strongSwan собираем из проверенного upstream с нужными опциями (в Alpine 3.24
# был 6.0.7 без исправлений безопасности 6.1.0); IKEv1 с 6.1 нужно включать явно для L2TP.
# procps-ng сохраняет pgrep -x по имени charon при запуске по полному пути:
# BusyBox стабильной Alpine иначе даёт ложный отказ проверки backup/restore.
RUN --mount=type=bind,from=xl2tpd_apk,source=/out,target=/backport \
    set -eux; cp /backport/*.pub /etc/apk/keys/; \
    echo "apk refresh token: $APK_REFRESH"; \
    apk upgrade --no-cache --available; \
    apk add --no-cache \
        openssh \
        bash \
        python3 \
        procps-ng \
        /backport/*.apk \
        ppp \
        iptables \
        iproute2 \
        openssl \
        netcat-openbsd \
        libcurl; \
    for key in /backport/*.pub; do rm "/etc/apk/keys/${key##*/}"; done; \
    apk add --no-cache --virtual .build-deps \
        build-base linux-headers openssl-dev curl-dev curl bzip2; \
    sh /build-tools/download-file.sh "https://download.strongswan.org/strongswan-${STRONGSWAN_VERSION}.tar.bz2" /tmp/strongswan.tar.bz2; \
    echo "${STRONGSWAN_SHA256}  /tmp/strongswan.tar.bz2" | sha256sum -c -; \
    mkdir /tmp/strongswan; \
    tar -xjf /tmp/strongswan.tar.bz2 -C /tmp/strongswan --strip-components=1; \
    cd /tmp/strongswan; \
    ./configure --prefix=/usr --sysconfdir=/etc --libexecdir=/usr/lib \
        --with-ipsecdir=/usr/lib/strongswan \
        --enable-ikev1 --enable-eap-identity --enable-eap-mschapv2 \
        --enable-curl --enable-counters; \
    make -j2; \
    make install; \
    cd /; \
    # Стоковый пример не нужен, start_ipsec.sh создаёт файл перед запуском.
    rm -f /etc/xl2tpd/xl2tpd.conf; \
    rm -rf /usr/share/man /tmp/strongswan /tmp/strongswan.tar.bz2; \
    apk del --no-cache .build-deps; \
    mkdir -p /root/.ssh /etc/swanctl /config/ipsec; \
    # Санити-гейт: без vici-демона `swanctl --version` падает (exit 2), поэтому
    # проверяем НАЛИЧИЕ критичных бинарей — сборка честно валится, если alpine
    # перестанет класть charon/pki/swanctl/xl2tpd по ожидаемым путям.
    command -v swanctl; \
    command -v xl2tpd; \
    command -v pki; \
    { ls /usr/lib/ipsec/charon || ls /usr/lib/strongswan/charon || ls /usr/libexec/ipsec/charon; }; \
    openssl version

# pppd 2.5.5 исправляет MPPE, проверку кадров RADIUS и запуск ip-up/ip-down.
# У выпуска пока нет готового tarball с configure: закрепляем архив тега
# и генерируем configure из проверенных исходников штатным autoreconf.
ARG PPP_VERSION=2.5.5
ARG PPP_SHA256=c75b2ee2cbc6f16407e2a908f5ae5802a2f8717d19a8faf0262d1bfa3cc4ba27
RUN set -eux; \
    apk del --no-cache ppp; \
    apk add --no-cache --virtual .ppp-build-deps \
        build-base linux-headers openssl-dev libpcap-dev curl autoconf automake libtool pkgconf; \
    sh /build-tools/download-file.sh "https://codeload.github.com/ppp-project/ppp/tar.gz/refs/tags/v${PPP_VERSION}" /tmp/ppp.tar.gz; \
    echo "${PPP_SHA256}  /tmp/ppp.tar.gz" | sha256sum -c -; \
    mkdir /tmp/ppp; \
    tar -xzf /tmp/ppp.tar.gz -C /tmp/ppp --strip-components=1; \
    cd /tmp/ppp; \
    autoreconf -fi; \
    ./configure --prefix=/usr --sysconfdir=/etc --disable-eaptls --disable-peap; \
    make -j2; \
    make install-strip; \
    cd /; \
    rm -rf /usr/share/man /tmp/ppp /tmp/ppp.tar.gz /build-tools/download-file.sh; \
    apk del --no-cache .ppp-build-deps; \
    pppd --version; \
    test -f /usr/lib/pppd/${PPP_VERSION}/pppol2tp.so
