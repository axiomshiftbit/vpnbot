ARG image=alpine:3.25
# vk-turn-proxy (GPL-3.0): клиент проходит через TURN-серверы звонков VK, они
# пересылают DTLS на этот UDP-порт, отсюда пакеты уходят в WireGuard.
# Выпуски проекта — готовые бинарники без контрольных сумм, поэтому исходники
# закреплены коммитом выпуска и SHA-256 архива (go-sources.sha256) и собираются здесь.
ARG TURN_VERSION=v1.8.3
ARG PROTOCOL_GO_VERSION=1.27.5
FROM golang:${PROTOCOL_GO_VERSION}-alpine AS core
ARG TURN_VERSION
ENV GOWORK=off
RUN apk add --no-cache ca-certificates curl git
COPY dockerfile/go-*.sh dockerfile/download-file.sh dockerfile/go-sources.sha256 /build-tools/
RUN sh /build-tools/go-source.sh cacggghp/vk-turn-proxy "$TURN_VERSION" /source \
    && cd /source && sh /build-tools/go-security.sh \
    && CGO_ENABLED=0 sh /build-tools/go-retry.sh go build -trimpath -ldflags "-s -w" -o /turn-server ./server

FROM $image
# iptables и setpriv — для правил исходящего трафика в start_turn.sh.
RUN apk upgrade --no-cache \
    && apk add --no-cache iptables setpriv
COPY --from=core /turn-server /usr/local/bin/turn-server
COPY --from=core /source/LICENSE /usr/share/licenses/vk-turn-proxy/LICENSE
