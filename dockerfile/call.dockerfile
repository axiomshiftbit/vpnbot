ARG image=alpine:3.25
# whitelist-bypass (MIT): туннель через участие в звонке VK, Телемоста или WB
# Stream. На сервере нужны только creator'ы; joiner работает у пользователя.
# Upstream-бот качает готовый архив выпуска без проверки суммы — здесь
# исходники закреплены коммитом и SHA-256 (go-sources.sha256) и собираются.
# Только три платформы, у которых файл cookies лишь читается: DION, Bitrix и
# Blink перезаписывают его на ходу, а каталог cookies монтируется только для чтения.
ARG CALL_VERSION=v0.5.3
ARG PROTOCOL_GO_VERSION=1.27.5
FROM golang:${PROTOCOL_GO_VERSION}-alpine AS core
ARG CALL_VERSION
ENV GOWORK=off
RUN apk add --no-cache ca-certificates curl git
COPY dockerfile/go-*.sh dockerfile/download-file.sh dockerfile/go-sources.sha256 /build-tools/
# http2legacy: headless-client — копия x/net/http2; на Go 1.27 без тега
# собирается её обёрточный вариант, который падает с nil http.Transport на
# первом же запросе. Автор собирает на Go 1.26 — это тот же классический код.
RUN sh /build-tools/go-source.sh kulikov0/whitelist-bypass "$CALL_VERSION" /source \
    && cd /source && sh /build-tools/go-security.sh \
    && for platform in vk telemost wbstream; do \
         CGO_ENABLED=0 sh /build-tools/go-retry.sh go build -tags http2legacy -trimpath -ldflags "-s -w" \
           -o "/out/headless-$platform-creator" "./headless/$platform" || exit 1; \
       done

FROM $image
RUN apk upgrade --no-cache \
    && apk add --no-cache ca-certificates jq iptables setpriv
COPY --from=core /out/ /usr/local/bin/
COPY --from=core /source/LICENSE /usr/share/licenses/whitelist-bypass/LICENSE
