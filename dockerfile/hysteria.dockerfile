ARG image=alpine:3.25
ARG HYSTERIA_VERSION=v2.14.1
ARG PROTOCOL_GO_VERSION=1.27.5
FROM golang:${PROTOCOL_GO_VERSION}-alpine AS core
ARG HYSTERIA_VERSION
ENV GOWORK=off
RUN apk add --no-cache ca-certificates curl git
COPY dockerfile/go-*.sh dockerfile/download-file.sh dockerfile/go-sources.sha256 dockerfile/hysteria-shutdown.patch /build-tools/
RUN sh /build-tools/go-source.sh apernet/hysteria "app/$HYSTERIA_VERSION" /source \
    && cd /source && git apply --check /build-tools/hysteria-shutdown.patch \
    && git apply /build-tools/hysteria-shutdown.patch \
    && cd /source/core && sh /build-tools/go-retry.sh go test ./internal/integration_tests -run TestServerCloseNotifiesClients -count=1 \
    && cd /source/app && sh /build-tools/go-security.sh \
    && CGO_ENABLED=0 sh /build-tools/go-retry.sh go build -trimpath \
       -ldflags "-s -w -X github.com/apernet/hysteria/app/v2/cmd.appVersion=$HYSTERIA_VERSION -X github.com/apernet/hysteria/app/v2/cmd.appType=release" -o /hysteria .

# Готовый образ уже содержит другое ядро в нижнем слое.
FROM $image
COPY --from=core /source/LICENSE* /usr/share/licenses/hysteria/
COPY --from=core /hysteria /usr/local/bin/hysteria
RUN apk upgrade --no-cache \
    && apk add --no-cache bash ca-certificates iptables nftables openssh python3 py3-yaml tzdata \
    && mkdir -p /root/.ssh
COPY scripts/hysteria_service.py /hysteria_service.py
ENV ENV="/root/.ashrc"
ENTRYPOINT []
