#!/usr/bin/env bash
# Reports stay on the runner. Only a pass/fail status enters Actions artifacts.
set -euo pipefail
image=$1
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
if [ "$image" = --assets ]; then
    export IMAGE_NAME=assets
    python3 "$(dirname "$0")/ci_assets.py" "${2:-.}" "$work/assets.cdx.json"
fi
sh "$(dirname "$0")/../dockerfile/download-file.sh" https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz "$work/trivy.tar.gz"
echo "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6  $work/trivy.tar.gz" | sha256sum -c -
tar -xzf "$work/trivy.tar.gz" -C "$work" trivy
export TRIVY_CACHE_DIR="$work/cache"
retry=$(dirname "$0")/ci_retry.sh
sh "$retry" "$work/trivy" image --download-db-only --no-progress
# Trivy обязателен всегда: опись пакетов, секреты, свои уязвимости. По той же описи
# ищет Grype, и блокируют находки обоих. Пока база Trivy не старше 96 часов, отказ
# Grype — только предупреждение; если она старше, без свежей базы Grype допуска нет.
db=$(python3 "$(dirname "$0")/ci_scan_grype.py" trivy-db "$work/cache/db/metadata.json")
# Функция вызывается в условии, где set -e не действует: шаги связаны через &&.
add_grype() {
    sh "$(dirname "$0")/../dockerfile/download-file.sh" https://github.com/anchore/grype/releases/download/v0.124.0/grype_0.124.0_linux_amd64.tar.gz "$work/grype.tar.gz" \
        && echo "eac3d7bfde660dcf286c32da3e470e1dd957fe5fe31bf4b32967587b35fb28fe  $work/grype.tar.gz" | sha256sum -c - \
        && tar -xzf "$work/grype.tar.gz" -C "$work" grype \
        && python3 "$(dirname "$0")/ci_scan_grype.py" bom "$work/result.json" "$work/grype.cdx.json" || return 1
    # Распакованная база (4 ГБ) остаётся в ~/.cache/grype: на HomeBuild её не качают каждый раз заново.
    # Без обновления годится и сохранённая: возраст проверяет merge.
    export GRYPE_DB_AUTO_UPDATE=false GRYPE_CHECK_FOR_APP_UPDATE=false
    sh "$retry" "$work/grype" db update || echo 'База Grype не обновилась, берём сохранённую' >&2
    "$work/grype" -q "sbom:$work/grype.cdx.json" -o "json=$work/grype.json" -o "cyclonedx-json=$work/grype-seen.json" \
        && python3 "$(dirname "$0")/ci_scan_grype.py" merge "$work/result.json" "$work/grype.json" "$work/grype-seen.json"
}
with_grype() {
    if add_grype; then
        [ "$db" = fresh ] || echo '::warning::База Trivy старше 96 часов: решают её прежние данные и свежая база Grype'
    elif [ "$db" = fresh ]; then
        echo '::warning::Grype не сработал: решает только Trivy'
    else
        echo '::error::База Trivy старше 96 часов, а Grype не сработал: допуска нет'
        exit 1
    fi
}
# Находки не меняют код возврата Trivy (их разбирает проверка ниже), поэтому
# повтор касается только сбоя загрузки образа из реестра.
if [ "$image" = --assets ]; then
    sh "$retry" "$work/trivy" sbom --skip-db-update --no-progress --scanners vuln \
        --list-all-pkgs --format json --output "$work/result.json" "$work/assets.cdx.json"
    with_grype
    python3 "$(dirname "$0")/ci_scan_gate.py" "$work/result.json" "$work/assets.cdx.json"
else
    sh "$retry" "$work/trivy" image --skip-db-update --no-progress --scanners vuln,secret \
        --pkg-types os,library --list-all-pkgs --format json --output "$work/result.json" "$image"
    with_grype
    python3 "$(dirname "$0")/ci_scan_gate.py" "$work/result.json"
fi
