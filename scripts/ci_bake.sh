#!/usr/bin/env bash
# BuildKit пишет только в локальный архив. Публикация и проверка идут отдельными шагами.
set -euo pipefail
extra=()
if [[ "$GITHUB_EVENT_NAME" == schedule || "$GITHUB_EVENT_NAME" == workflow_dispatch ]]; then
    extra+=(--no-cache)
fi
# IMAGE задаёт базовый образ в Compose. Имя пакета передаём отдельно.
tag="ghcr.io/${GITHUB_REPOSITORY}-${CANDIDATE_IMAGE}:candidate-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"
# Bake не разрешает экспорт за пределы рабочей директории по умолчанию.
# Создаём архив внутри неё и передаём готовый файл следующему шагу.
stage=$(mktemp -d "$PWD/.ci-bake.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
docker buildx bake --file docker-compose.yml --pull --provenance=false --sbom=false \
    "${extra[@]}" --set '*.platform=linux/amd64' --set "*.tags=$tag" \
    --set "*.output=type=oci,dest=$stage/image.tar" \
    --set "*.labels.org.opencontainers.image.source=$GITHUB_SERVER_URL/$GITHUB_REPOSITORY" \
    --set "*.labels.org.opencontainers.image.revision=$GITHUB_SHA" \
    --metadata-file "$stage/bake.json" "$SERVICE"
mv -- "$stage/image.tar" "$RUNNER_TEMP/image.tar"
# В outputs нужен единственный digest. Подробности сборки остаются на runner.
python3 - "$stage/bake.json" <<'PY'
import json, os, re, sys
from pathlib import Path
service = os.environ['SERVICE']
key = 'containerimage.digest'
digest = json.loads(Path(sys.argv[1]).read_bytes())[service][key]
if not re.fullmatch('sha256:[0-9a-f]{64}',digest):
    raise ValueError('invalid build digest')
with open(os.environ['GITHUB_OUTPUT'],'a') as output:
    print('metadata='+json.dumps({service:{key:digest}},separators=(',',':')),file=output)
PY
