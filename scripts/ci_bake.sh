#!/usr/bin/env bash
# BuildKit пишет только в локальный архив. Публикация и проверка идут отдельными шагами.
set -euo pipefail
extra=()
if [[ "$GITHUB_EVENT_NAME" == schedule || "$GITHUB_EVENT_NAME" == workflow_dispatch ]]; then
    extra+=(--no-cache)
fi
tag="ghcr.io/${GITHUB_REPOSITORY}-${IMAGE}:candidate-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"
docker buildx bake --file docker-compose.yml --pull --provenance=false --sbom=false \
    "${extra[@]}" --set '*.platform=linux/amd64' --set "*.tags=$tag" \
    --set "*.output=type=oci,dest=$RUNNER_TEMP/image.tar" \
    --set "*.labels.org.opencontainers.image.source=$GITHUB_SERVER_URL/$GITHUB_REPOSITORY" \
    --set "*.labels.org.opencontainers.image.revision=$GITHUB_SHA" \
    --metadata-file "$RUNNER_TEMP/bake.json" "$SERVICE"
# В outputs нужен единственный digest. Подробности сборки остаются на runner.
python3 - <<'PY'
import json, os, re
from pathlib import Path
service = os.environ['SERVICE']
key = 'containerimage.digest'
digest = json.loads((Path(os.environ['RUNNER_TEMP'])/'bake.json').read_bytes())[service][key]
if not re.fullmatch('sha256:[0-9a-f]{64}',digest):
    raise ValueError('invalid build digest')
with open(os.environ['GITHUB_OUTPUT'],'a') as output:
    print('metadata='+json.dumps({service:{key:digest}},separators=(',',':')),file=output)
PY
