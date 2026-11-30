#!/usr/bin/env bash
# Train the models inside the sentinel image (same library versions as live).
set -euo pipefail
cd "$(dirname "$0")/.."
docker compose build sentinel >/dev/null
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$PWD/ml:/ml" sentinelx-sentinel python /ml/train.py
echo ">> restart the engine to load the new model: docker compose restart sentinel"
