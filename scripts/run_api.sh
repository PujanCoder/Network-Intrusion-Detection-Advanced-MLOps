#!/usr/bin/env bash
# Start the NDR API (REST + WebSocket + built dashboard) with uvicorn.
set -euo pipefail
cd "$(dirname "$0")/.."

if [ -f .env ]; then
  set -a
  # shellcheck disable=SC1091
  . ./.env
  set +a
fi

export PYTHONPATH="$PWD:${PYTHONPATH:-}"

HOST="${NDR_HOST:-0.0.0.0}"
PORT="${NDR_PORT:-8000}"

if [ ! -f frontend/dist/index.html ]; then
  echo "frontend/dist missing - building dashboard"
  (cd frontend && if [ -f package-lock.json ]; then npm ci --silent; else npm install --silent; fi && npm run build)
fi

exec uvicorn src.serving.app:app --host "$HOST" --port "$PORT" "$@"
