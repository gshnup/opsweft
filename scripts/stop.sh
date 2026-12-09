#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

echo "=== Stopping OpsWeft Compose Stack (Preserving Volumes) ==="
if [[ -f .env ]]; then
  docker compose --env-file .env -f infra/docker-compose.yml down
else
  docker compose --env-file .env.example -f infra/docker-compose.yml down
fi
echo "[OK] Containers stopped and persistent named volumes preserved (never used 'down -v')."
docker volume ls --format "{{.Name}}" | grep -E "infra_|incident_data|prometheus_data|loki_data|grafana_data" || true
