#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
COMPOSE_FILE="${SCRIPT_DIR}/docker-compose.yml"

cleanup() {
  echo ""
  echo "[e2e] Limpando contêineres e volumes do laboratório..."
  docker compose -f "${COMPOSE_FILE}" down -v --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT

if [[ ! -f "${PROJECT_ROOT}/samples/saker-prod-sample.jsonl" ]]; then
  echo "[e2e] Gerando amostra base em samples/saker-prod-sample.jsonl..."
  mkdir -p "${PROJECT_ROOT}/samples"
  cargo run --release --manifest-path "${PROJECT_ROOT}/Cargo.toml" -- gen --count 50000 --seed 42 --output "${PROJECT_ROOT}/samples/saker-prod-sample.jsonl"
fi

echo "[e2e] Limpando ambiente anterior..."
docker compose -f "${COMPOSE_FILE}" down -v --remove-orphans >/dev/null 2>&1 || true

echo "[e2e] Construindo imagens e subindo laboratório hardened..."
docker compose -f "${COMPOSE_FILE}" up -d --build --wait

echo "[e2e] Executando 18 cenários ostensivos..."
python3 "${SCRIPT_DIR}/suite.py"
