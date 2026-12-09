#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
COMPOSE_FILE="${SCRIPT_DIR}/docker-compose.yml"

RUNTIME_CFG_DIR="${SCRIPT_DIR}/.runtime-config"

cleanup() {
  echo ""
  echo "[e2e] Limpando contêineres e volumes do laboratório..."
  docker compose -f "${COMPOSE_FILE}" down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "${RUNTIME_CFG_DIR}"
}
trap cleanup EXIT

if [[ ! -f "${PROJECT_ROOT}/samples/saker-prod-sample.jsonl" ]]; then
  echo "[e2e] Gerando amostra base em samples/saker-prod-sample.jsonl..."
  mkdir -p "${PROJECT_ROOT}/samples"
  cargo run --release --manifest-path "${PROJECT_ROOT}/Cargo.toml" -- gen --count 50000 --seed 42 --output "${PROJECT_ROOT}/samples/saker-prod-sample.jsonl"
fi

echo "[e2e] Preparando política inicial em ${RUNTIME_CFG_DIR}/siftlog.toml..."
mkdir -p "${RUNTIME_CFG_DIR}"
cat > "${RUNTIME_CFG_DIR}/siftlog.toml" <<'EOF'
[services.policy-passthrough]
low_signal_mode = "passthrough"
drop_attributes = ["docker_labels"]

[services.policy-drop]
low_signal_mode = "drop"
high_signal_min = "warn"
EOF

echo "[e2e] Limpando ambiente anterior..."
docker compose -f "${COMPOSE_FILE}" down -v --remove-orphans >/dev/null 2>&1 || true

echo "[e2e] Construindo imagens e subindo laboratório hardened..."
docker compose -f "${COMPOSE_FILE}" up -d --build --wait

echo "[e2e] Executando suíte ostensiva E2E..."
python3 "${SCRIPT_DIR}/suite.py"
