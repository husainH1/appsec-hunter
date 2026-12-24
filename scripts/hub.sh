#!/usr/bin/env bash
set -euo pipefail

# One-command unified terminal launcher for AppSec Hunter (Linux / macOS).
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${ROOT_DIR}/bin/appsec-hunter"
DEFAULT_PROJECT="${APPSEC_HUNTER_PROJECT:-${ROOT_DIR}/examples/sample-android-app}"
PORT="${APPSEC_HUNTER_PORT:-8080}"

ensure_built() {
  if [[ ! -x "$BIN" ]]; then
    echo "==> Building AppSec Hunter..."
    (cd "$ROOT_DIR" && bash ./scripts/install.sh)
  fi
}

run_action() {
  local action="$1"
  local target="${2:-$DEFAULT_PROJECT}"
  case "$action" in
    1|doctor)
      ensure_built
      "$BIN" doctor
      bash "${ROOT_DIR}/scripts/doctor.sh"
      ;;
    2|scan)
      ensure_built
      "$BIN" scan "$target"
      ;;
    3|gui|serve)
      ensure_built
      echo "==> Opening Web GUI on http://127.0.0.1:${PORT} (target: ${target})"
      "$BIN" serve --project "$target" --port "$PORT"
      ;;
    4|export)
      ensure_built
      mkdir -p "${ROOT_DIR}/reports"
      "$BIN" scan "$target" --format json --out "${ROOT_DIR}/reports/report.json"
      "$BIN" scan "$target" --format markdown --out "${ROOT_DIR}/reports/report.md"
      "$BIN" scan "$target" --format sarif --out "${ROOT_DIR}/reports/report.sarif"
      "$BIN" scan "$target" --format html --out "${ROOT_DIR}/reports/report.html"
      echo "[OK] Reports saved under ${ROOT_DIR}/reports/"
      ;;
    5|adapters)
      ensure_built
      "$BIN" adapters
      ;;
    6|mcp)
      ensure_built
      "$BIN" mcp serve --project "$target"
      ;;
    7|docker)
      (cd "$ROOT_DIR" && docker build -t appsec-hunter:local . && docker run --rm appsec-hunter:local scan /app/examples/sample-android-app --no-color)
      ;;
    8|mobile-lab|lab)
      (cd "$ROOT_DIR" && docker compose --profile mobile-lab build mobile-lab && docker compose --profile mobile-lab run --rm mobile-lab)
      ;;
    0|q|exit)
      echo "Bye!"
      exit 0
      ;;
    *)
      echo "Unknown action: $action"
      exit 1
      ;;
  esac
}

if [[ $# -gt 0 ]]; then
  run_action "$1" "${2:-$DEFAULT_PROJECT}"
  exit 0
fi

while true; do
  echo
  echo "=============================================="
  echo "  AppSec Hunter — Unified Defensive Hub"
  echo "  Target: ${DEFAULT_PROJECT}"
  echo "=============================================="
  echo "  1) Environment Doctor (check tools & adapters)"
  echo "  2) Run Unified CLI Scan"
  echo "  3) Launch Local Web GUI (http://127.0.0.1:${PORT})"
  echo "  4) Export All Reports (JSON / MD / SARIF / HTML)"
  echo "  5) List Defensive Tool Adapters"
  echo "  6) Start Read-Only MCP Server (stdio)"
  echo "  7) Build & Smoke-Test Docker Image"
  echo "  8) Build & Launch Optional Mobile Lab (Docker)"
  echo "  0) Exit"
  echo "=============================================="
  read -r -p "Select option [0-8]: " choice
  run_action "$choice" "$DEFAULT_PROJECT"
done
