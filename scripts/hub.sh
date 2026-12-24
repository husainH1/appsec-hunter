#!/usr/bin/env bash
set -euo pipefail

# One-command unified terminal launcher for AppSec Hunter (Linux / macOS).
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${ROOT_DIR}/bin/appsec-hunter"
DEFAULT_PROJECT="${APPSEC_HUNTER_PROJECT:-${ROOT_DIR}/examples/sample-android-app}"
PORT="${APPSEC_HUNTER_PORT:-8080}"

if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
  C_RESET='\033[0m'
  C_BOLD='\033[1m'
  C_EMERALD='\033[38;5;49m'
  C_CYAN='\033[38;5;44m'
  C_DIM='\033[38;5;245m'
else
  C_RESET='' C_BOLD='' C_EMERALD='' C_CYAN='' C_DIM=''
fi

ensure_built() {
  if [[ ! -x "$BIN" ]]; then
    echo -e "${C_CYAN}==> Building AppSec Hunter...${C_RESET}"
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
      echo -e "${C_EMERALD}==> Opening Web GUI on http://127.0.0.1:${PORT} ${C_DIM}(target: ${target})${C_RESET}"
      "$BIN" serve --project "$target" --port "$PORT"
      ;;
    4|export)
      ensure_built
      mkdir -p "${ROOT_DIR}/reports"
      "$BIN" scan "$target" --format json --out "${ROOT_DIR}/reports/report.json"
      "$BIN" scan "$target" --format markdown --out "${ROOT_DIR}/reports/report.md"
      "$BIN" scan "$target" --format sarif --out "${ROOT_DIR}/reports/report.sarif"
      "$BIN" scan "$target" --format html --out "${ROOT_DIR}/reports/report.html"
      echo -e "${C_EMERALD}[OK] Reports saved under ${ROOT_DIR}/reports/${C_RESET}"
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
      echo -e "${C_DIM}Bye!${C_RESET}"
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
  echo -e "${C_CYAN}╭──────────────────────────────────────────────────────────╮${C_RESET}"
  echo -e "${C_CYAN}│${C_RESET}  ${C_BOLD}${C_EMERALD}APPSEC HUNTER v0.5.0${C_RESET} ${C_DIM}• Android & iOS Security Hub${C_RESET}        ${C_CYAN}│${C_RESET}"
  echo -e "${C_CYAN}├──────────────────────────────────────────────────────────┤${C_RESET}"
  printf "${C_CYAN}│${C_RESET}  Target: %-48.48s${C_CYAN}│${C_RESET}\n" "$DEFAULT_PROJECT"
  echo -e "${C_CYAN}├──────────────────────────────────────────────────────────┤${C_RESET}"
  echo -e "${C_CYAN}│${C_RESET}  ${C_EMERALD}1)${C_RESET} Environment Doctor   ${C_DIM}(core + adapters + mobile-lab)${C_RESET}   ${C_CYAN}│${C_RESET}"
  echo -e "${C_CYAN}│${C_RESET}  ${C_EMERALD}2)${C_RESET} Run Unified CLI Scan ${C_DIM}(Android + iOS + MASVS v2.1)${C_RESET}   ${C_CYAN}│${C_RESET}"
  echo -e "${C_CYAN}│${C_RESET}  ${C_EMERALD}3)${C_RESET} Launch Web GUI       ${C_DIM}(http://127.0.0.1:${PORT})${C_RESET}           ${C_CYAN}│${C_RESET}"
  echo -e "${C_CYAN}│${C_RESET}  ${C_EMERALD}4)${C_RESET} Export All Reports   ${C_DIM}(JSON / MD / SARIF / HTML)${C_RESET}       ${C_CYAN}│${C_RESET}"
  echo -e "${C_CYAN}│${C_RESET}  ${C_EMERALD}5)${C_RESET} List Static Adapters ${C_DIM}(Semgrep, Gitleaks, Trivy...)${C_RESET}    ${C_CYAN}│${C_RESET}"
  echo -e "${C_CYAN}│${C_RESET}  ${C_EMERALD}6)${C_RESET} Read-Only MCP Server ${C_DIM}(stdio JSON-RPC 2.0)${C_RESET}             ${C_CYAN}│${C_RESET}"
  echo -e "${C_CYAN}│${C_RESET}  ${C_EMERALD}7)${C_RESET} Core Docker Smoke    ${C_DIM}(non-root Alpine image)${C_RESET}          ${C_CYAN}│${C_RESET}"
  echo -e "${C_CYAN}│${C_RESET}  ${C_CYAN}8)${C_RESET} Mobile Lab Container ${C_DIM}(Frida, Objection, Apktool...)${C_RESET}   ${C_CYAN}│${C_RESET}"
  echo -e "${C_CYAN}│${C_RESET}  ${C_DIM}0)${C_RESET} Exit                                                    ${C_CYAN}│${C_RESET}"
  echo -e "${C_CYAN}╰──────────────────────────────────────────────────────────╯${C_RESET}"
  read -r -p "Select option [0-8]: " choice
  run_action "$choice" "$DEFAULT_PROJECT"
done
