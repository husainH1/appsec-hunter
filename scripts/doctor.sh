#!/usr/bin/env bash
set -euo pipefail

echo "==> AppSec Hunter Doctor"
command -v go >/dev/null 2>&1 && echo "[OK] Go: $(go version)" || echo "[MISSING] Go 1.22+ required"
command -v bash >/dev/null 2>&1 && echo "[OK] Bash: $(bash --version | head -n1)" || echo "[MISSING] Bash"

for tool in semgrep gitleaks trivy osv-scanner; do
  if command -v "$tool" >/dev/null 2>&1; then
    echo "[OK] Optional adapter: $tool"
  else
    echo "[OPT] Adapter not installed: $tool (optional)"
  fi
done

for tool in adb aapt apksigner zipalign apktool jadx frida objection drozer fridadownloader; do
  if command -v "$tool" >/dev/null 2>&1; then
    echo "[OK] Optional mobile-lab tool: $tool"
  else
    echo "[OPT] Mobile-lab tool not installed locally: $tool (available via --profile mobile-lab)"
  fi
done

OLLAMA_URL="${OLLAMA_HOST:-http://127.0.0.1:11434}"
if command -v curl >/dev/null 2>&1 && curl -fsS --max-time 2 "${OLLAMA_URL}/api/tags" >/dev/null 2>&1; then
  echo "[OK] Local Ollama reachable at ${OLLAMA_URL}"
else
  echo "[OPT] Local Ollama not running at ${OLLAMA_URL} (optional for AI explanations)"
fi
