#!/usr/bin/env bash
set -euo pipefail

# Adapted from mateofumis/mobile-pentesting-setup (Apache License 2.0)
# Installs or updates optional Android security testing tools in the
# AppSec Hunter mobile-lab container (or an Ubuntu 24.04 environment).
# Intended for authorized security testing and OWASP MASTG verification only.

VENV_DIR="${MOBILE_LAB_VENV:-/root/mobile-setup-ubuntu}"
JADX_DIR="${JADX_DIR:-/opt/jadx}"
SKIP_APT_UPGRADE="${SKIP_APT_UPGRADE:-0}"

if [[ "${1:-}" == "--skip-apt-upgrade" ]]; then
  SKIP_APT_UPGRADE=1
fi

if [[ "$SKIP_APT_UPGRADE" != "1" ]]; then
  echo "==> Updating system Android packages via apt..."
  apt-get update
  apt-get -y upgrade
  apt-get -y install --only-upgrade adb aapt apksigner zipalign || \
    echo "[WARN] apt upgrade skipped or failed for one or more packages"
fi

echo "==> Updating apktool (latest release)..."
apktool_latest="$(curl -fsSL https://api.bitbucket.org/2.0/repositories/iBotPeaches/apktool/downloads \
  | jq -r '.values | map(select(.name | test("apktool_.*\\.jar"))) | .[0].name // empty')"
if [[ -n "$apktool_latest" ]]; then
  curl -fsSL -o /usr/local/bin/apktool.jar \
    "https://api.bitbucket.org/2.0/repositories/iBotPeaches/apktool/downloads/${apktool_latest}"
  curl -fsSL -o /usr/local/bin/apktool \
    https://raw.githubusercontent.com/iBotPeaches/Apktool/master/scripts/linux/apktool
  chmod +x /usr/local/bin/apktool
  echo "[OK] apktool updated: ${apktool_latest}"
else
  echo "[WARN] Could not determine latest apktool release"
fi

echo "==> Updating jadx (latest release)..."
jadx_latest_v="$(curl -fsSL https://api.github.com/repos/skylot/jadx/releases/latest \
  | jq -r '.tag_name // empty' | sed 's/^v//')"
if [[ -n "$jadx_latest_v" ]]; then
  tmp_zip="$(mktemp /tmp/jadx.XXXXXX.zip)"
  trap 'rm -f "$tmp_zip"' EXIT
  curl -fsSL -o "$tmp_zip" \
    "https://github.com/skylot/jadx/releases/download/v${jadx_latest_v}/jadx-${jadx_latest_v}.zip"
  rm -rf "$JADX_DIR"
  mkdir -p "$JADX_DIR"
  unzip -qo "$tmp_zip" -d "$JADX_DIR"
  rm -f "$tmp_zip"
  trap - EXIT
  chmod +x "${JADX_DIR}/bin/jadx" "${JADX_DIR}/bin/jadx-gui"
  ln -sf "${JADX_DIR}/bin/jadx" /usr/local/bin/jadx
  ln -sf "${JADX_DIR}/bin/jadx-gui" /usr/local/bin/jadx-gui
  echo "[OK] jadx updated: v${jadx_latest_v}"
else
  echo "[WARN] Could not determine latest jadx release"
fi

echo "==> Updating Python mobile testing venv (${VENV_DIR})..."
if [[ ! -f "${VENV_DIR}/bin/activate" ]]; then
  python3 -m venv "$VENV_DIR"
fi
"${VENV_DIR}/bin/pip" install --upgrade pip
"${VENV_DIR}/bin/pip" install --upgrade \
  objection frida frida-tools setuptools fridadownloader drozer || \
  echo "[WARN] One or more pip packages failed to upgrade"

if [[ "$SKIP_APT_UPGRADE" != "1" ]]; then
  echo "==> Cleaning apt and pip caches..."
  "${VENV_DIR}/bin/pip" cache purge || true
  apt-get -y autoremove && apt-get -y clean
fi

echo "[OK] Mobile lab tools update complete."
