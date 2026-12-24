#!/usr/bin/env bash
set -euo pipefail

# Defensive repository hygiene checks emitting JSON array of findings for AppSec Hunter.
TARGET="${1:-.}"

if [[ ! -d "$TARGET" ]]; then
  echo "[]"
  exit 0
fi

findings=()

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/\\r}"
  s="${s//$'\t'/\\t}"
  printf '%s' "$s"
}

add_finding() {
  local id sev masvs title file summary fix weight="$8"
  id="$(json_escape "$1")"
  sev="$(json_escape "$2")"
  masvs="$(json_escape "$3")"
  title="$(json_escape "$4")"
  file="$(json_escape "$5")"
  summary="$(json_escape "$6")"
  fix="$(json_escape "$7")"
  findings+=("{\"id\":\"${id}\",\"severity\":\"${sev}\",\"engine\":\"Bash Hygiene\",\"masvs\":\"${masvs}\",\"title\":\"${title}\",\"file\":\"${file}\",\"summary\":\"${summary}\",\"remediation\":\"${fix}\",\"weight\":${weight}}")
}

if [[ ! -f "${TARGET}/.gitignore" ]]; then
  add_finding "BH-001" "LOW" "MASVS-STORAGE" "Missing .gitignore file" ".gitignore" "Without .gitignore, local.properties, keystores, or .env files may be committed accidentally." "Add a .gitignore excluding .env, local.properties, *.jks, and *.keystore." 3
else
  if ! grep -Eq 'local\.properties|\.env|\*\.jks|\*\.keystore' "${TARGET}/.gitignore"; then
    add_finding "BH-002" "MEDIUM" "MASVS-STORAGE" ".gitignore missing Android secret/keystore patterns" ".gitignore" "Sensitive local files such as .env, local.properties, or *.jks are not ignored." "Add .env, local.properties, *.jks, and *.keystore to .gitignore." 5
  else
    add_finding "BH-002-PASS" "PASS" "MASVS-STORAGE" ".gitignore includes sensitive file exclusions" ".gitignore" "Common secret and keystore patterns are present." "Keep secret exclusions updated as tooling changes." 0
  fi
fi

if [[ -f "${TARGET}/app/src/main/res/xml/network_security_config.xml" ]]; then
  add_finding "BH-003-PASS" "PASS" "MASVS-NETWORK" "network_security_config.xml file exists" "app/src/main/res/xml/network_security_config.xml" "Explicit XML network policy file is present in project." "Keep cleartext disabled and restrict release CAs to system." 0
else
  add_finding "BH-003" "LOW" "MASVS-NETWORK" "network_security_config.xml not found at standard path" "app/src/main/res/xml/network_security_config.xml" "Adding an explicit network security config improves TLS auditability." "Create app/src/main/res/xml/network_security_config.xml and reference it from AndroidManifest.xml." 3
fi

# Emit JSON array
IFS=','
printf '[%s]\n' "${findings[*]:-}"
