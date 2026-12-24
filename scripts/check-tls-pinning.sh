#!/usr/bin/env bash
set -euo pipefail

# Defensive static SSL/TLS & Certificate Pinning auditor for Android & iOS source repos.
# Strictly read-only: checks configuration and code hygiene only (no runtime hooking,
# APK decompilation, or pinning bypasses).

FORMAT="text"
TARGET="."

while [[ $# -gt 0 ]]; do
  case "$1" in
    --json)
      FORMAT="json"
      shift
      ;;
    -h|--help)
      cat <<'EOF'
Usage: bash scripts/check-tls-pinning.sh [--json] [project-dir]

Defensive static audit for Android & iOS TLS and certificate pinning configuration:
  - Android: network_security_config.xml (<pin-set>, expiration, backup pin, user CAs, cleartext)
  - Android: Kotlin/Java (CertificatePinner, AllowAllHostnameVerifier, handler.proceed, empty checkServerTrusted)
  - iOS: Info.plist (ATS NSAllowsArbitraryLoads, NSPinnedDomains)
EOF
      exit 0
      ;;
    *)
      TARGET="$1"
      shift
      ;;
  esac
done

if [[ ! -d "$TARGET" ]]; then
  if [[ "$FORMAT" == "json" ]]; then
    echo "[]"
    exit 0
  fi
  echo "error: directory not found: $TARGET" >&2
  exit 1
fi

TODAY="$(date -u +%Y-%m-%d)"
JSON_ITEMS=()
TEXT_LINES=()
PASS_COUNT=0
WARN_COUNT=0
HIGH_COUNT=0

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/\\r}"
  s="${s//$'\t'/\\t}"
  printf '%s' "$s"
}

add_item() {
  local id="$1" sev="$2" title="$3" file="$4" summary="$5" fix="$6" weight="$7"
  case "$sev" in
    PASS) PASS_COUNT=$((PASS_COUNT + 1)) ;;
    HIGH) HIGH_COUNT=$((HIGH_COUNT + 1)) ;;
    *) WARN_COUNT=$((WARN_COUNT + 1)) ;;
  esac
  TEXT_LINES+=("$(printf '[%-6s] %-14s %s (%s)' "$sev" "$id" "$title" "$file")")
  local eid esev etitle efile esum efix
  eid="$(json_escape "$id")"
  esev="$(json_escape "$sev")"
  etitle="$(json_escape "$title")"
  efile="$(json_escape "$file")"
  esum="$(json_escape "$summary")"
  efix="$(json_escape "$fix")"
  JSON_ITEMS+=("{\"id\":\"${eid}\",\"severity\":\"${esev}\",\"engine\":\"TLS Pinning Audit\",\"masvs\":\"MASVS-NETWORK\",\"title\":\"${etitle}\",\"file\":\"${efile}\",\"summary\":\"${esum}\",\"remediation\":\"${efix}\",\"weight\":${weight}}")
}

rel_path() {
  local full="$1"
  local base="${TARGET%/}/"
  printf '%s' "${full#"$base"}"
}

strip_debug_overrides() {
  local file="$1"
  awk '
    BEGIN { in_dbg = 0 }
    {
      line = $0
      if (in_dbg == 0) {
        if (line ~ /<debug-overrides([[:space:]>]|$)/) {
          if (line !~ /<\/debug-overrides>/) {
            in_dbg = 1
          }
          next
        }
        print line
      } else if (line ~ /<\/debug-overrides>/) {
        in_dbg = 0
      }
    }
  ' "$file"
}

# 1. Android network_security_config.xml
NSC_FILES=()
while IFS= read -r -d '' f; do
  NSC_FILES+=("$f")
done < <(find "$TARGET" -type f -name 'network_security_config.xml' -not -path '*/.git/*' -not -path '*/build/*' -print0)

if [[ ${#NSC_FILES[@]} -eq 0 ]]; then
  add_item "PIN-AND-000" "LOW" "No network_security_config.xml found" "$TARGET" \
    "No explicit Android Network Security Config file was found in the project." \
    "Add app/src/main/res/xml/network_security_config.xml with cleartextTrafficPermitted=\"false\" and system trust anchors." 3
else
  for f in "${NSC_FILES[@]}"; do
    rp="$(rel_path "$f")"
    release_xml="$(strip_debug_overrides "$f")"

    if printf '%s\n' "$release_xml" | grep -Eq 'cleartextTrafficPermitted[[:space:]]*=[[:space:]]*"true"'; then
      add_item "PIN-AND-001" "HIGH" "Cleartext HTTP allowed outside debug-overrides" "$rp" \
        "Release network policy permits unencrypted HTTP traffic." \
        "Set cleartextTrafficPermitted=\"false\" for base-config and release domains." 10
    else
      add_item "PIN-AND-001-P" "PASS" "Cleartext HTTP disabled in release network config" "$rp" \
        "No cleartextTrafficPermitted=\"true\" found outside debug-overrides." \
        "Keep cleartext disabled in production builds." 0
    fi

    if printf '%s\n' "$release_xml" | grep -Eq '<certificates[^>]*src[[:space:]]*=[[:space:]]*"user"'; then
      add_item "PIN-AND-002" "HIGH" "User-added CAs trusted outside debug-overrides" "$rp" \
        "Release network policy trusts user-installed certificates." \
        "Keep <certificates src=\"user\" /> strictly inside <debug-overrides>." 10
    else
      add_item "PIN-AND-002-P" "PASS" "Release trust anchors exclude user CAs" "$rp" \
        "No user CA trust anchors found outside debug-overrides." \
        "Continue restricting release builds to system CAs." 0
    fi

    if printf '%s\n' "$release_xml" | grep -q '<pin-set'; then
      pin_count="$(printf '%s\n' "$release_xml" | grep -c '<pin[[:space:]]' || true)"
      if [[ "$pin_count" -ge 2 ]]; then
        add_item "PIN-AND-003-P" "PASS" "Pin-set defines primary and backup pins (${pin_count})" "$rp" \
          "Found ${pin_count} <pin> entries in network_security_config.xml." \
          "Rotate pins before the expiration date and verify backup pin coverage." 0
      else
        add_item "PIN-AND-003" "MEDIUM" "Pin-set has fewer than 2 pins (${pin_count} found)" "$rp" \
          "Without a backup pin, certificate rotation can lock out users." \
          "Include at least one primary pin and one backup SPKI SHA-256 pin." 6
      fi

      exp_dates="$(printf '%s\n' "$release_xml" | grep -oE 'expiration="[0-9]{4}-[0-9]{2}-[0-9]{2}"' | cut -d'"' -f2 || true)"
      if [[ -z "$exp_dates" ]]; then
        add_item "PIN-AND-004" "LOW" "Pin-set missing expiration date attribute" "$rp" \
          "Pin-sets without an expiration date risk permanent connectivity loss after rotation." \
          "Add expiration=\"YYYY-MM-DD\" to every <pin-set> tag." 3
      else
        expired=0
        while IFS= read -r d; do
          [[ -z "$d" ]] && continue
          if [[ "$d" < "$TODAY" ]]; then
            expired=1
            add_item "PIN-AND-004" "MEDIUM" "Pin-set expiration date passed (${d})" "$rp" \
              "Expired pins stop being enforced on Android and indicate stale pinning config." \
              "Refresh SPKI SHA-256 pins and set a valid future expiration date." 6
          fi
        done <<< "$exp_dates"
        if [[ "$expired" -eq 0 ]]; then
          add_item "PIN-AND-004-P" "PASS" "Pin-set expiration dates are in the future" "$rp" \
            "All detected <pin-set> expiration dates are >= ${TODAY}." \
            "Schedule a reminder to rotate pins well before expiration." 0
        fi
      fi
    else
      add_item "PIN-AND-003" "INFO" "No XML <pin-set> configured" "$rp" \
        "No declarative certificate pinning found in network_security_config.xml (app may pin in code via OkHttp)." \
        "For high-security endpoints, add <pin-set expiration=\"YYYY-MM-DD\"> with primary + backup SHA-256 pins." 2
    fi
  done
fi

# 2. Android Kotlin/Java source checks
KT_JAVA_FILES=()
while IFS= read -r -d '' f; do
  KT_JAVA_FILES+=("$f")
done < <(find "$TARGET" -type f \( -name '*.kt' -o -name '*.java' \) -not -path '*/.git/*' -not -path '*/build/*' -print0)

PINNER_FOUND=0
for f in "${KT_JAVA_FILES[@]}"; do
  rp="$(rel_path "$f")"
  if grep -q 'CertificatePinner' "$f"; then
    PINNER_FOUND=1
    add_item "PIN-CODE-001-P" "PASS" "OkHttp CertificatePinner present" "$rp" \
      "Programmatic certificate pinning detected in source." \
      "Keep at least two SHA-256 pins (primary + backup) and automate rotation tests." 0
  fi
  if grep -Eq 'ALLOW_ALL_HOSTNAME_VERIFIER|AllowAllHostnameVerifier' "$f"; then
    add_item "PIN-CODE-002" "HIGH" "Permissive hostname verifier detected" "$rp" \
      "Disabling hostname verification exposes TLS connections to impersonation." \
      "Remove AllowAllHostnameVerifier and use the platform default verifier." 10
  fi
  if grep -Eq 'handler\.proceed\s*\(' "$f"; then
    add_item "PIN-CODE-003" "HIGH" "WebView SSL error handler.proceed() detected" "$rp" \
      "Proceeding on SSL errors ignores certificate validation failures." \
      "Call handler.cancel() inside onReceivedSslError()." 10
  fi
  if grep -Eq 'checkServerTrusted[^{]*\{[[:space:]]*\}' "$f"; then
    add_item "PIN-CODE-004" "HIGH" "Empty checkServerTrusted() implementation" "$rp" \
      "Empty TrustManager callbacks bypass TLS certificate chain validation." \
      "Remove custom trust-all TrustManagers and rely on standard platform verification." 10
  fi
done

if [[ ${#KT_JAVA_FILES[@]} -gt 0 && "$PINNER_FOUND" -eq 0 ]]; then
  add_item "PIN-CODE-001" "INFO" "No OkHttp CertificatePinner usage found" "$TARGET" \
    "No programmatic OkHttp CertificatePinner references found in Kotlin/Java files." \
    "Verify whether pinning is handled declaratively in network_security_config.xml or add CertificatePinner for sensitive API hosts." 1
fi

# 3. iOS Info.plist ATS & NSPinnedDomains checks
PLIST_FILES=()
while IFS= read -r -d '' f; do
  PLIST_FILES+=("$f")
done < <(find "$TARGET" -type f -name 'Info.plist' -not -path '*/.git/*' -not -path '*/build/*' -print0)

for f in "${PLIST_FILES[@]}"; do
  rp="$(rel_path "$f")"
  if grep -A1 'NSAllowsArbitraryLoads' "$f" | grep -q '<true/>'; then
    add_item "PIN-IOS-001" "HIGH" "iOS ATS globally disabled (NSAllowsArbitraryLoads)" "$rp" \
      "Allowing arbitrary loads weakens TLS enforcement across the iOS app." \
      "Remove NSAllowsArbitraryLoads=true and scope any legacy exception strictly to NSExceptionDomains." 10
  else
    add_item "PIN-IOS-001-P" "PASS" "iOS ATS default policy preserved" "$rp" \
      "NSAllowsArbitraryLoads is not enabled globally." \
      "Keep ATS enforced across all production endpoints." 0
  fi

  if grep -Eq 'NSPinnedDomains|NSPinnedLeafIdentities|NSPinnedCAIdentities' "$f"; then
    add_item "PIN-IOS-002-P" "PASS" "iOS declarative pinning (NSPinnedDomains) configured" "$rp" \
      "Found Apple NSPinnedDomains configuration in Info.plist." \
      "Maintain backup pins and verify SPKI SHA-256 digests before certificate rotation." 0
  else
    add_item "PIN-IOS-002" "INFO" "No iOS NSPinnedDomains entry found" "$rp" \
      "Info.plist does not declare NSPinnedDomains (app may pin via URLSession delegate or TrustKit)." \
      "Consider adding NSPinnedDomains with primary + backup SPKI SHA-256 pins for sensitive domains." 1
  fi
done

if [[ "$FORMAT" == "json" ]]; then
  IFS=','
  printf '[%s]\n' "${JSON_ITEMS[*]:-}"
  exit 0
fi

echo "==> AppSec Hunter — Defensive SSL/TLS & Pinning Audit"
echo "    Target: $TARGET  (Date: $TODAY)"
echo "    Summary: ${PASS_COUNT} pass | ${WARN_COUNT} info/med/low | ${HIGH_COUNT} high"
echo "--------------------------------------------------------------------------------"
for line in "${TEXT_LINES[@]}"; do
  echo "$line"
done

if [[ "$HIGH_COUNT" -gt 0 ]]; then
  exit 1
fi
