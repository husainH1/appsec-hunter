---
name: tls-pinning-audit
description: Use when auditing, verifying, or hardening SSL/TLS and certificate pinning configurations in Android or iOS source repositories (network_security_config.xml, OkHttp CertificatePinner, TrustManager, HostnameVerifier, WebView SSL errors, Info.plist ATS, NSPinnedDomains)
---
# Defensive TLS & Certificate Pinning Audit

## Overview

Verify and harden SSL/TLS and certificate pinning configurations in **authorized Android and iOS source repositories**. This skill is strictly **defensive**: it audits declarative configs and source code and produces remediation steps. It does **not** perform pinning bypasses, runtime hooking, Frida instrumentation, APK decompilation, or traffic interception.

## Quick Run

Run the bundled script through `bash` (works on Linux, macOS, and Git Bash/WSL):

```bash
# Human-readable audit (exits 1 if any HIGH issue is found)
bash scripts/check-tls-pinning.sh /path/to/mobile-app

# Machine-readable JSON output
bash scripts/check-tls-pinning.sh --json /path/to/mobile-app
```

Pair with the full scanner when auditing the entire project:

```bash
./bin/appsec-hunter scan /path/to/mobile-app --format markdown --out reports/audit.md
```

## Quick Reference Checklist

| Area | Check | Expected Hardened State |
| :--- | :--- | :--- |
| Android XML | `cleartextTrafficPermitted` | `"false"` outside `<debug-overrides>` |
| Android XML | `<certificates src="user">` | Only inside `<debug-overrides>`, never in release |
| Android XML | `<pin-set>` count | At least **2** SHA-256 SPKI pins (primary + backup) |
| Android XML | `<pin-set expiration="...">` | Valid future `YYYY-MM-DD` date |
| Android Code | `CertificatePinner` | Backup pin configured; rotation documented |
| Android Code | `TrustManager` / `HostnameVerifier` | No empty `checkServerTrusted`, no `AllowAllHostnameVerifier` |
| Android Code | `WebView.onReceivedSslError` | Calls `handler.cancel()`, never `handler.proceed()` |
| iOS `Info.plist` | `NSAllowsArbitraryLoads` | Absent or `false`; exceptions scoped to `NSExceptionDomains` |
| iOS `Info.plist` | `NSPinnedDomains` | Primary + backup `SPKI-SHA256-BASE64` entries for sensitive APIs |

## Hardened Android Example

```xml
<!-- app/src/main/res/xml/network_security_config.xml -->
<network-security-config>
    <base-config cleartextTrafficPermitted="false">
        <trust-anchors>
            <certificates src="system" />
        </trust-anchors>
    </base-config>

    <domain-config cleartextTrafficPermitted="false">
        <domain includeSubdomains="true">api.example.com</domain>
        <pin-set expiration="2027-06-01">
            <pin digest="SHA-256">PRIMARY_SPKI_SHA256_BASE64_HERE=</pin>
            <pin digest="SHA-256">BACKUP_SPKI_SHA256_BASE64_HERE=</pin>
        </pin-set>
    </domain-config>

    <debug-overrides>
        <trust-anchors>
            <certificates src="user" />
        </trust-anchors>
    </debug-overrides>
</network-security-config>
```

## Common Mistakes

- **Single pin without backup:** Certificate rotation breaks production clients until an app update ships. Always keep at least one backup pin.
- **Missing or expired `expiration`:** Missing dates risk permanent lockouts; past dates silently disable pin enforcement on Android.
- **Trusting user CAs in `<base-config>`:** Move `<certificates src="user" />` strictly inside `<debug-overrides>`.
- **Disabling TLS validation in error handlers:** Replace `handler.proceed()` with `handler.cancel()` and surface a safe retry/error UI.
- **Treating pinning as a replacement for TLS hygiene:** Pinning only complements proper CA validation, TLS 1.2+/1.3, and server-side security controls.

## Scope

Strictly limited to **defensive source-code and configuration hardening** aligned with **OWASP MASVS-NETWORK**. Do not use this skill to write or run pinning-bypass scripts, Frida hooks, or traffic-interception workflows.
