<div align="center">

![AppSec Hunter v0.6 Banner](assets/banner.svg)

# AppSec Hunter

**Defensive Android & iOS Security Orchestrator — 6-Stage AppSec Pipeline, Drag-Drop Web GUI & 56-Control OWASP MASVS v2.1 Checklist**

[![Release](https://img.shields.io/badge/Release-v0.6.0-00e5a0?style=for-the-badge)](https://github.com/husainH1/appsec-hunter)
[![Go](https://img.shields.io/badge/Go-1.24-00ADD8?style=for-the-badge&logo=go&logoColor=white)](https://go.dev/)
[![OWASP MASVS](https://img.shields.io/badge/OWASP-MASVS%20v2.1-22d3ee?style=for-the-badge)](https://mas.owasp.org/MASVS/)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?style=for-the-badge&logo=docker&logoColor=white)](docs/INSTALL.md#4-docker--docker-compose)
[![Windows](https://img.shields.io/badge/Windows-PowerShell-5391FE?style=for-the-badge&logo=powershell&logoColor=white)](docs/INSTALL.md#3-windows-1011-powershell)
[![License: MIT](https://img.shields.io/badge/License-MIT-a78bfa?style=for-the-badge)](LICENSE)

[Key Features](#key-features) • [Web UI Screenshots](#web-ui-screenshots) • [6-Stage Pipeline](#6-stage-defensive-pipeline) • [Quick Start](#quick-start) • [Installation Guide](docs/INSTALL.md) • [CLI Reference](#cli-reference)

</div>

---

## Key Features

- **Drag & Drop Browser Scanning (`Upload App`):** Drop any Android or iOS source `.zip` archive (up to **150 MB**) or individual config/source files directly into the Web UI. Extracts only scannable files with zip-slip & symlink blocking, auto-redacts secrets, and cleans up temp directories automatically.
- **6-Stage Defensive AppSec Pipeline:** Every scan or upload flows cleanly through `Intake & Scope` → `Manifest & Config Audit` → `Static Source & Adapters` → `MASVS Checklist Mapping` → `Remediation Plan` → `Executive Report Export`, with clickable stage cards and in-session **Scan History** (`GET /api/history`).
- **Built-in Android & iOS Static Engine (Zero External Dependencies):**
  - **Android (`MG-001`–`MG-040`):** `AndroidManifest.xml`, `network_security_config.xml`, `build.gradle(.kts)`, `.properties`/`.env`, and `.kt`/`.java` (WebView safety, weak crypto, TLS trust-all, SQL concat, `PendingIntent`, `FLAG_SECURE`, `AndroidKeyStore`, JWT `alg=none`, `BiometricPrompt`, and integrity checks).
  - **iOS (`IOS-001`–`IOS-011`):** `Info.plist`, `.entitlements`, `.swift`, and `.m` (ATS `NSAllowsArbitraryLoads`, `UIFileSharingEnabled`, custom URL schemes, `get-task-allow`, `NSLog`/`print` secrets, weak CommonCrypto, `UserDefaults` secrets, deprecated `UIWebView`, Keychain/`LAContext`, and hardcoded secrets).
- **56-Control OWASP MASVS / MASTG Checklist:** Interactive **All / Android (38) / iOS (18)** coverage matrix mapping live findings to `PASS` / `FAIL` / `MANUAL` with clickable finding links jumping directly into the Remediation Inspector.
- **Unified Defensive Static Adapters (`config/adapters.json`):** Auto-detects and runs `Semgrep CE`, `Gitleaks`, `Trivy FS` (vulnerabilities **and** misconfigurations), `OSV-Scanner`, and the built-in `Bash Hygiene Pack` via safe `exec.Command` (no shell injection).
- **Hardened Loopback Web GUI (`127.0.0.1:8080`):** Obsidian glassmorphism dashboard with animated **Hardening Score Gauge (`A`–`F`)**, clickable KPI/MASVS domain filters, security response headers (`nosniff`, `DENY`, `no-referrer`), and `/` keyboard search shortcut.
- **5 Export Formats & CI Gate:** ANSI Table, JSON, Markdown, **SARIF 2.1.0**, and standalone HTML (including checklist coverage tables & `--fail-on high|medium|low`).
- **Privacy-First AI Advisor & Read-Only MCP Server:** Opt-in offline **Ollama** (or BYO `GEMINI_API_KEY` via `x-goog-api-key` header / `OPENAI_API_KEY`) with enhanced secret/Bearer/`AIza` redaction, plus a symlink-safe read-only `stdio` JSON-RPC 2.0 MCP server.

---

## Web UI Screenshots

| Dashboard & Remediation Inspector | 6-Stage Pipeline & Scan History |
| :---: | :---: |
| ![AppSec Hunter Dashboard](assets/screenshots/dashboard.png) | ![AppSec Hunter Pipeline](assets/screenshots/pipeline.png) |

| Drag & Drop App Upload (`150 MB`) | 56-Control Android & iOS Checklist |
| :---: | :---: |
| ![AppSec Hunter Upload App](assets/screenshots/upload.png) | ![AppSec Hunter Checklist](assets/screenshots/checklist.png) |

---

## Live Install & Quick Start Walkthrough

<div align="center">
  <img src="assets/demo.svg" alt="AppSec Hunter Animated Terminal Walkthrough" width="100%" />
</div>

---

## 6-Stage Defensive Pipeline

```mermaid
flowchart LR
  S1["1. Intake & Scope"] --> S2["2. Manifest & Config Audit"]
  S2 --> S3["3. Static Source & Adapters"]
  S3 --> S4["4. 56-Control MASVS Checklist"]
  S4 --> S5["5. Remediation Plan"]
  S5 --> S6["6. Executive Report Export"]
```

---

## Static Engine & Adapter Coverage

| Layer | Files / Tools | What It Checks |
| :--- | :--- | :--- |
| **Android Config** | `AndroidManifest.xml`, `network_security_config.xml`, `build.gradle(.kts)`, `.properties`, `.env` | `debuggable`, cleartext HTTP, `allowBackup`, exported components, sensitive permissions, user CAs, `targetSdk`/`minSdk`, R8 minify, dynamic `+` deps, hardcoded secrets |
| **Android Source** | `*.kt`, `*.java` | Sensitive logs, world-readable modes, `SharedPreferences`/`FLAG_SECURE`, WebView JS/bridge/file access, `ObjectInputStream`, `PendingIntent`, raw SQL concat, weak ciphers/hashes, hardcoded `SecretKeySpec`, `Random`, `AndroidKeyStore`, TLS trust-all, hostname verifier, SSL `proceed()`, pinning, JWT `none`, `BiometricPrompt`, integrity checks |
| **iOS Config & Source** | `Info.plist`, `*.entitlements`, `*.swift`, `*.m` | ATS (`NSAllowsArbitraryLoads`, WebContent), `UIFileSharingEnabled`, custom URL schemes, `get-task-allow`, `NSLog`/`print` secrets, weak CommonCrypto, `UserDefaults` secrets, `UIWebView`, Keychain/`LAContext`, hardcoded secrets |
| **Static Adapters** | `Semgrep CE`, `Gitleaks`, `Trivy FS`, `OSV-Scanner`, `Bash Hygiene Pack` | SAST across source files, committed secret scanning, dependency CVEs, Dockerfile/IaC misconfigurations, and `.gitignore` hygiene |

---

## Quick Start

> For full step-by-step instructions (Linux, macOS, Windows, Docker, optional adapters, AI/Ollama, and MCP), see **[`docs/INSTALL.md`](docs/INSTALL.md)**.

### Linux / macOS (One-Command Web UI)
```bash
git clone https://github.com/husainH1/appsec-hunter.git
cd appsec-hunter
chmod +x scripts/*.sh
bash ./scripts/install.sh

# Launch the Web GUI & backend pipeline (http://127.0.0.1:8080)
bash ./scripts/hub.sh gui
```

### Docker & Docker Compose
```bash
# Web GUI (host-bound to http://127.0.0.1:8080 only)
docker compose up --build -d

# One-off CLI scan against any local project
docker build -t appsec-hunter:local .
docker run --rm -v "$(pwd):/workspace:ro" appsec-hunter:local scan /workspace --no-color
```

### Windows (PowerShell)
```powershell
git clone https://github.com/husainH1/appsec-hunter.git
cd appsec-hunter
.\scripts\hub.ps1 -Action gui -Port 8080
```

---

## CLI Reference

```bash
./bin/appsec-hunter doctor
./bin/appsec-hunter adapters
./bin/appsec-hunter scan ./my-mobile-app
./bin/appsec-hunter scan ./my-mobile-app --adapters bash-hygiene,gitleaks
./bin/appsec-hunter scan ./my-mobile-app --format sarif --out report.sarif --fail-on high
./bin/appsec-hunter scan ./my-mobile-app --format html --out reports/audit.html
./bin/appsec-hunter serve --project ./my-mobile-app --port 8080
./bin/appsec-hunter explain MG-002 --project ./examples/sample-android-app
./bin/appsec-hunter mcp serve --project ./my-mobile-app
./bin/appsec-hunter version
```

---

## Project Structure

```text
appsec-hunter/
├── assets/
│   ├── banner.svg                 # v0.6 repository banner
│   ├── demo.svg                   # Animated terminal walkthrough
│   └── screenshots/               # Real Web UI screenshots (dashboard, pipeline, upload, checklist)
├── cmd/appsec-hunter/             # CLI entrypoint (v0.6.0)
├── config/adapters.json           # Declarative defensive adapter registry
├── docs/
│   └── INSTALL.md                 # Complete public installation guide
├── examples/sample-android-app/   # Harmless fixture for instant testing
├── internal/
│   ├── adapters/                  # Safe exec.Command orchestrator & JSON/Trivy misconfig parsers
│   ├── ai/                        # Opt-in Ollama / Gemini (header key) / OpenAI advisor + redactor
│   ├── checklist/                 # 56-control Android + iOS MASVS checklist engine
│   ├── mcp/                       # Symlink-safe read-only stdio JSON-RPC 2.0 MCP server
│   ├── model/                     # Unified types, scoring, history & pipeline models
│   ├── pipeline/                  # 6-stage defensive AppSec pipeline builder
│   ├── report/                    # Table, JSON, Markdown, SARIF 2.1.0 & HTML exporters
│   ├── scanner/                   # XML, Gradle, Kotlin/Java & iOS plist/Swift checks
│   └── server/                    # Hardened loopback Web GUI, /api/upload & /api/history
├── scripts/
│   ├── hub.sh                     # Styled Linux/macOS interactive hub (0–7)
│   ├── hub.ps1                    # Windows PowerShell hub (1–7)
│   ├── install.sh                 # Local build helper
│   ├── doctor.sh                  # Environment checker
│   └── hygiene-check.sh           # Bash CI preflight checks (JSON)
├── Dockerfile                     # Minimal non-root Alpine image
├── docker-compose.yml             # web + cli profiles
└── Makefile                       # build / test / vet / run-sample / serve-sample
```

---

## Troubleshooting

| Issue | Fix |
| :--- | :--- |
| `go: command not found` | Install Go 1.22+ (see [`docs/INSTALL.md`](docs/INSTALL.md)) or run via Docker. |
| `permission denied` on `scripts/*.sh` | Run `chmod +x scripts/*.sh` or execute with `bash ./scripts/hub.sh`. |
| Port `8080` already in use | Run on another port: `./bin/appsec-hunter serve --port 9090` or `APPSEC_HUNTER_PORT=9090 bash ./scripts/hub.sh gui`. |
| Adapters show `UNAVAILABLE` | Optional tools (`semgrep`, `gitleaks`, `trivy`, `osv-scanner`) are not required for the built-in engine. |
| Windows blocks `.\scripts\hub.ps1` | Run `powershell -ExecutionPolicy Bypass -File .\scripts\hub.ps1`. |
| `ollama unreachable` during `explain` | Start `ollama serve`, pull a model (`ollama pull qwen2.5-coder:7b`), or verify `OLLAMA_HOST`. |

---

## Scope & License

**AppSec Hunter** is strictly a **defensive source-code and configuration security orchestrator** for authorized Android and iOS projects. It does not perform binary decompilation, runtime hooking, exploit generation, or security-control bypasses.

Released under the [MIT License](LICENSE) — maintained by **M.husain ([`@husainH1`](https://github.com/husainH1))**.
