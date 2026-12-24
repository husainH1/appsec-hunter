<div align="center">

![AppSec Hunter v0.3 Banner](assets/banner.svg)

# AppSec Hunter

**Unified Android Security Orchestrator — OWASP MASVS v2.1 Static Audit, Modern Web GUI, Static Adapters & Optional Mobile Lab**

Audit Android source configs, orchestrate open-source SAST/SCA/secret scanners, launch an optional Frida/Objection/Apktool/JADX lab, view findings in a sleek loopback Web GUI, and export SARIF/HTML reports — **all from one repository**.

[![Release](https://img.shields.io/badge/Release-v0.4.0-00e5a0?style=for-the-badge)](https://github.com/husainH1/appsec-hunter)
[![Go](https://img.shields.io/badge/Go-1.24-00ADD8?style=for-the-badge&logo=go&logoColor=white)](https://go.dev/)
[![OWASP MASVS](https://img.shields.io/badge/OWASP-MASVS%20v2.1-22d3ee?style=for-the-badge)](https://mas.owasp.org/MASVS/)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?style=for-the-badge&logo=docker&logoColor=white)](docs/INSTALL.md#4-docker--docker-compose)
[![Windows](https://img.shields.io/badge/Windows-PowerShell-5391FE?style=for-the-badge&logo=powershell&logoColor=white)](docs/INSTALL.md#3-windows-1011-powershell)
[![License: MIT](https://img.shields.io/badge/License-MIT-a78bfa?style=for-the-badge)](LICENSE)

[Quick Start](#quick-start) • [Full Installation Guide](docs/INSTALL.md) • [Features & Tools](#features--included-tools) • [CLI Reference](#cli-reference) • [Mobile Lab](#optional-mobile-security-lab) • [Troubleshooting](#troubleshooting)

</div>

---

## Live Install & Quick Start Walkthrough

<div align="center">
  <img src="assets/demo.svg" alt="AppSec Hunter Animated Terminal Walkthrough" width="100%" />
</div>

---

## What's New in v0.4.0

- **Structured 38-Control Checklist Coverage Engine (`internal/checklist/`)** — maps live scan results onto all 7 OWASP MASVS / MASTG Android security categories (`Data Storage`, `Platform Interaction`, `Cryptography`, `Auth & Session`, `Network Communication`, `Code Quality & Build`, `Resilience`) with `PASS` / `FAIL` / `MANUAL` status and linked finding IDs.
- **Deep Kotlin & Java Static Source Checks (`internal/scanner/source.go`)** — rules `MG-020`–`MG-040` covering sensitive logging, world-readable storage, `FLAG_SECURE`, WebView JS/bridge/file access, `ObjectInputStream`, `PendingIntent` immutability, raw SQL concatenation, weak ciphers/hashes (`DES`/`RC4`/`AES-ECB`/`MD5`/`SHA-1`), hardcoded `SecretKeySpec`, `Random` vs `SecureRandom`, `AndroidKeyStore`, trust-all `X509TrustManager`, `AllowAllHostnameVerifier`, `onReceivedSslError` `proceed()`, certificate pinning, JWT `none`, `BiometricPrompt` `CryptoObject`, and integrity checks.
- **Interactive `Checklist` Tab + `.kt`/`.java` Drag-and-Drop Uploads** — filter controls by category or status, click any failed finding badge to jump straight into the Remediation Inspector, and drop `.zip` archives up to 150 MB (or `.kt`/`.java`/XML/Gradle files) directly in the browser.
- **Executive Markdown & HTML Checklist Reports** — exports now include a full **OWASP MASVS Checklist Coverage** table with automated coverage percentage and remediation guidance.
- **Optional `mobile-lab` Docker Profile & Public Install Guide** — Ubuntu 24.04 companion lab container (`Dockerfile.mobile-lab`), `GET /api/mobile-lab`, styled `hub.sh`, [`docs/INSTALL.md`](docs/INSTALL.md), and Antigravity skill.

---

## Features & Included Tools

### 1. Built-in Static Engine (Zero External Dependencies)
Parses Android project files directly in Go for **OWASP MASVS v2.1** misconfigurations:

| Target File | Checks (Rule IDs) |
| :--- | :--- |
| `AndroidManifest.xml` | `MG-001` `debuggable`, `MG-002` `usesCleartextTraffic`, `MG-003` `allowBackup` without extraction rules, `MG-006` missing `networkSecurityConfig`, `MG-007` exported components without permission, `MG-012` sensitive permissions (`READ_SMS`, `RECEIVE_SMS`, `WRITE_EXTERNAL_STORAGE`, `READ_CONTACTS`, `REQUEST_INSTALL_PACKAGES`, `SYSTEM_ALERT_WINDOW`) |
| `network_security_config.xml` | `MG-004` release `<base-config>` cleartext traffic, `MG-005` user-added CAs trusted in release `<base-config>` |
| `build.gradle` / `.kts` | `MG-008` outdated `targetSdk < 34`, `MG-008-MIN` legacy `minSdk < 23`, `MG-009` release `debuggable true`, `MG-010` `minifyEnabled false`, `MG-011` dynamic `+` dependency versions |
| `.properties` / `.env` | `MG-013` hardcoded credentials (auto-redacted), `MG-013-PH` placeholder secret warnings |
| `*.kt` / `*.java` | `MG-020`–`MG-040` sensitive logs, world modes, `SharedPreferences`/`FLAG_SECURE`, WebView JS/bridge/file access, `ObjectInputStream`, `PendingIntent`, raw SQL concat, weak crypto/hashes, hardcoded `SecretKeySpec`, `Random`, `AndroidKeyStore`, TLS trust-all / hostname verifier / SSL `proceed()`, pinning, JWT `none`, `BiometricPrompt`, integrity checks |

### 2. Integrated Defensive Tool Adapters (`config/adapters.json`)
Auto-detected and executed safely via `exec.Command` (no shell interpolation):

| Adapter | Category | Purpose |
| :--- | :--- | :--- |
| **Semgrep CE** | Source SAST | Static code analysis across Kotlin, Java, and XML |
| **Gitleaks** | Secret Hygiene | Detects committed API keys, tokens, and secrets (`--redact`) |
| **Trivy FS** | SCA & Misconfig | Scans lockfiles/configs for known CVEs and IaC issues |
| **OSV-Scanner** | Dependency SCA | Google's vulnerability scanner backed by `osv.dev` |
| **Bash Hygiene Pack** | CI Preflight | Built-in [`scripts/hygiene-check.sh`](scripts/hygiene-check.sh) checking `.gitignore` secret exclusions & network config presence |

### 3. Optional Mobile Security Lab (`mobile-lab` profile)
Adapted from [mateofumis/mobile-pentesting-setup](https://github.com/mateofumis/mobile-pentesting-setup) (Apache License 2.0):

| Category | Tools Included in `Dockerfile.mobile-lab` |
| :--- | :--- |
| **APK & Static Inspection** | `apktool`, `jadx`, `jadx-gui`, `aapt`, `apksigner`, `zipalign`, `openjdk-21` |
| **Dynamic & Runtime Analysis** *(Python venv)* | `frida`, `frida-tools`, `objection`, `fridadownloader`, `drozer` |
| **Device & Shell** | `adb` (USB & Wireless), `zsh` (Oh My Zsh), `update-mobile-tools` |

### 4. Platform Capabilities
- **5 Export Formats** — ANSI Table, JSON, Markdown, **SARIF 2.1.0**, and standalone HTML (`--fail-on high|medium|low` for CI gates).
- **Loopback Web GUI** — bound strictly to `127.0.0.1` on the host with live snippet analyzer and copy/download exports.
- **Opt-in AI Remediation Advisor** — offline **Ollama** default or BYO env keys (`GEMINI_API_KEY` / `OPENAI_API_KEY`) with secret redaction.
- **Read-Only MCP Server** — `stdio` JSON-RPC 2.0 server with path-traversal protection.

---

## Architecture

```mermaid
flowchart LR
  U["User / CI Pipeline"] --> HUB["scripts/hub.sh / hub.ps1"]
  HUB --> CORE["AppSec Hunter CLI (Go)"]
  CORE --> SCAN["Built-in MASVS Scanner"]
  CORE --> ADP["Static Adapters (Semgrep, Gitleaks, Trivy, OSV, Bash)"]
  CORE --> GUI["Loopback Web GUI (127.0.0.1)"]
  CORE --> EXP["Reports: Table / JSON / MD / SARIF / HTML"]
  CORE --> MCP["Read-Only MCP Server (stdio)"]
  CORE --> AI["Opt-in AI Advisor (Ollama / ENV)"]
  HUB -. "Option 8 (--profile mobile-lab)" .-> LAB["Ubuntu 24.04 Mobile Lab (Frida, Objection, Apktool, JADX, Drozer, ADB)"]
```

---

## Quick Start

> For step-by-step instructions covering prerequisites, macOS, Linux distros, Windows policies, optional adapters, AI/Ollama, and MCP setup, see the **[Complete Installation Guide → `docs/INSTALL.md`](docs/INSTALL.md)**.

### Linux / macOS (One-Command Hub)
```bash
git clone https://github.com/husainH1/appsec-hunter.git
cd appsec-hunter
chmod +x scripts/*.sh
bash ./scripts/install.sh

# Launch the interactive hub menu
bash ./scripts/hub.sh
```

Direct shortcuts:
```bash
bash ./scripts/hub.sh doctor      # Check Go, adapters & optional mobile-lab tools
bash ./scripts/hub.sh scan        # Scan sample Android app
bash ./scripts/hub.sh gui         # Launch Web GUI at http://127.0.0.1:8080
bash ./scripts/hub.sh export      # Export JSON, MD, SARIF & HTML to ./reports/
bash ./scripts/hub.sh mcp         # Start read-only MCP server
bash ./scripts/hub.sh mobile-lab  # Build & launch optional mobile-lab container
```

### Docker & Docker Compose
```bash
# Web GUI (host-bound to http://127.0.0.1:8080 only)
docker compose up --build -d

# One-off CLI scan against any local Android project
docker build -t appsec-hunter:local .
docker run --rm -v "$(pwd):/workspace:ro" appsec-hunter:local scan /workspace --no-color

# Optional Mobile Lab container
docker compose --profile mobile-lab build mobile-lab
docker compose --profile mobile-lab run --rm mobile-lab
```

### Windows (PowerShell)
```powershell
git clone https://github.com/husainH1/appsec-hunter.git
cd appsec-hunter

# Interactive hub (auto-builds bin\appsec-hunter.exe)
.\scripts\hub.ps1

# Or direct shortcuts
.\scripts\hub.ps1 -Action scan -Project .\examples\sample-android-app
.\scripts\hub.ps1 -Action gui -Project .\examples\sample-android-app -Port 8080
.\scripts\hub.ps1 -Action mobile-lab
```

---

## Optional Mobile Security Lab

The `mobile-lab` profile stays completely separate from the lightweight non-root Alpine scanner image:

```bash
# Build & launch a named container (convenient for docker cp)
docker build -f Dockerfile.mobile-lab -t appsec-hunter-mobile-lab:local .
docker run --name android-lab --net host -it appsec-hunter-mobile-lab:local

# Copy authorized APKs into the lab
docker cp ./apks android-lab:/root/apks

# Inside the container
adb devices
update-mobile-tools
```

> **Antigravity Skill:** If you use Antigravity, the repository includes [`.agents/skills/mobile-pentesting-setup/SKILL.md`](.agents/skills/mobile-pentesting-setup/SKILL.md) with the complete companion lab workflow.

---

## CLI Reference

```bash
./bin/appsec-hunter doctor
./bin/appsec-hunter adapters
./bin/appsec-hunter scan ./my-android-app
./bin/appsec-hunter scan ./my-android-app --adapters bash-hygiene,gitleaks
./bin/appsec-hunter scan ./my-android-app --format sarif --out report.sarif --fail-on high
./bin/appsec-hunter scan ./my-android-app --format html --out reports/audit.html
./bin/appsec-hunter serve --project ./my-android-app --port 8080
./bin/appsec-hunter explain MG-002 --project ./examples/sample-android-app
./bin/appsec-hunter mcp serve --project ./my-android-app
./bin/appsec-hunter version
```

---

## Project Structure

```text
appsec-hunter/
├── .agents/skills/mobile-pentesting-setup/  # Antigravity workflow skill
├── assets/
│   ├── banner.svg                           # v0.3 repository banner
│   └── demo.svg                             # Animated terminal walkthrough
├── cmd/appsec-hunter/                       # CLI entrypoint (v0.3.0)
├── config/adapters.json                     # Declarative defensive adapter registry
├── docs/
│   └── INSTALL.md                           # Complete public installation guide
├── examples/sample-android-app/             # Harmless fixture for instant testing
├── internal/
│   ├── adapters/                            # Safe exec.Command orchestrator & JSON parsers
│   ├── ai/                                  # Opt-in Ollama / Gemini / OpenAI advisor
│   ├── mcp/                                 # Read-only stdio JSON-RPC 2.0 MCP server
│   ├── model/                               # Unified types, scoring & MASVS domain metrics
│   ├── report/                              # Table, JSON, Markdown, SARIF 2.1.0 & HTML exporters
│   ├── scanner/                             # Built-in XML, network config, Gradle & secret checks
│   └── server/                              # Loopback Web GUI + REST API (/api/mobile-lab)
├── scripts/
│   ├── hub.sh                               # Styled Linux/macOS interactive hub
│   ├── hub.ps1                              # Windows PowerShell hub
│   ├── install.sh                           # Local build helper
│   ├── doctor.sh                            # Environment checker (core + mobile-lab)
│   ├── hygiene-check.sh                     # Bash CI preflight checks (JSON)
│   └── mobile-tools-update.sh               # Installer/updater for optional mobile-lab tools
├── Dockerfile                               # Minimal non-root Alpine image
├── Dockerfile.mobile-lab                    # Optional Ubuntu 24.04 Android security lab
├── docker-compose.yml                       # web + cli + mobile-lab profiles
└── Makefile                                 # build / test / vet / run-sample / serve-sample
```

---

## Troubleshooting

| Issue | Fix |
| :--- | :--- |
| `go: command not found` | Install Go 1.22+ (see [`docs/INSTALL.md`](docs/INSTALL.md)) or run via Docker. |
| `permission denied` on `scripts/*.sh` | Run `chmod +x scripts/*.sh` or execute with `bash ./scripts/hub.sh`. |
| Port `8080` already in use | Use another port: `./bin/appsec-hunter serve --port 9090` or `APPSEC_HUNTER_PORT=9090 bash ./scripts/hub.sh gui`. |
| Adapters show `UNAVAILABLE` | Optional tools (`semgrep`, `gitleaks`, `trivy`, `osv-scanner`) are not required for the built-in engine. Install only what you need. |
| Windows blocks `.\scripts\hub.ps1` | Run `powershell -ExecutionPolicy Bypass -File .\scripts\hub.ps1`. |
| `adb devices` empty in Mobile Lab | Start `adb start-server` on the host first, check USB debugging, and pass `--net host`. |
| `ollama unreachable` during `explain` | Start `ollama serve`, pull a model (`ollama pull qwen2.5-coder:7b`), or verify `OLLAMA_HOST`. |

---

## Scope, Ethics & Attribution

- Use **AppSec Hunter** and the optional **mobile-lab** container strictly on **authorized** Android applications, source repositories, and bug bounty targets within scope.
- **Core AppSec Hunter** is released under the [MIT License](LICENSE) — maintained by **M.husain ([`@husainH1`](https://github.com/husainH1))**.
- The optional **`Dockerfile.mobile-lab`** and **`scripts/mobile-tools-update.sh`** are adapted from [mateofumis/mobile-pentesting-setup](https://github.com/mateofumis/mobile-pentesting-setup) by Mateo Fumis (**Apache License 2.0**).
