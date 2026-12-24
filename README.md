<div align="center">

![AppSec Hunter v0.6 Banner](assets/banner.svg)

# AppSec Hunter

**Structured Android & iOS Defensive AppSec Pipeline — Drag-Drop Web GUI, 56-Control OWASP MASVS Checklist & Static Adapters**

Launch one command on Linux, macOS, Windows, or Docker. Drag and drop your mobile source `.zip` (up to 150 MB) in the browser to run a **6-stage defensive AppSec pipeline** — Intake → Config Audit → Static Source & Adapters → MASVS Checklist → Remediation Plan → Executive Report Export.

[![Release](https://img.shields.io/badge/Release-v0.6.0-00e5a0?style=for-the-badge)](https://github.com/husainH1/appsec-hunter)
[![Go](https://img.shields.io/badge/Go-1.24-00ADD8?style=for-the-badge&logo=go&logoColor=white)](https://go.dev/)
[![OWASP MASVS](https://img.shields.io/badge/OWASP-MASVS%20v2.1-22d3ee?style=for-the-badge)](https://mas.owasp.org/MASVS/)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?style=for-the-badge&logo=docker&logoColor=white)](docs/INSTALL.md#4-docker--docker-compose)
[![Windows](https://img.shields.io/badge/Windows-PowerShell-5391FE?style=for-the-badge&logo=powershell&logoColor=white)](docs/INSTALL.md#3-windows-1011-powershell)
[![License: MIT](https://img.shields.io/badge/License-MIT-a78bfa?style=for-the-badge)](LICENSE)

[Quick Start](#quick-start) • [6-Stage Pipeline](#6-stage-defensive-pipeline) • [Full Installation Guide](docs/INSTALL.md) • [Features & Tools](#features--included-tools) • [CLI Reference](#cli-reference) • [Troubleshooting](#troubleshooting)

</div>

---

## Live Install & Quick Start Walkthrough

<div align="center">
  <img src="assets/demo.svg" alt="AppSec Hunter Animated Terminal Walkthrough" width="100%" />
</div>

---

## 6-Stage Defensive Pipeline

Every CLI scan or Web UI drag-and-drop upload runs automatically through a structured workflow:

```mermaid
flowchart LR
  S1["1. Intake & Scope"] --> S2["2. Manifest & Config Audit"]
  S2 --> S3["3. Static Source & Adapters"]
  S3 --> S4["4. 56-Control MASVS Checklist"]
  S4 --> S5["5. Remediation Plan"]
  S5 --> S6["6. Executive Report Export"]
```

- **Interactive `Pipeline` Tab** — displays completion status, metrics, and one-click navigation straight to each stage's findings/controls/exports.
- **Session Scan History (`GET /api/history`)** — tracks recent scans and uploads inside the Web UI for quick score comparison.
- **Clean, Lightweight Core** — no bloated companion container; runs entirely from a single zero-dependency Go binary (or minimal non-root Alpine Docker image).

---

## Features & Included Tools

### 1. Built-in Static Engine (Android + iOS, Zero External Dependencies)

| Target File | Checks (Rule IDs) |
| :--- | :--- |
| `AndroidManifest.xml` | `MG-001` `debuggable`, `MG-002` `usesCleartextTraffic`, `MG-003` `allowBackup`, `MG-006` missing `networkSecurityConfig`, `MG-007` exported components without permission, `MG-012` sensitive permissions |
| `network_security_config.xml` | `MG-004` release `<base-config>` cleartext traffic, `MG-005` user-added CAs trusted in release |
| `build.gradle` / `.kts` | `MG-008` `targetSdk < 34`, `MG-008-MIN` `minSdk < 23`, `MG-009` release `debuggable true`, `MG-010` `minifyEnabled false`, `MG-011` dynamic `+` deps |
| `.properties` / `.env` | `MG-013` hardcoded credentials (auto-redacted), `MG-013-PH` placeholder warnings |
| `*.kt` / `*.java` | `MG-020`–`MG-040` sensitive logs, world modes, `SharedPreferences`/`FLAG_SECURE`, WebView JS/bridge/file access, `ObjectInputStream`, `PendingIntent`, raw SQL concat, weak crypto/hashes, hardcoded `SecretKeySpec`, `Random`, `AndroidKeyStore`, TLS trust-all / hostname verifier / SSL `proceed()`, pinning, JWT `none`, `BiometricPrompt`, integrity checks |
| `Info.plist` / `*.entitlements` | `IOS-001`–`IOS-005` ATS (`NSAllowsArbitraryLoads`, WebContent), `UIFileSharingEnabled`, custom URL schemes, `get-task-allow` |
| `*.swift` / `*.m` | `IOS-006`–`IOS-011` `NSLog`/`print` secrets, weak CommonCrypto, `UserDefaults` secrets, `UIWebView`, Keychain/`LAContext`, hardcoded credentials |

### 2. Integrated Defensive Tool Adapters (`config/adapters.json`)
Auto-detected and executed safely via `exec.Command` (no shell interpolation):

| Adapter | Category | Purpose |
| :--- | :--- | :--- |
| **Semgrep CE** | Source SAST | Static code analysis across Kotlin, Java, Swift, and XML |
| **Gitleaks** | Secret Hygiene | Detects committed API keys, tokens, and secrets (`--redact`) |
| **Trivy FS** | SCA & Misconfig | Scans lockfiles/configs for known CVEs and IaC issues |
| **OSV-Scanner** | Dependency SCA | Google's vulnerability scanner backed by `osv.dev` |
| **Bash Hygiene Pack** | CI Preflight | Built-in [`scripts/hygiene-check.sh`](scripts/hygiene-check.sh) checking `.gitignore` secret exclusions & network config presence |

### 3. Web GUI & Platform Capabilities
- **7-Tab Loopback Web GUI (`127.0.0.1:8080`):** `Dashboard`, `Upload App` (drag & drop `.zip` up to 150 MB), `Pipeline` (6 stages + Session History), `Checklist` (38 Android + 18 iOS controls), `Adapters`, `Config Check` (with sample presets), and `Exports`.
- **5 Export Formats:** ANSI Table, JSON, Markdown, **SARIF 2.1.0**, and standalone HTML (with checklist coverage tables & `--fail-on high|medium|low` CI gate).
- **Opt-in AI Remediation Advisor:** Offline **Ollama** default or BYO env keys (`GEMINI_API_KEY` / `OPENAI_API_KEY`) with secret redaction.
- **Read-Only MCP Server:** `stdio` JSON-RPC 2.0 server with path-traversal protection.

---

## Quick Start

> For step-by-step instructions covering Linux, macOS, Windows, Docker, optional adapters, AI/Ollama, and MCP setup, see the **[Complete Installation Guide → `docs/INSTALL.md`](docs/INSTALL.md)**.

### Linux / macOS (One-Command Web UI)
```bash
git clone https://github.com/husainH1/appsec-hunter.git
cd appsec-hunter
chmod +x scripts/*.sh
bash ./scripts/install.sh

# Launch the Web GUI & backend pipeline (http://127.0.0.1:8080)
bash ./scripts/hub.sh gui

# Or open the interactive hub menu (options 0–7)
bash ./scripts/hub.sh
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
│   └── demo.svg                   # Animated terminal walkthrough
├── cmd/appsec-hunter/             # CLI entrypoint (v0.6.0)
├── config/adapters.json           # Declarative defensive adapter registry
├── docs/
│   └── INSTALL.md                 # Complete public installation guide
├── examples/sample-android-app/   # Harmless fixture for instant testing
├── internal/
│   ├── adapters/                  # Safe exec.Command orchestrator & JSON parsers
│   ├── ai/                        # Opt-in Ollama / Gemini / OpenAI advisor
│   ├── checklist/                 # 56-control Android + iOS MASVS checklist engine
│   ├── mcp/                       # Read-only stdio JSON-RPC 2.0 MCP server
│   ├── model/                     # Unified types, scoring, history & pipeline models
│   ├── pipeline/                  # 6-stage defensive AppSec pipeline builder
│   ├── report/                    # Table, JSON, Markdown, SARIF 2.1.0 & HTML exporters
│   ├── scanner/                   # XML, Gradle, Kotlin/Java & iOS plist/Swift checks
│   └── server/                    # Loopback Web GUI, /api/upload & /api/history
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
| Port `8080` already in use | Use another port: `./bin/appsec-hunter serve --port 9090` or `APPSEC_HUNTER_PORT=9090 bash ./scripts/hub.sh gui`. |
| Adapters show `UNAVAILABLE` | Optional tools (`semgrep`, `gitleaks`, `trivy`, `osv-scanner`) are not required for the built-in engine. |
| Windows blocks `.\scripts\hub.ps1` | Run `powershell -ExecutionPolicy Bypass -File .\scripts\hub.ps1`. |
| `ollama unreachable` during `explain` | Start `ollama serve`, pull a model (`ollama pull qwen2.5-coder:7b`), or verify `OLLAMA_HOST`. |

---

## Scope & License

**AppSec Hunter** is strictly a **defensive source-code and configuration security orchestrator** for authorized Android and iOS projects. It does not perform binary decompilation, runtime hooking, exploit generation, or security-control bypasses.

Released under the [MIT License](LICENSE) — maintained by **M.husain ([`@husainH1`](https://github.com/husainH1))**.
