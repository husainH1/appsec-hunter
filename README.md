<div align="center">

![AppSec Hunter v0.7 Banner](assets/banner.svg)

# AppSec Hunter

**Simple, Defensive Android & iOS Source-Code & OWASP MASVS v2.1 Auditor**

Run one Go binary from the **Linux/macOS/Windows CLI**, **Docker**, or a **local Web GUI (`127.0.0.1:8080`)** to audit mobile source code, configs, and dependencies — zero bloated runtime required.

[![Release](https://img.shields.io/badge/Release-v0.7.0-00e5a0?style=for-the-badge)](https://github.com/husainH1/appsec-hunter)
[![Go](https://img.shields.io/badge/Go-1.24-00ADD8?style=for-the-badge&logo=go&logoColor=white)](https://go.dev/)
[![OWASP MASVS](https://img.shields.io/badge/OWASP-MASVS%20v2.1-22d3ee?style=for-the-badge)](https://mas.owasp.org/MASVS/)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?style=for-the-badge&logo=docker&logoColor=white)](docs/INSTALL.md#4-docker--docker-compose)
[![License: MIT](https://img.shields.io/badge/License-MIT-a78bfa?style=for-the-badge)](LICENSE)

[Quick Start](#quick-start) • [What's Included](#whats-included) • [CLI Reference](#cli-reference) • [Install Guide](docs/INSTALL.md) • [Scope](#scope--license)

</div>

---

## Live Terminal Walkthrough

<div align="center">
  <img src="assets/demo.svg" alt="AppSec Hunter Animated Terminal Walkthrough" width="100%" />
</div>

---

## What's Included

### Built-in (always works, zero extra installs)

| Component | What It Covers |
| :--- | :--- |
| **Android Static Checks** | `AndroidManifest.xml`, `network_security_config.xml`, `build.gradle(.kts)`, `.properties` / `.env`, `*.kt`, `*.java` (`MG-001`–`MG-040`) |
| **iOS Static Checks** | `Info.plist`, `*.entitlements`, `*.swift`, `*.m` (`IOS-001`–`IOS-011`) |
| **OWASP MASVS Checklist** | 56 controls (38 Android + 18 iOS) mapped automatically with manual review guidance |
| **6-Stage Pipeline** | Intake → Config Audit → Static Source & Adapters → MASVS Checklist → Remediation Plan → Export |
| **Bash Hygiene Pack** | [`scripts/hygiene-check.sh`](scripts/hygiene-check.sh) — checks `.gitignore` secret exclusions & network config presence |
| **TLS & Pinning Audit** | [`scripts/check-tls-pinning.sh`](scripts/check-tls-pinning.sh) + [`.agents/skills/tls-pinning-audit/`](.agents/skills/tls-pinning-audit/SKILL.md) — defensive Android/iOS pinning, backup-pin, expiration & ATS checks (read-only, no bypasses) |
| **Local Web GUI** | Loopback-only (`127.0.0.1:8080`) dashboard with drag-and-drop `.zip` source upload (up to 150 MB) |
| **Report Exports** | CLI Table, JSON, Markdown, **SARIF 2.1.0**, and standalone HTML (`--fail-on high|medium|low`) |
| **Read-Only MCP Server** | `stdio` JSON-RPC 2.0 server with path-traversal protection |

### Optional External Adapters ([`config/adapters.json`](config/adapters.json))

These tools are **not bundled** inside the binary or Docker image. AppSec Hunter detects them on `PATH` and runs them automatically via safe `exec.Command` (no shell interpolation):

| Adapter | Purpose | Notes |
| :--- | :--- | :--- |
| **Semgrep CE** (`semgrep`) | Source SAST (Kotlin/Java/Swift/XML) | Runs with `--metrics=off --disable-version-check` |
| **Gitleaks** (`gitleaks`) | Secret scanning | Runs with `--redact --no-banner` |
| **Trivy FS** (`trivy`) | Lockfile CVEs & misconfigurations | Parses both `Vulnerabilities` and `Misconfigurations` |
| **OSV-Scanner** (`osv-scanner`) | Dependency vulnerabilities (`osv.dev`) | Runs recursively (`scan source -r`) |
| **Ollama / BYO AI** | Optional `explain` remediation advisor | Defaults to local `127.0.0.1:11434`; redacts secrets & bearer tokens |

---

## Quick Start

### Linux / macOS

```bash
git clone https://github.com/husainH1/appsec-hunter.git
cd appsec-hunter
chmod +x scripts/*.sh
bash ./scripts/install.sh

# CLI scan on the included sample app
./bin/appsec-hunter scan ./examples/sample-android-app

# Launch Web GUI on http://127.0.0.1:8080
bash ./scripts/hub.sh gui
```

### Docker

```bash
# Start Web GUI on http://127.0.0.1:8080
docker compose up --build -d

# One-off CLI scan
docker build -t appsec-hunter:local .
docker run --rm -v "$(pwd):/workspace:ro" appsec-hunter:local scan /workspace --no-color
```

### Windows (PowerShell)

```powershell
git clone https://github.com/husainH1/appsec-hunter.git
cd appsec-hunter
.\scripts\hub.ps1 -Action gui -Port 8080
```

> Full instructions and optional adapter setup: [`docs/INSTALL.md`](docs/INSTALL.md).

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
├── cmd/appsec-hunter/       # CLI entrypoint (v0.7.0)
├── config/adapters.json     # Optional external adapter definitions
├── docs/INSTALL.md          # Linux, macOS, Windows & Docker guide
├── examples/sample-android-app/
├── internal/
│   ├── adapters/            # Safe exec.Command runner & JSON parsers
│   ├── ai/                  # Opt-in Ollama / Gemini / OpenAI advisor
│   ├── checklist/           # 56-control Android + iOS MASVS checklist
│   ├── mcp/                 # Read-only stdio JSON-RPC 2.0 MCP server
│   ├── model/               # Findings, scoring & pipeline models
│   ├── pipeline/            # Shared scan executor & 6-stage builder
│   ├── report/              # Table, JSON, Markdown, SARIF & HTML exporters
│   ├── scanner/             # Android & iOS static source/config rules
│   └── server/              # Loopback Web GUI, /api/upload & /api/history
└── scripts/                 # hub.sh, hub.ps1, install.sh, doctor.sh, hygiene-check.sh
```

---

## Verify Locally

```bash
bash -n scripts/*.sh
go vet ./...
go test ./...
make build
```

---

## Scope & License

**AppSec Hunter** is strictly a **defensive source-code and configuration security auditor** for authorized Android and iOS repositories. It **does not** decompile compiled APKs/IPAs, perform runtime hooking, generate exploits, or bypass security controls.

MIT License — maintained by **M.husain ([`@husainH1`](https://github.com/husainH1))**.
