<div align="center">

![AppSec Hunter Banner](assets/banner.svg)

# AppSec Hunter

**Unified Defensive Android Source-Config & OWASP MASVS Security Orchestrator**

Run all your defensive Android static checks, dependency SCA scans, secret hygiene audits, local Web GUI, and read-only AI MCP server from **one command** on **Linux**, **Docker**, or **Windows**.

[![Go](https://img.shields.io/badge/Go-1.24-00ADD8?style=for-the-badge&logo=go&logoColor=white)](https://go.dev/)
[![Bash](https://img.shields.io/badge/Bash-5.x-4EAA25?style=for-the-badge&logo=gnubash&logoColor=white)](https://www.gnu.org/software/bash/)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?style=for-the-badge&logo=docker&logoColor=white)](#2-docker--docker-compose)
[![Windows](https://img.shields.io/badge/Windows-PowerShell-5391FE?style=for-the-badge&logo=powershell&logoColor=white)](#3-windows-powershell)
[![License: MIT](https://img.shields.io/badge/License-MIT-00e5a0?style=for-the-badge)](LICENSE)

</div>

---

## Live Install & Quick Start Walkthrough

<div align="center">
  <img src="assets/demo.svg" alt="AppSec Hunter Animated Terminal Walkthrough" width="100%" />
</div>

---

## Why AppSec Hunter?

Instead of switching across separate terminals for every static check, **AppSec Hunter** orchestrates defensive open-source analyzers under **one zero-dependency Go binary** and **one-command launcher scripts**:

- **Built-in Go Static Engine** — parses `AndroidManifest.xml`, `network_security_config.xml`, `build.gradle` / `build.gradle.kts`, and `.properties`/`.env` files for **OWASP MASVS v2.1** misconfigurations.
- **Unified Defensive Tool Adapters** — auto-detects and runs installed open-source tools (`Semgrep CE`, `Gitleaks`, `Trivy FS`, `OSV-Scanner`, and built-in `Bash Hygiene Pack`) via safe `exec.Command` (no shell injection).
- **One-Command Hub Launchers** — interactive terminal menu for **Linux/macOS** ([`scripts/hub.sh`](scripts/hub.sh)) and **Windows PowerShell** ([`scripts/hub.ps1`](scripts/hub.ps1)).
- **Docker Ready** — multi-stage non-root Alpine container (`Dockerfile` + `docker-compose.yml`).
- **Local Loopback Web GUI** — responsive dashboard bound strictly to `127.0.0.1` on the host.
- **Opt-In AI Remediation Advisor** — local offline **Ollama** or BYO env keys (`GEMINI_API_KEY` / `OPENAI_API_KEY`) with secret redaction.
- **Read-Only MCP Server** — `stdio` JSON-RPC 2.0 server with path-traversal protection.
- **5 Export Formats** — ANSI Table, JSON, Markdown, **SARIF 2.1.0**, and standalone HTML.

> **Scope & Ethics:** The core **AppSec Hunter** binary is a defensive source-configuration & CI/CD security orchestrator. For authorized APK inspection and OWASP MASTG runtime testing, an optional Ubuntu 24.04 companion lab is available behind the opt-in [`mobile-lab`](#4-optional-mobile-security-lab-mobile-lab-profile) Docker profile.

---

## Installation

### 1. Linux / macOS (One-Command Hub)

```bash
git clone https://github.com/husainH1/appsec-hunter.git
cd appsec-hunter
chmod +x scripts/*.sh
bash ./scripts/install.sh

# Launch the interactive single-terminal hub:
bash ./scripts/hub.sh
```

Direct one-shot shortcuts:
```bash
bash ./scripts/hub.sh doctor      # Check environment, adapters & optional mobile-lab tools
bash ./scripts/hub.sh scan        # Run unified scan on sample app
bash ./scripts/hub.sh gui         # Start Web GUI at http://127.0.0.1:8080
bash ./scripts/hub.sh export      # Export JSON, MD, SARIF & HTML to ./reports/
bash ./scripts/hub.sh mcp         # Start read-only MCP server
bash ./scripts/hub.sh mobile-lab  # Build & launch optional mobile-lab container
```

### 2. Docker & Docker Compose

Run everything in a clean, non-root container without installing Go locally:

```bash
# Build & launch Web GUI (host-bound to http://127.0.0.1:8080 only)
docker compose up --build -d

# View container logs
docker compose logs -f web

# Run a one-off CLI scan against any local project directory
docker compose --profile cli run --rm cli scan /workspace/examples/sample-android-app --no-color

# Or scan your own Android source project directly with docker run
docker build -t appsec-hunter:local .
docker run --rm -v "$(pwd):/workspace:ro" appsec-hunter:local scan /workspace --no-color

# Stop the Web GUI container
docker compose down
```

### 3. Windows (PowerShell)

```powershell
git clone https://github.com/husainH1/appsec-hunter.git
cd appsec-hunter

# Interactive hub (auto-builds bin\appsec-hunter.exe on first run)
.\scripts\hub.ps1

# Or pass an action directly
.\scripts\hub.ps1 -Action scan -Project .\examples\sample-android-app
.\scripts\hub.ps1 -Action gui -Project .\examples\sample-android-app -Port 8080
.\scripts\hub.ps1 -Action export -Project .\examples\sample-android-app
.\scripts\hub.ps1 -Action mobile-lab
```

### 4. Optional Mobile Security Lab (`mobile-lab` profile)

Adapted from [mateofumis/mobile-pentesting-setup](https://github.com/mateofumis/mobile-pentesting-setup) (Apache License 2.0), the optional `mobile-lab` container keeps the core Alpine scanner image minimal while bundling Android testing utilities for **authorized** assessments:

- **APK & Static Inspection:** `apktool`, `jadx`, `jadx-gui`, `aapt`, `apksigner`, `zipalign`, `openjdk-21`
- **Dynamic & Runtime Analysis (Python venv `/root/mobile-setup-ubuntu`):** `frida`, `frida-tools`, `objection`, `fridadownloader`, `drozer`
- **Device & Shell Utilities:** `adb` (USB & wireless), `oh-my-zsh`, and `update-mobile-tools` ([`scripts/mobile-tools-update.sh`](scripts/mobile-tools-update.sh))
- **Antigravity Skill:** [`.agents/skills/mobile-pentesting-setup/SKILL.md`](.agents/skills/mobile-pentesting-setup/SKILL.md)

```bash
# Build & launch via Docker Compose profile
docker compose --profile mobile-lab build mobile-lab
docker compose --profile mobile-lab run --rm mobile-lab

# Or build & run a named container (convenient for docker cp)
docker build -f Dockerfile.mobile-lab -t appsec-hunter-mobile-lab:local .
docker run --name android-lab --net host -it appsec-hunter-mobile-lab:local

# Copy authorized APKs into the container
docker cp ./apks android-lab:/root/apks

# Inside the container: check ADB devices & update tools
adb devices
update-mobile-tools
```


---

## CLI Reference

```bash
# Environment diagnostics
./bin/appsec-hunter doctor
./bin/appsec-hunter adapters

# Scan any Android source project (flags work before or after path)
./bin/appsec-hunter scan ./my-android-app
./bin/appsec-hunter scan ./my-android-app --adapters bash-hygiene,gitleaks
./bin/appsec-hunter scan ./my-android-app --format sarif --out report.sarif --fail-on high
./bin/appsec-hunter scan ./my-android-app --format html --out reports/audit.html

# Start local Web GUI
./bin/appsec-hunter serve --project ./my-android-app --port 8080

# Opt-in AI explanation (offline Ollama default)
export APPSEC_HUNTER_AI_PROVIDER=ollama
export OLLAMA_HOST=http://127.0.0.1:11434
export APPSEC_HUNTER_AI_MODEL=qwen2.5-coder:7b
./bin/appsec-hunter explain MG-002 --project ./examples/sample-android-app

# Start read-only MCP server
./bin/appsec-hunter mcp serve --project ./my-android-app
```

---

## Customizing Adapters (`config/adapters.json`)

Edit [`config/adapters.json`](config/adapters.json) to enable/disable adapters or register additional defensive JSON linters using `{{TARGET}}` as the placeholder for the target project directory.

---

## Architecture

```text
appsec-hunter/
├── .agents/skills/
│   └── mobile-pentesting-setup/ # Antigravity skill for optional mobile-lab workflow
├── assets/
│   ├── banner.svg              # Repository banner
│   └── demo.svg                # Animated terminal install/usage walkthrough
├── cmd/appsec-hunter/          # CLI entrypoint
├── config/adapters.json        # Declarative defensive adapter registry
├── examples/sample-android-app/# Harmless XML/Gradle fixture for instant testing
├── internal/
│   ├── adapters/               # Safe exec.Command orchestrator & JSON normalizers
│   ├── ai/                     # Opt-in Ollama / Gemini / OpenAI advisor + redactor
│   ├── mcp/                    # Read-only stdio JSON-RPC 2.0 MCP server
│   ├── model/                  # Unified types & scoring engine
│   ├── report/                 # Table, JSON, Markdown, SARIF 2.1.0 & HTML exporters
│   ├── scanner/                # Built-in XML, network config, Gradle & hygiene rules
│   └── server/                 # Loopback Web GUI server + embedded static dashboard
├── scripts/
│   ├── hub.sh                  # Linux/macOS one-command interactive hub
│   ├── hub.ps1                 # Windows PowerShell one-command hub
│   ├── install.sh              # Build helper
│   ├── doctor.sh               # Environment checker (core + optional mobile-lab tools)
│   ├── hygiene-check.sh        # Bash CI preflight checks (JSON output)
│   └── mobile-tools-update.sh  # Installer/updater for optional mobile-lab tools
├── Dockerfile                  # Multi-stage non-root Alpine container
├── Dockerfile.mobile-lab       # Optional Ubuntu 24.04 Android security lab container
├── docker-compose.yml          # Loopback Web GUI + cli + optional mobile-lab profiles
└── Makefile                    # build / test / vet / run-sample / serve-sample
```

---

## Troubleshooting

| Issue | Fix |
| :--- | :--- |
| `go: command not found` | Install Go 1.22+ (or use Docker: `docker compose up --build`). Verify with `go version`. |
| `permission denied` on `scripts/*.sh` | Run `chmod +x scripts/*.sh` or execute via `bash ./scripts/hub.sh`. |
| `address already in use` on port `8080` | Run on another port: `./bin/appsec-hunter serve --port 9090` or `APPSEC_HUNTER_PORT=9090 bash ./scripts/hub.sh gui`. |
| Web GUI unreachable from host in Docker | Ensure `docker-compose.yml` uses `--host 0.0.0.0` inside the container while mapping `127.0.0.1:8080:8080` on the host. |
| `docker: permission denied` on Linux | Add your user to the `docker` group (`sudo usermod -aG docker $USER`) and re-login, or run with `sudo docker ...`. |
| Adapter shows `UNAVAILABLE` | Optional tools (`semgrep`, `gitleaks`, `trivy`, `osv-scanner`) are not required for the built-in engine. Install only what you need and run `./bin/appsec-hunter doctor`. |
| Windows blocks `.\scripts\hub.ps1` | Run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` or invoke `powershell -ExecutionPolicy Bypass -File .\scripts\hub.ps1`. |
| `ollama unreachable` during `explain` | Start `ollama serve`, pull your model (`ollama pull qwen2.5-coder:7b`), or verify `OLLAMA_HOST`. |

---

## License

MIT License — maintained by **M.husain ([`@husainH1`](https://github.com/husainH1))**.
