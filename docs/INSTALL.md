# AppSec Hunter — Complete Installation Guide

Welcome! This step-by-step guide helps anyone install and run **AppSec Hunter v0.6.0** (Android & iOS static checks, 6-stage defensive AppSec pipeline, 56-control OWASP MASVS checklist, drag-and-drop Web GUI, and optional static adapters) on **Linux**, **macOS**, **Windows**, or **Docker**.

> **Only have 60 seconds?** Jump straight to [Docker & Docker Compose](#4-docker--docker-compose) — zero local Go setup required.

---

## Prerequisites

| Requirement | Needed For | Notes |
| :--- | :--- | :--- |
| **Git** | All methods | To clone the repository |
| **Go 1.22+** *(1.24 recommended)* | Native Linux / macOS / Windows builds | Not required if using Docker |
| **Bash 4+** | Linux / macOS scripts (`hub.sh`, `doctor.sh`) | Included by default on Linux/macOS |
| **Docker & Docker Compose** | Containerized scanner & Web GUI | Recommended for clean isolation |
| **Semgrep / Gitleaks / Trivy / OSV-Scanner** | Optional static adapters | Built-in Go scanner works without them |
| **Ollama** *(or API key)* | Optional AI explanations (`explain`) | Completely opt-in |

---

## 1. Linux (Ubuntu / Debian / Kali / Fedora / Arch)

### Step 1: Install Git & Go (if not already installed)
```bash
# Ubuntu / Debian / Kali
sudo apt-get update && sudo apt-get install -y git golang-go bash

# Fedora
sudo dnf install -y git golang bash

# Arch Linux
sudo pacman -S --needed git go bash

# Verify
go version
```

### Step 2: Clone, Build & Launch Web UI (One Command)
```bash
git clone https://github.com/husainH1/appsec-hunter.git
cd appsec-hunter
chmod +x scripts/*.sh
bash ./scripts/install.sh

# Launch the Web GUI (opens backend pipeline on http://127.0.0.1:8080)
bash ./scripts/hub.sh gui
```

Open **`http://127.0.0.1:8080`** in your browser → click **`Upload App`** → drag and drop your Android or iOS source **`.zip`** (up to 150 MB). All 6 pipeline stages execute automatically in the backend and display results in **`Pipeline`**, **`Dashboard`**, **`Checklist`**, and **`Exports`**.

### Step 3: Verify Installation
```bash
./bin/appsec-hunter version
bash ./scripts/doctor.sh
```

---

## 2. macOS

```bash
brew install git go
git clone https://github.com/husainH1/appsec-hunter.git
cd appsec-hunter
chmod +x scripts/*.sh
bash ./scripts/install.sh
bash ./scripts/hub.sh gui
```

---

## 3. Windows 10/11 (PowerShell)

```powershell
winget install --id Git.Git -e
winget install --id GoLang.Go -e
# Restart PowerShell, then:
git clone https://github.com/husainH1/appsec-hunter.git
cd appsec-hunter
.\scripts\hub.ps1 -Action gui -Port 8080
```

If PowerShell blocks script execution:
```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
# Or one-time bypass:
powershell -ExecutionPolicy Bypass -File .\scripts\hub.ps1 -Action gui -Port 8080
```

---

## 4. Docker & Docker Compose

No Go installation needed — the container is a minimal, **non-root Alpine** image.

```bash
git clone https://github.com/husainH1/appsec-hunter.git
cd appsec-hunter

# Build and start Web GUI in background (bound strictly to 127.0.0.1:8080)
docker compose up --build -d

# Stop when done
docker compose down
```

One-off CLI scan against any local project:
```bash
docker build -t appsec-hunter:local .
docker run --rm -v "/path/to/my-app:/workspace:ro" \
  appsec-hunter:local scan /workspace --no-color
```

---

## 5. Installing Optional Static Adapters

AppSec Hunter automatically detects and runs any of these defensive tools if present on `PATH`:

| Tool | Quick Install Example |
| :--- | :--- |
| **Semgrep CE** | `pipx install semgrep` (or `pip install semgrep`) |
| **Gitleaks** | `brew install gitleaks` / `go install github.com/gitleaks/gitleaks/v8@latest` |
| **Trivy FS** | `brew install trivy` / see [Trivy install docs](https://aquasecurity.github.io/trivy/) |
| **OSV-Scanner** | `go install github.com/google/osv-scanner/cmd/osv-scanner@latest` |

Verify detection with `./bin/appsec-hunter doctor` and `./bin/appsec-hunter adapters`.

---

## 6. Opt-In AI Remediation Advisor

By default, AppSec Hunter makes **zero** external network calls.

```bash
# Local Offline Ollama
ollama serve
ollama pull qwen2.5-coder:7b
export APPSEC_HUNTER_AI_PROVIDER=ollama
export OLLAMA_HOST=http://127.0.0.1:11434
export APPSEC_HUNTER_AI_MODEL=qwen2.5-coder:7b
./bin/appsec-hunter explain MG-002 --project ./examples/sample-android-app
```

---

## 7. Read-Only MCP Server Integration

```json
{
  "mcpServers": {
    "appsec-hunter": {
      "command": "/absolute/path/to/appsec-hunter/bin/appsec-hunter",
      "args": ["mcp", "serve", "--project", "/absolute/path/to/your-app"]
    }
  }
}
```

---

## 8. Verification & Uninstall

```bash
# Verify
bash -n scripts/*.sh
go vet ./...
go test -v ./...
make build

# Uninstall
rm -rf bin/ reports/
docker compose down --rmi local
```
