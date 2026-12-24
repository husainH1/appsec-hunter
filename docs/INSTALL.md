# AppSec Hunter — Complete Installation Guide

Welcome! This step-by-step guide helps anyone install and run **AppSec Hunter v0.5.0** (Android & iOS static checks, 56-control OWASP MASVS checklist, drag-and-drop Web GUI, optional static adapters, and optional Mobile Security Lab) on **Linux**, **macOS**, **Windows**, or **Docker**.

> **Only have 60 seconds?** Jump straight to [Docker & Docker Compose](#4-docker--docker-compose) — zero local Go setup required.

---

## Prerequisites

| Requirement | Needed For | Notes |
| :--- | :--- | :--- |
| **Git** | All methods | To clone the repository |
| **Go 1.22+** *(1.24 recommended)* | Native Linux / macOS / Windows builds | Not required if using Docker |
| **Bash 4+** | Linux / macOS scripts (`hub.sh`, `doctor.sh`) | Included by default on Linux/macOS |
| **Docker & Docker Compose** | Containerized scanner & optional `mobile-lab` | Recommended for isolated toolchains |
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
*(If your distro ships Go older than 1.22, download the latest binary from https://go.dev/dl/ or run via [Docker](#4-docker--docker-compose).)*

### Step 2: Clone & Build
```bash
git clone https://github.com/husainH1/appsec-hunter.git
cd appsec-hunter
chmod +x scripts/*.sh
bash ./scripts/install.sh
```

### Step 3: Verify Installation
```bash
./bin/appsec-hunter version
bash ./scripts/doctor.sh
```

### Step 4: Run Your First Scan or Web GUI
```bash
# Interactive hub menu (easiest)
bash ./scripts/hub.sh

# Scan the included sample app
./bin/appsec-hunter scan ./examples/sample-android-app

# Scan your own Android project
./bin/appsec-hunter scan /path/to/your-android-project

# Launch the local Web GUI (http://127.0.0.1:8080)
./bin/appsec-hunter serve --project ./examples/sample-android-app --port 8080
```

---

## 2. macOS

```bash
# 1. Install Go via Homebrew (if needed)
brew install git go

# 2. Clone & build
git clone https://github.com/husainH1/appsec-hunter.git
cd appsec-hunter
chmod +x scripts/*.sh
bash ./scripts/install.sh

# 3. Verify & launch hub
bash ./scripts/doctor.sh
bash ./scripts/hub.sh
```

*(Note: On macOS, Docker host networking behaves differently from Linux — for USB `adb` passthrough, run `adb` on the host machine.)*

---

## 3. Windows 10/11 (PowerShell)

### Step 1: Install Git & Go
```powershell
winget install --id Git.Git -e
winget install --id GoLang.Go -e
```
Restart PowerShell and verify with `go version`.

### Step 2: Clone & Launch Hub
```powershell
git clone https://github.com/husainH1/appsec-hunter.git
cd appsec-hunter

# Interactive hub (auto-builds bin\appsec-hunter.exe on first run)
.\scripts\hub.ps1
```

If PowerShell blocks script execution, run:
```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
# Or one-time bypass:
powershell -ExecutionPolicy Bypass -File .\scripts\hub.ps1
```

### Step 3: Direct Actions
```powershell
.\scripts\hub.ps1 -Action doctor
.\scripts\hub.ps1 -Action scan -Project .\examples\sample-android-app
.\scripts\hub.ps1 -Action gui -Project .\examples\sample-android-app -Port 8080
.\scripts\hub.ps1 -Action export -Project .\examples\sample-android-app
.\scripts\hub.ps1 -Action mobile-lab
```

---

## 4. Docker & Docker Compose

No Go installation needed — the core image is a minimal, **non-root Alpine** container.

### Launch the Web GUI
```bash
git clone https://github.com/husainH1/appsec-hunter.git
cd appsec-hunter

# Build and start in background (bound strictly to 127.0.0.1:8080 on host)
docker compose up --build -d

# Open http://127.0.0.1:8080 in your browser
# Stop when done
docker compose down
```

### Scan Any Local Android Project
```bash
# Build local image once
docker build -t appsec-hunter:local .

# Scan your project directory (mounted read-only)
docker run --rm -v "/path/to/my-android-app:/workspace:ro" \
  appsec-hunter:local scan /workspace --no-color

# Export SARIF report to current directory
docker run --rm -v "$(pwd):/workspace" \
  appsec-hunter:local scan /workspace --format sarif --out /workspace/report.sarif
```

---

## 5. Optional Mobile Security Lab (`mobile-lab` Profile)

For **authorized** APK inspection and OWASP MASTG runtime testing, launch the optional Ubuntu 24.04 companion lab container (`Dockerfile.mobile-lab`, adapted from [mateofumis/mobile-pentesting-setup](https://github.com/mateofumis/mobile-pentesting-setup) under Apache License 2.0).

**Included tools:** `apktool`, `jadx`, `jadx-gui`, `aapt`, `apksigner`, `zipalign`, `openjdk-21`, `frida`, `frida-tools`, `objection`, `fridadownloader`, `drozer`, `adb`, `oh-my-zsh`, and `update-mobile-tools`.

### Option A: Docker Compose Profile
```bash
docker compose --profile mobile-lab build mobile-lab
docker compose --profile mobile-lab run --rm mobile-lab
```

### Option B: Via Interactive Hub
```bash
bash ./scripts/hub.sh mobile-lab
```
*(Windows: `.\scripts\hub.ps1 -Action mobile-lab`)*

### Option C: Named Container (Best for `docker cp`)
```bash
docker build -f Dockerfile.mobile-lab -t appsec-hunter-mobile-lab:local .
docker run --name android-lab --net host -it appsec-hunter-mobile-lab:local

# From another terminal, copy authorized APKs inside:
docker cp ./apks android-lab:/root/apks
```

### Using ADB & Updating Lab Tools
1. Start the ADB server on your host machine first: `adb start-server && adb devices`
2. Inside the lab container, verify visibility: `adb devices`
3. For wireless debugging on an authorized test device: `adb connect <device-ip>:<port>`
4. Update all lab tools anytime inside the container:
   ```bash
   update-mobile-tools
   ```

---

## 6. Installing Optional Static Adapters

AppSec Hunter automatically detects and runs any of these defensive tools if present on `PATH`:

| Tool | Quick Install Example |
| :--- | :--- |
| **Semgrep CE** | `pipx install semgrep` (or `pip install semgrep`) |
| **Gitleaks** | `brew install gitleaks` / Go: `go install github.com/gitleaks/gitleaks/v8@latest` |
| **Trivy FS** | `brew install trivy` / see [Trivy install docs](https://aquasecurity.github.io/trivy/) |
| **OSV-Scanner** | `go install github.com/google/osv-scanner/cmd/osv-scanner@latest` |

After installing, confirm detection:
```bash
./bin/appsec-hunter doctor
./bin/appsec-hunter adapters
```

---

## 7. Opt-In AI Remediation Advisor

By default, AppSec Hunter makes **zero** external network calls. To enable finding explanations:

### Local Offline Ollama (Recommended)
```bash
ollama serve
ollama pull qwen2.5-coder:7b

export APPSEC_HUNTER_AI_PROVIDER=ollama
export OLLAMA_HOST=http://127.0.0.1:11434
export APPSEC_HUNTER_AI_MODEL=qwen2.5-coder:7b

./bin/appsec-hunter explain MG-002 --project ./examples/sample-android-app
```

### BYO Cloud API Key (Optional)
```bash
# Gemini
export APPSEC_HUNTER_AI_PROVIDER=gemini
export GEMINI_API_KEY="your-key-here"

# Or OpenAI
export APPSEC_HUNTER_AI_PROVIDER=openai
export OPENAI_API_KEY="your-key-here"
```
*(Secret values are redacted before sending prompts.)*

---

## 8. Read-Only MCP Server Integration

Add AppSec Hunter to any MCP-compatible AI client using `stdio`:

```json
{
  "mcpServers": {
    "appsec-hunter": {
      "command": "/absolute/path/to/appsec-hunter/bin/appsec-hunter",
      "args": ["mcp", "serve", "--project", "/absolute/path/to/your-android-app"]
    }
  }
}
```

---

## 9. Verification & CI Usage

Run a full local verification anytime:
```bash
bash -n scripts/*.sh
go vet ./...
go test -v ./...
make build
./bin/appsec-hunter scan ./examples/sample-android-app --format sarif --out reports/sample.sarif
```

Fail a CI pipeline when **HIGH** findings are detected:
```bash
./bin/appsec-hunter scan . --format table --no-color --fail-on high
```

---

## Uninstall

```bash
# Remove local build artifacts and reports
rm -rf bin/ reports/

# Remove Docker images (if built)
docker compose down --rmi local
docker rmi appsec-hunter:local appsec-hunter-mobile-lab:local 2>/dev/null || true
```
