<div align="center">

![AppSec Hunter Banner](assets/banner.svg)

# AppSec Hunter

**Unified Defensive Android Source-Config & OWASP MASVS Security Orchestrator**

Built with **Go (zero external dependencies)** and **Bash** — run all your defensive Android static checks, dependency scans, secret hygiene audits, and AI-assisted remediation explanations from **one CLI, one local Web GUI, and one read-only MCP server**.

[![Go](https://img.shields.io/badge/Go-1.24-00ADD8?style=for-the-badge&logo=go&logoColor=white)](https://go.dev/)
[![Bash](https://img.shields.io/badge/Bash-5.x-4EAA25?style=for-the-badge&logo=gnubash&logoColor=white)](https://www.gnu.org/software/bash/)
[![License: MIT](https://img.shields.io/badge/License-MIT-00e5a0?style=for-the-badge)](LICENSE)
[![Zero Deps](https://img.shields.io/badge/Dependencies-0%20External-22d3ee?style=for-the-badge)](#architecture)

</div>

---

## Why AppSec Hunter?

Instead of opening separate terminals for every static security tool, **AppSec Hunter** orchestrates them under one platform and normalizes every output into a single hardening score, dashboard, and CI report:

- **Built-in Go Static Engine** — parses `AndroidManifest.xml`, `network_security_config.xml`, `build.gradle` / `build.gradle.kts`, and `.properties`/`.env` files for **OWASP MASVS v2.1** misconfigurations.
- **Unified Defensive Tool Adapters** — automatically detects and runs installed open-source tools (`Semgrep CE`, `Gitleaks`, `Trivy FS`, `OSV-Scanner`, and the built-in `Bash Hygiene Pack`) via safe `exec.Command` calls (no shell injection).
- **Custom Adapter Registry (`config/adapters.json`)** — add or toggle your own CI-safe defensive linters declaratively without editing Go code.
- **Local Loopback Web GUI (`127.0.0.1`)** — embedded responsive dashboard with filters, remediation diffs, quick snippet checker, and one-click exports.
- **Opt-In AI Remediation Advisor** — works offline with **local Ollama** or with your own `GEMINI_API_KEY` / `OPENAI_API_KEY` environment variables (automatic secret redaction, zero hardcoded keys).
- **Read-Only MCP Server (`stdio` JSON-RPC 2.0)** — connect AI assistants to safely audit source configs and explain OWASP MASVS controls.
- **5 Export Formats** — ANSI Table, JSON, Markdown, **SARIF 2.1.0** (GitHub Code Scanning), and standalone HTML.

> **Scope & Ethics:** AppSec Hunter is strictly a **defensive source-configuration & CI security orchestrator**. It does not include binary decompilation, runtime hooking, exploit payloads, or security-control bypass scripts.

---

## Quick Start

### Prerequisites
- **Go 1.22+** (built and tested with Go 1.24)
- **Bash 4+**
- *Optional defensive adapters:* `semgrep`, `gitleaks`, `trivy`, `osv-scanner`
- *Optional local AI:* [Ollama](https://ollama.com/)

### Build & Install

```bash
git clone https://github.com/husainH1/appsec-hunter.git
cd appsec-hunter
bash ./scripts/install.sh
```

Or using `make`:

```bash
make build
make test
```

---

## Usage Guide

### 1. Check Environment & Available Adapters
```bash
./bin/appsec-hunter doctor
./bin/appsec-hunter adapters
```

### 2. Run a Unified CLI Scan
```bash
# Scan the included fictional sample project
./bin/appsec-hunter scan ./examples/sample-android-app

# Run only specific adapters
./bin/appsec-hunter scan ./my-android-app --adapters bash-hygiene,gitleaks

# Export SARIF 2.1.0 for GitHub Code Scanning and fail CI on HIGH findings
./bin/appsec-hunter scan ./my-android-app --format sarif --out report.sarif --fail-on high

# Export standalone HTML / Markdown / JSON
./bin/appsec-hunter scan ./my-android-app --format html --out reports/audit.html
./bin/appsec-hunter scan ./my-android-app --format markdown --out reports/audit.md
./bin/appsec-hunter scan ./my-android-app --format json --out reports/audit.json
```

### 3. Launch the Local Web GUI
```bash
./bin/appsec-hunter serve --project ./examples/sample-android-app --port 8080
```
Open **`http://127.0.0.1:8080`** in your browser. The server binds strictly to loopback (`127.0.0.1`).

### 4. Opt-In AI Remediation Explanations
```bash
# Local & private via Ollama (default)
export APPSEC_HUNTER_AI_PROVIDER=ollama
export OLLAMA_HOST=http://127.0.0.1:11434
export APPSEC_HUNTER_AI_MODEL=qwen2.5-coder:7b
./bin/appsec-hunter explain MG-002 --project ./examples/sample-android-app

# Or BYO cloud API key via env var (never hardcoded)
export APPSEC_HUNTER_AI_PROVIDER=gemini
export GEMINI_API_KEY="your-key-here"
./bin/appsec-hunter explain MG-002 --project ./examples/sample-android-app
```

### 5. Start the Read-Only MCP Server
```bash
./bin/appsec-hunter mcp serve --project ./examples/sample-android-app
```
Exposed read-only tools: `scan_project`, `audit_manifest`, `check_network_config`, `check_gradle_hardening`, `explain_masvs_control`, `list_adapters`.

---

## Customizing Adapters (`config/adapters.json`)

Edit [config/adapters.json](config/adapters.json) to enable/disable adapters or register additional defensive JSON linters using `{{TARGET}}` as the placeholder for the project directory.

---

## Architecture

```text
appsec-hunter/
├── cmd/appsec-hunter/        # CLI entrypoint (scan, serve, doctor, adapters, explain, mcp)
├── config/adapters.json    # Declarative defensive adapter registry
├── examples/sample-android-app/  # Harmless XML/Gradle fixture for instant testing
├── internal/
│   ├── adapters/           # Safe exec.Command orchestrator & JSON normalizers
│   ├── ai/                 # Opt-in Ollama / Gemini / OpenAI advisor + secret redactor
│   ├── mcp/                # Read-only stdio JSON-RPC 2.0 MCP server
│   ├── model/              # Unified types & scoring engine
│   ├── report/             # Table, JSON, Markdown, SARIF 2.1.0 & HTML exporters
│   ├── scanner/            # Built-in XML, network config, Gradle & hygiene rules
│   └── server/             # Loopback Web GUI server + embedded static dashboard
└── scripts/                # Bash install, doctor, and CI hygiene pack
```

---

## Troubleshooting

| Issue | Cause | Fix |
| :--- | :--- | :--- |
| `go: command not found` | Go is not installed or missing from `PATH` | Install Go 1.22+ and ensure `/usr/local/go/bin` is on your `PATH`. |
| Adapter shows `UNAVAILABLE` | Optional binary (`semgrep`, `gitleaks`, `trivy`, `osv-scanner`) not installed | Built-in engine still works; install only the optional tools you need and re-run `./bin/appsec-hunter doctor`. |
| `address already in use` on `serve` | Port `8080` is occupied | Pass another port: `./bin/appsec-hunter serve --port 9090`. |
| `ollama unreachable at http://127.0.0.1:11434` | Local Ollama service is not running | Start `ollama serve` and pull your model, or set `OLLAMA_HOST`. |
| `bash-hygiene` shows `UNAVAILABLE` | Running binary outside repo root without `scripts/hygiene-check.sh` | Run from the repo directory or provide a custom `--config` path pointing to the script. |
| `permission denied` running `.sh` scripts | Execute bit missing | Run `chmod +x scripts/*.sh` or invoke via `bash ./scripts/install.sh`. |

---

## License

MIT License — maintained by **M.husain ([`@husainH1`](https://github.com/husainH1))**.
