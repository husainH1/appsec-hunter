# One-command unified launcher for AppSec Hunter (Windows PowerShell)
param(
    [string]$Action = "",
    [string]$Project = ".\examples\sample-android-app",
    [int]$Port = 8080
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Bin = Join-Path $Root "bin\appsec-hunter.exe"

function Ensure-Built {
    if (-not (Test-Path $Bin)) {
        Write-Host "==> Building AppSec Hunter for Windows..."
        New-Item -ItemType Directory -Force -Path (Join-Path $Root "bin") | Out-Null
        Push-Location $Root
        go build -o $Bin ./cmd/appsec-hunter
        Pop-Location
    }
}

function Invoke-HubAction($act) {
    switch ($act.ToLower()) {
        { $_ -in "1", "doctor" }   { Ensure-Built; & $Bin doctor }
        { $_ -in "2", "scan" }     { Ensure-Built; & $Bin scan $Project }
        { $_ -in "3", "gui", "serve" } {
            Ensure-Built
            Write-Host "==> Starting Web GUI at http://127.0.0.1:$Port"
            & $Bin serve --project $Project --port $Port
        }
        { $_ -in "4", "export" } {
            Ensure-Built
            $rep = Join-Path $Root "reports"
            New-Item -ItemType Directory -Force -Path $rep | Out-Null
            & $Bin scan $Project --format json --out "$rep\report.json"
            & $Bin scan $Project --format markdown --out "$rep\report.md"
            & $Bin scan $Project --format sarif --out "$rep\report.sarif"
            & $Bin scan $Project --format html --out "$rep\report.html"
            Write-Host "[OK] Reports saved to $rep"
        }
        { $_ -in "5", "adapters" } { Ensure-Built; & $Bin adapters }
        { $_ -in "6", "mcp" }      { Ensure-Built; & $Bin mcp serve --project $Project }
        { $_ -in "7", "docker" } {
            Push-Location $Root
            docker build -t appsec-hunter:local .
            docker run --rm appsec-hunter:local scan /app/examples/sample-android-app --no-color
            Pop-Location
        }
        { $_ -in "8", "mobile-lab", "lab" } {
            Push-Location $Root
            docker compose --profile mobile-lab build mobile-lab
            docker compose --profile mobile-lab run --rm mobile-lab
            Pop-Location
        }
        default { Write-Host "Unknown action: $act"; exit 1 }
    }
}

if ($Action -ne "") {
    Invoke-HubAction $Action
    exit 0
}

Write-Host "====================================================="
Write-Host "  AppSec Hunter v0.5.0 — Android & iOS Security Hub"
Write-Host "  Target: $Project"
Write-Host "====================================================="
Write-Host "  1) Environment Doctor"
Write-Host "  2) Run Unified CLI Scan"
Write-Host "  3) Launch Local Web GUI (http://127.0.0.1:$Port)"
Write-Host "  4) Export All Reports (JSON / MD / SARIF / HTML)"
Write-Host "  5) List Defensive Tool Adapters"
Write-Host "  6) Start Read-Only MCP Server (stdio)"
Write-Host "  7) Build & Smoke-Test Docker Image"
Write-Host "  8) Build & Launch Optional Mobile Lab (Docker)"
$choice = Read-Host "Select option [1-8]"
Invoke-HubAction $choice
