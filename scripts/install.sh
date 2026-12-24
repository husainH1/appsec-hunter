#!/usr/bin/env bash
set -euo pipefail

echo "==> Building masvs-guard..."
mkdir -p bin
go build -o bin/masvs-guard ./cmd/masvs-guard
echo "[OK] Built ./bin/masvs-guard"
./bin/masvs-guard version
echo
echo "Quick start:"
echo "  ./bin/masvs-guard scan ./examples/sample-android-app"
echo "  ./bin/masvs-guard serve --project ./examples/sample-android-app --port 8080"
