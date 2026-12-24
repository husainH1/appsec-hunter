#!/usr/bin/env bash
set -euo pipefail

echo "==> Building appsec-hunter..."
mkdir -p bin
go build -o bin/appsec-hunter ./cmd/appsec-hunter
echo "[OK] Built ./bin/appsec-hunter"
./bin/appsec-hunter version
echo
echo "Quick start:"
echo "  ./bin/appsec-hunter scan ./examples/sample-android-app"
echo "  ./bin/appsec-hunter serve --project ./examples/sample-android-app --port 8080"
