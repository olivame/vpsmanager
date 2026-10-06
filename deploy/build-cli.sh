#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_DIR"
mkdir -p bin

CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o bin/vps-linux-amd64 ./cmd/vps
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags='-s -w' -o bin/vps-darwin-arm64 ./cmd/vps
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o bin/vps-windows-amd64.exe ./cmd/vps

chmod 0755 bin/vps-linux-amd64 bin/vps-darwin-arm64 bin/vps-windows-amd64.exe
echo "CLI 已生成到 $PROJECT_DIR/bin/"
