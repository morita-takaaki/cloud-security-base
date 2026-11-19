#!/usr/bin/env bash
set -euo pipefail
sudo dnf install -y gcc sqlite-devel openssl
command -v go >/dev/null || { echo 'Go 1.23以上を先にインストールしてください'; exit 1; }
go mod tidy
go build -o cloud-security-base .
echo 'Build finished. Create cert.pem/key.pem and run ./cloud-security-base'
