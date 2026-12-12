#!/bin/sh
# 윈도우용 exe 빌드: dist/LaTaleCollector.exe + SHA256SUMS
# 같은 Go 버전이면 누구나 같은 파일을 만들 수 있다 (-trimpath, 빌드 ID 비움).
set -eu
cd "$(dirname "$0")/.."
mkdir -p dist
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -buildid=" -o dist/LaTaleCollector.exe ./cmd/collector
(cd dist && sha256sum LaTaleCollector.exe > SHA256SUMS && cat SHA256SUMS)
