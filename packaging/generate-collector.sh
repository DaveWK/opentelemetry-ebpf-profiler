#!/usr/bin/env bash
# Regenerates the collector Go module in packaging/collector from
# packaging/collector/manifest.yaml with the OpenTelemetry Collector Builder
# pinned in internal/tools/go.mod. Needs network access to the Go module proxy.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${root}"

go tool -modfile="${root}/internal/tools/go.mod" builder \
	--skip-compilation=true \
	--config packaging/collector/manifest.yaml

# The builder writes a Windows entry point the packages never build.
rm -f packaging/collector/main_windows.go
gofmt -w packaging/collector/*.go
