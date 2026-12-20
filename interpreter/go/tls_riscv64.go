//go:build riscv64

// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package golang // import "go.opentelemetry.io/ebpf-profiler/interpreter/go"

import (
	"fmt"

	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/nativeunwind/elfunwindinfo"
)

// extractTLSGOffset is not implemented for riscv64. The current g can thus
// not be located, and Go labels are not available.
func extractTLSGOffset(_ *pfelf.File, _ *elfunwindinfo.Gopclntab) (int32, error) {
	return 0, fmt.Errorf("riscv64: %w", errDecodeSymbol)
}
