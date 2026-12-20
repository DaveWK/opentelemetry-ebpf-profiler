//go:build riscv64

// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package maccess // import "go.opentelemetry.io/ebpf-profiler/maccess"

import "errors"

// CopyFromUserNoFaultIsPatched is not implemented for riscv64. The check is
// reported as failed, so kernel versions that require it are not accepted.
func CopyFromUserNoFaultIsPatched(_ []byte, _, _ uint64) (bool, error) {
	return false, errors.New("code analysis is not implemented for riscv64")
}
