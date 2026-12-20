//go:build !amd64 && !arm64

// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package interpreterconfig // import "go.opentelemetry.io/ebpf-profiler/interpreter/interpreterconfig"

// Supported returns the configuration limited to the interpreters that are
// implemented for the architecture of this build. No interpreter unwinder is
// implemented for it. The access to thread local storage, which the Go labels
// and the thread context need, is not implemented either. The symbolization of
// Go frames needs neither of them.
func (cfg Config) Supported() Config {
	supported := NoInterpreters()
	supported.Go = cfg.Go
	supported.Go.Labels.Disabled = true
	return supported
}
