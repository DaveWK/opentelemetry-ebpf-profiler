//go:build amd64 || arm64

// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package interpreterconfig // import "go.opentelemetry.io/ebpf-profiler/interpreter/interpreterconfig"

// Supported returns the configuration limited to the interpreters that are
// implemented for the architecture of this build.
func (cfg Config) Supported() Config {
	return cfg
}
