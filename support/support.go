// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package support // import "go.opentelemetry.io/ebpf-profiler/support"

import (
	"bytes"
	"runtime"

	cebpf "github.com/cilium/ebpf"
)

// bpfFAnyAlignment is the BPF_F_ANY_ALIGNMENT program load flag.
const bpfFAnyAlignment = 0x2

// LoadCollectionSpec is a wrapper around ebpf.LoadCollectionSpecFromReader and loads the eBPF
// Spec from the embedded file.
// We expect tracerData to hold all possible eBPF maps and programs.
func LoadCollectionSpec() (*cebpf.CollectionSpec, error) {
	coll, err := cebpf.LoadCollectionSpecFromReader(bytes.NewReader(tracerData))
	if err != nil {
		return nil, err
	}

	if runtime.GOARCH == "riscv64" {
		// The riscv64 kernel is by default built without efficient unaligned
		// access, which makes the verifier require a proof of alignment for
		// each load and store. This is not possible for the accesses to the
		// trace data, which is indexed by a byte offset. The offsets are
		// aligned at run time.
		for _, prog := range coll.Programs {
			prog.Flags |= bpfFAnyAlignment
		}
	}
	return coll, nil
}
