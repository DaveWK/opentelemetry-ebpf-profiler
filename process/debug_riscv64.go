//go:build linux && riscv64

// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package process // import "go.opentelemetry.io/ebpf-profiler/process"

import (
	"debug/elf"
	"encoding/binary"
	"fmt"
)

func (sp *ptraceProcess) GetMachineData() MachineData {
	return MachineData{Machine: elf.EM_RISCV}
}

func (sp *ptraceProcess) getThreadInfo(tid int) (ThreadInfo, error) {
	// struct user_regs_struct: pc, followed by the registers x1 to x31.
	prStatus := make([]byte, 32*8)
	if err := ptraceGetRegset(tid, int(elf.NT_PRSTATUS), prStatus); err != nil {
		return ThreadInfo{}, fmt.Errorf("failed to get LWP %d thread info: %v", tid, err)
	}

	return ThreadInfo{
		LWP:    uint32(tid),
		GPRegs: prStatus,
		// The thread pointer is the general purpose register tp (x4).
		TPBase: binary.LittleEndian.Uint64(prStatus[4*8:]),
	}, nil
}
