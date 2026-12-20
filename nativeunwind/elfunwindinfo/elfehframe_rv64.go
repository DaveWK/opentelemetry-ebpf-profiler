// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package elfunwindinfo // import "go.opentelemetry.io/ebpf-profiler/nativeunwind/elfunwindinfo"

// RISC-V (64-bit) specific code for handling DWARF / stack delta extraction.
// The filename ends with `_rv64` instead of `_riscv64`, so that the code
// can be taken into account regardless of the target build platform.

import (
	"debug/elf"
	"encoding/binary"
	"fmt"

	"golang.org/x/arch/riscv64/riscv64asm"

	sdtypes "go.opentelemetry.io/ebpf-profiler/nativeunwind/stackdeltatypes"
	"go.opentelemetry.io/ebpf-profiler/support"
)

const (
	// RISC-V ELF psABI, DWARF register numbers
	// https://github.com/riscv-non-isa/riscv-elf-psabi-doc/blob/v1.0/riscv-dwarf.adoc
	riscvRegZero uleb128 = 0
	riscvRegRA   uleb128 = 1
	riscvRegSP   uleb128 = 2
	riscvRegGP   uleb128 = 3
	riscvRegTP   uleb128 = 4
	// riscvRegFP is s0, the frame pointer of the code built with frame
	// pointers, and a callee saved register for all other code.
	riscvRegFP uleb128 = 8

	// The integer registers are x0-x31, followed by the floating point
	// registers f0-f31.
	riscvLastIntReg uleb128 = 32
	riscvLastReg    uleb128 = 64
)

// newVMRegsRISCV initializes the vmRegs structure for riscv64.
func newVMRegsRISCV() vmRegs {
	return vmRegs{
		arch: elf.EM_RISCV,
		cfa:  vmReg{arch: elf.EM_RISCV, reg: regUndefined},
		fp:   vmReg{arch: elf.EM_RISCV, reg: regSame},
		ra:   vmReg{arch: elf.EM_RISCV, reg: regSame},
	}
}

// getRegNameRISCV converts register index to a string describing the register
func getRegNameRISCV(reg uleb128) string {
	switch reg {
	case riscvRegZero:
		return "zero"
	case riscvRegRA:
		return "ra"
	case riscvRegSP:
		return "sp"
	case riscvRegGP:
		return "gp"
	case riscvRegTP:
		return "tp"
	case riscvRegFP:
		return "s0"
	default:
		if reg < riscvLastIntReg {
			return fmt.Sprintf("x%d", reg)
		}
		if reg < riscvLastReg {
			return fmt.Sprintf("f%d", reg-riscvLastIntReg)
		}
		return fmt.Sprintf("?%d", reg)
	}
}

// regRISCV returns the address to riscv64 specific register in vmRegs
func (regs *vmRegs) regRISCV(ndx uleb128) *vmReg {
	switch ndx {
	case riscvRegFP:
		return &regs.fp
	case riscvRegRA:
		return &regs.ra
	default:
		return nil
	}
}

// getUnwindInfo riscv64 specific part
func (regs *vmRegs) getUnwindInfoRISCV() sdtypes.UnwindInfo {
	// An undefined CFA or RA marks entry point / end-of-stack functions.
	// glibc does so for _start and for the thread start function. A CFA or
	// RA given by an expression which is not understood is not undefined:
	// it is regExprUnknown, which is invalid below.
	if regs.cfa.reg == regUndefined || regs.ra.reg == regUndefined {
		return sdtypes.UnwindInfoStop
	}

	var info sdtypes.UnwindInfo

	// Determine unwind info for stack pointer (CFA)
	// The compilers use only the stack pointer and the frame pointer with
	// an offset as the CFA.
	switch regs.cfa.reg {
	case riscvRegFP:
		info.BaseReg = support.UnwindRegFp
		info.Param = int32(regs.cfa.off)
	case riscvRegSP:
		info.BaseReg = support.UnwindRegSp
		info.Param = int32(regs.cfa.off)
	default:
		return sdtypes.UnwindInfoInvalid
	}

	// Determine unwind info for return address and frame pointer
	// The unwind info has one auxiliary rule. It holds the RA rule, and the
	// rule for the frame pointer is derived from it.
	switch regs.ra.reg {
	case regSame:
		// RA is in the link register: this is a leaf function, or a prologue
		// or an epilogue sequence. Unlike on ARM64, the frame pointer is often
		// saved and modified here. A leaf function built with frame pointers
		// saves s0 without saving RA, and so does any function using s0 as a
		// callee saved register while RA is still or again in the link register.
		// The parameter of the link register rule is the CFA offset of the
		// saved frame pointer, or zero if the frame pointer is unchanged.
		info.AuxBaseReg = support.UnwindRegLr
		if regs.fp.reg == regCFA {
			info.AuxParam = int32(regs.fp.off)
		}
	case regCFA:
		info.AuxBaseReg = support.UnwindRegCfa
		info.AuxParam = int32(regs.ra.off)
		// The compilers save s0 just below RA when both are saved. Other
		// placements cannot be expressed: the frame pointer is then not restored.
		if regs.fp.reg == regCFA && regs.fp.off+8 == regs.ra.off {
			info.Flags |= support.UnwindFlagFrame
		}
	default:
		// RA is in another register, or needs an expression
		return sdtypes.UnwindInfoInvalid
	}

	return info
}

// detectEntryRISCV matches the entry code of musl, and returns its length. It
// has no FDE: the assembly code of _start jumps to the C code of _start_c which
// follows it, and that jumps to __libc_start_main. glibc needs no matching, as
// its _start has an FDE with an undefined return address.
func detectEntryRISCV(code []byte) int {
	// Refer to test cases for the seen assembly dumps.

	// Match the load of the global pointer, which the linker does not relax:
	// 'auipc gp, hi' and 'addi gp, gp, lo'
	if len(code) < 8 || binary.LittleEndian.Uint32(code)&0xfff != 0x197 ||
		binary.LittleEndian.Uint32(code[4:])&0xfffff != 0x18193 {
		return 0
	}

	// Search for the second jump
	numJumps := 0
	for pos := 8; pos < len(code); {
		inst, err := riscv64asm.Decode(code[pos:])
		if err != nil {
			return 0
		}
		pos += inst.Len
		switch inst.Op {
		case riscv64asm.ADD, riscv64asm.ADDI, riscv64asm.ANDI, riscv64asm.AUIPC,
			riscv64asm.LD, riscv64asm.LUI, riscv64asm.LW:
			// nop, allowed instruction
		case riscv64asm.JAL, riscv64asm.JALR:
			if link, _ := inst.Args[0].(riscv64asm.Reg); link != riscv64asm.X0 {
				return 0
			}
			numJumps++
			if numJumps == 2 {
				return pos
			}
		default:
			return 0
		}
	}
	return 0
}
