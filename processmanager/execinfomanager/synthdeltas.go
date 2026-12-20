// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package execinfomanager // import "go.opentelemetry.io/ebpf-profiler/processmanager/execinfomanager"

import (
	"debug/elf"

	aa "golang.org/x/arch/arm64/arm64asm"
	ra "golang.org/x/arch/riscv64/riscv64asm"

	"go.opentelemetry.io/ebpf-profiler/asm/arm"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	sdtypes "go.opentelemetry.io/ebpf-profiler/nativeunwind/stackdeltatypes"
	"go.opentelemetry.io/ebpf-profiler/support"
)

// regFP is the arm64 frame-pointer register (x29) number
const regFP = 29

// regLR is the arm64 link register (x30) number
const regLR = 30

// vdsoSoname is the DT_SONAME of the vDSO provided by the Linux kernel.
const vdsoSoname = "linux-vdso.so.1"

// maxVDSOCodeSize is the maximum size of the executable segment of a vDSO
// for which stack deltas are synthesized.
const maxVDSOCodeSize = 256 * 1024

// synthesizeIntervalData creates synthetic stack deltas if possible, and
// returns the interval data to use. The synthesized stack deltas are:
//   - ARM64 vDSO, which has no usable `.eh_frame`
//   - RISC-V vDSO functions which have no FDE
//   - RISC-V PLT, for which the linkers generate no FDE
func synthesizeIntervalData(ef *pfelf.File,
	intervals *sdtypes.IntervalData,
) *sdtypes.IntervalData {
	switch ef.Machine {
	case elf.EM_AARCH64:
		if len(intervals.Blocks) == 0 && isVDSO(ef) {
			return createVDSOSyntheticRecordArm64(ef)
		}
	case elf.EM_RISCV:
		if isVDSO(ef) {
			addVDSOSyntheticRecordRiscv64(ef, intervals)
		} else {
			addPLTSyntheticRecordRiscv64(ef, intervals)
		}
	}
	return intervals
}

// isVDSO checks if the ELF file is the vDSO of the Linux kernel.
func isVDSO(ef *pfelf.File) bool {
	soname, err := ef.DynString(elf.DT_SONAME)
	return err == nil && soname[0] == vdsoSoname
}

// createVDSOSyntheticRecordArm64 creates generated stack-delta records for ARM64 vDSO.
// ARM64 kernel vDSO does not have proper `.eh_frame` section, so we synthesize it here.
// This assumes LR based unwinding for most of the vDSO. Additionally the following
// synthetization is done:
//   - if matching STP/LDP is found within a dynamic symbol, an unwind rule with
//     is created and the frame size is extracted
//   - the sigreturn helper is detected and signal unwind info is associated for it
func createVDSOSyntheticRecordArm64(ef *pfelf.File) *sdtypes.IntervalData {
	intervals := &sdtypes.IntervalData{}
	firstAddress := ^uint64(0)
	_ = ef.VisitDynamicSymbols(func(sym libpf.Symbol) bool {
		if sym.Address == 0 || sym.Size == 0 {
			return true
		}
		firstAddress = min(firstAddress, uint64(sym.Address))
		bb := sdtypes.BasicBlock{
			Start: uint64(sym.Address),
			End:   uint64(sym.Address) + sym.Size,
		}
		if sym.Name == "__kernel_rt_sigreturn" {
			bb.Deltas.Add(0, sdtypes.UnwindInfoSignal)
			intervals.Add(bb)
			return true
		}
		// Determine if LR is on stack
		code := make([]byte, sym.Size)
		if _, err := ef.ReadAt(code, int64(sym.Address)); err != nil {
			return true
		}

		var frameStart uint32
		var frameSize int
		bb.Deltas.Add(0, sdtypes.UnwindInfoLR)
	unwindLoop:
		for offs := uint32(0); offs < uint32(sym.Size); offs += 4 {
			inst, err := aa.Decode(code[offs:])
			if err != nil {
				continue
			}
			switch inst.Op {
			case aa.RET:
				break unwindLoop
			case aa.STP:
				if reg, ok := arm.Xreg2num(inst.Args[0]); !ok || reg != regFP {
					continue
				}
				if reg, ok := arm.Xreg2num(inst.Args[1]); !ok || reg != regLR {
					continue
				}
				imm, ok := arm.DecodeImmediate(inst.Args[2])
				if !ok {
					continue
				}
				imm = -imm
				if imm < 1024 {
					frameStart = offs + 4
					frameSize = int(imm)
				}
			case aa.LDP:
				if reg, ok := arm.Xreg2num(inst.Args[0]); !ok || reg != regFP {
					continue
				}
				if reg, ok := arm.Xreg2num(inst.Args[1]); !ok || reg != regLR {
					continue
				}
				if frameStart == 0 {
					break unwindLoop
				}
				bb.Deltas.Add(frameStart, sdtypes.UnwindInfo{
					BaseReg:    support.UnwindRegFp,
					Param:      int32(frameSize),
					AuxBaseReg: support.UnwindRegFp,
					AuxParam:   8,
				})
				bb.Deltas.Add(offs+4, sdtypes.UnwindInfoLR)
				frameStart = 0
			}
		}
		intervals.Add(bb)
		return true
	})
	if len(intervals.Blocks) > 0 {
		bb := sdtypes.BasicBlock{
			Start: 0,
			End:   firstAddress,
		}
		bb.Deltas.Add(0, sdtypes.UnwindInfoLR)
		intervals.Add(bb)
		intervals.Sort()
	}
	return intervals
}

// riscvFrame is the state of the stack frame before an instruction of a
// RISC-V function is executed. It is tracked by synthesizeRiscvDeltas.
type riscvFrame struct {
	// spValid is true if the CFA is sp + spOff.
	spValid bool
	// fpValid is true if s0 is the frame pointer, and the CFA is s0 + fpBaseOff.
	fpValid bool

	spOff, fpBaseOff int32

	// raOff and fpOff are the CFA offsets of the saved ra and s0.
	// Zero indicates that the value of the caller is in the register.
	raOff, fpOff int32
}

// update applies the effect of the instruction to the frame state. The function
// prologue and epilogue instructions generated by the compilers are tracked. Any
// other change of sp or s0 makes the register unusable as the CFA base.
func (f *riscvFrame) update(inst *ra.Inst) {
	switch inst.Op {
	case ra.SB, ra.SH, ra.SW, ra.BEQ, ra.BNE, ra.BLT, ra.BGE, ra.BLTU, ra.BGEU:
		// The first argument is not a destination register.
		return
	case ra.SD:
		src, _ := inst.Args[0].(ra.Reg)
		mem, ok := inst.Args[1].(ra.RegOffset)
		if !ok || mem.OfsReg != ra.X2 || !f.spValid {
			return
		}
		// Only the first store saves the value of the caller.
		off := mem.Ofs.Imm - f.spOff
		if src == ra.X1 && f.raOff == 0 {
			f.raOff = off
		} else if src == ra.X8 && f.fpOff == 0 && !f.fpValid {
			f.fpOff = off
		}
		return
	case ra.LD:
		dst, _ := inst.Args[0].(ra.Reg)
		mem, ok := inst.Args[1].(ra.RegOffset)
		if ok && mem.OfsReg == ra.X2 && f.spValid {
			off := mem.Ofs.Imm - f.spOff
			if dst == ra.X1 && f.raOff == off {
				f.raOff = 0
				return
			}
			if dst == ra.X8 && f.fpOff == off {
				f.fpOff = 0
				f.fpValid = false
				return
			}
		}
	case ra.ADDI:
		dst, _ := inst.Args[0].(ra.Reg)
		src, _ := inst.Args[1].(ra.Reg)
		imm, ok := inst.Args[2].(ra.Simm)
		if !ok {
			break
		}
		switch {
		case dst == ra.X2 && src == ra.X2:
			if f.spValid {
				f.spOff -= imm.Imm
			}
			return
		case dst == ra.X2 && src == ra.X8 && f.fpValid:
			// The stack pointer is restored from the frame pointer.
			f.spValid = true
			f.spOff = f.fpBaseOff - imm.Imm
			return
		case dst == ra.X8 && src == ra.X2 && f.spValid && f.fpOff != 0:
			// The frame pointer is set up after s0 is saved.
			f.fpValid = true
			f.fpBaseOff = f.spOff - imm.Imm
			return
		}
	}

	// All other instructions have the destination register, if any, as their
	// first argument.
	if dst, ok := inst.Args[0].(ra.Reg); ok {
		switch dst {
		case ra.X2:
			f.spValid = false
		case ra.X8:
			f.fpValid = false
		}
	}
}

// unwindInfo returns the unwind information matching the frame state.
func (f *riscvFrame) unwindInfo() sdtypes.UnwindInfo {
	var info sdtypes.UnwindInfo
	switch {
	case f.fpValid:
		info.BaseReg = support.UnwindRegFp
		info.Param = f.fpBaseOff
	case f.spValid:
		info.BaseReg = support.UnwindRegSp
		info.Param = f.spOff
	default:
		return sdtypes.UnwindInfoInvalid
	}
	if f.raOff == 0 {
		// The return address is in the link register, and the parameter
		// locates the saved s0, if any.
		info.AuxBaseReg = support.UnwindRegLr
		info.AuxParam = f.fpOff
	} else {
		info.AuxBaseReg = support.UnwindRegCfa
		info.AuxParam = f.raOff
		if f.fpOff == f.raOff-8 {
			info.Flags |= support.UnwindFlagFrame
		}
	}
	return info
}

// riscvVDSOText returns the virtual address and the data of the executable
// segment of the RISC-V vDSO. A segment larger than maxSize is not read.
func riscvVDSOText(ef *pfelf.File, maxSize uint64) (uint64, []byte) {
	for i := range ef.Progs {
		p := &ef.Progs[i]
		if p.Type != elf.PT_LOAD || p.Flags&elf.PF_X == 0 {
			continue
		}
		if p.Filesz > maxSize {
			// VirtualMemory does not limit the size of a memory mapped file.
			return 0, nil
		}
		code, err := ef.VirtualMemory(int64(p.Vaddr), int(p.Filesz), int(maxSize))
		if err != nil {
			return 0, nil
		}
		return p.Vaddr, code
	}
	return 0, nil
}

// riscvInst is the stack delta synthesized for one RISC-V instruction.
type riscvInst struct {
	info sdtypes.UnwindInfo
	// size is the instruction length in bytes, or zero if not visited.
	size uint8
}

// synthesizeRiscvDeltas follows the RISC-V code, which is loaded at the address
// base, from the entries of its functions. It returns the stack delta of each
// instruction reached, indexed by the instruction offset divided by two:
//   - the stack pointer adjustments, and the stores and loads of ra and s0 in the
//     prologues and epilogues are tracked to get the frame state of each instruction
//   - the conditional branches and jumps are followed with the frame state of the
//     branch, as compilers set up the frame also in the middle of a function
//   - the functions called are followed as well: the internal functions
//     have no symbols
//
// Code for which covered returns true is not followed. Code which is not
// reachable from the entries gets no stack deltas.
func synthesizeRiscvDeltas(base uint64, code []byte, entries []uint64,
	covered func(pc uint64) bool,
) []riscvInst {
	type location struct {
		addr  uint64
		frame riscvFrame
	}

	end := base + uint64(len(code))
	if end < base {
		return nil
	}
	// RISC-V instructions are aligned to two bytes.
	insts := make([]riscvInst, len(code)/2)
	entryFrame := riscvFrame{spValid: true}

	queue := make([]location, 0, len(entries))
	for _, addr := range entries {
		queue = append(queue, location{addr: addr, frame: entryFrame})
	}

	for len(queue) > 0 {
		pc, frame := queue[0].addr, queue[0].frame
		queue = queue[1:]

		// auipcReg and auipcVal track the 'auipc' of an 'auipc' and 'jalr'
		// pair, which is a call or jump to a PC relative address.
		auipcReg, auipcVal := ra.X0, uint64(0)
	path:
		// A jump can target any address: the comparisons must not overflow.
		for pc >= base && pc < end && end-pc >= 2 && pc&1 == 0 {
			inst := &insts[(pc-base)/2]
			if inst.size != 0 || covered(pc) {
				// Already visited, or covered by .eh_frame.
				break
			}
			decoded, err := ra.Decode(code[pc-base:])
			if err != nil || decoded.Enc == 0 {
				// The zero instruction is the defined illegal instruction,
				// and it is used as padding.
				break
			}
			inst.info = frame.unwindInfo()
			inst.size = uint8(decoded.Len)

			pcrelReg, pcrelVal := auipcReg, auipcVal
			auipcReg = ra.X0

			switch decoded.Op {
			case ra.AUIPC:
				if imm, ok := decoded.Args[1].(ra.Uimm); ok {
					auipcReg, _ = decoded.Args[0].(ra.Reg)
					auipcVal = pc + uint64(int64(int32(imm.Imm<<12)))
				}
				frame.update(&decoded)
			case ra.JAL:
				link, _ := decoded.Args[0].(ra.Reg)
				imm, _ := decoded.Args[1].(ra.Simm)
				target := pc + uint64(int64(imm.Imm))
				if link == ra.X0 {
					// A jump inside the function, or a tail call.
					queue = append(queue, location{addr: target, frame: frame})
					break path
				}
				queue = append(queue, location{addr: target, frame: entryFrame})
			case ra.JALR:
				link, _ := decoded.Args[0].(ra.Reg)
				mem, _ := decoded.Args[1].(ra.RegOffset)
				if pcrelReg != ra.X0 && mem.OfsReg == pcrelReg {
					target := pcrelVal + uint64(int64(mem.Ofs.Imm))
					if link == ra.X0 {
						queue = append(queue, location{addr: target, frame: frame})
					} else {
						queue = append(queue, location{addr: target, frame: entryFrame})
					}
				}
				if link == ra.X0 {
					// A return, a tail call or an indirect jump.
					break path
				}
			case ra.BEQ, ra.BNE, ra.BLT, ra.BGE, ra.BLTU, ra.BGEU:
				if imm, ok := decoded.Args[2].(ra.Simm); ok {
					target := pc + uint64(int64(imm.Imm))
					queue = append(queue, location{addr: target, frame: frame})
				}
			default:
				frame.update(&decoded)
			}
			pc += uint64(decoded.Len)
		}
	}
	return insts
}

// addVDSOSyntheticRecordRiscv64 adds generated stack-delta records for the code of
// the RISC-V vDSO which has no FDE. The RISC-V kernel vDSO has `.eh_frame` entries
// only for its assembly functions, including the signal return trampoline. The C
// functions (e.g. clock_gettime) have none. The stack deltas are synthesized here
// by following the code from each dynamic function symbol.
func addVDSOSyntheticRecordRiscv64(ef *pfelf.File, intervals *sdtypes.IntervalData) {
	base, code := riscvVDSOText(ef, maxVDSOCodeSize)
	end := base + uint64(len(code))
	if len(code) == 0 || end < base {
		return
	}

	// Start from the exported functions.
	var entries []uint64
	_ = ef.VisitDynamicSymbols(func(sym libpf.Symbol) bool {
		addr := uint64(sym.Address)
		if elf.ST_TYPE(sym.Info) != elf.STT_FUNC || addr < base || addr >= end {
			return true
		}
		if sym.Name == "__vdso_rt_sigreturn" && intervals.Find(addr) == nil {
			// The signal return trampoline has always had an FDE with the
			// signal frame augmentation, but make sure that it is known.
			bb := sdtypes.BasicBlock{Start: addr, End: addr + sym.Size}
			bb.Deltas.Add(0, sdtypes.UnwindInfoSignal)
			intervals.Add(bb)
			intervals.Sort()
			return true
		}
		entries = append(entries, addr)
		return true
	})

	insts := synthesizeRiscvDeltas(base, code, entries, func(pc uint64) bool {
		return intervals.Find(pc) != nil
	})

	// Create a basic block of each range of consecutive visited instructions.
	var bb *sdtypes.BasicBlock
	numBlocks := len(intervals.Blocks)
	for i := 0; i < len(insts); {
		inst := &insts[i]
		if inst.size == 0 {
			if bb != nil {
				intervals.Add(*bb)
				bb = nil
			}
			i++
			continue
		}
		addr := base + uint64(i)*2
		if bb == nil {
			bb = &sdtypes.BasicBlock{Start: addr}
		}
		bb.Deltas.Add(uint32(addr-bb.Start), inst.info)
		bb.End = addr + uint64(inst.size)
		i += int(inst.size) / 2
	}
	if bb != nil {
		intervals.Add(*bb)
	}
	if len(intervals.Blocks) != numBlocks {
		intervals.Sort()
	}
}

// addPLTSyntheticRecordRiscv64 adds generated stack-delta records for the PLT of
// a RISC-V ELF file. The linkers do not generate `.eh_frame` entries for it. The
// PLT header and the PLT entries use only temporary registers: the stack pointer
// is the CFA and the return address is in the link register.
// https://github.com/riscv-non-isa/riscv-elf-psabi-doc/blob/v1.0/riscv-elf.adoc#program-linkage-table
func addPLTSyntheticRecordRiscv64(ef *pfelf.File, intervals *sdtypes.IntervalData) {
	numBlocks := len(intervals.Blocks)
	// The PLT entries of the IFUNC symbols of a static executable are in .iplt.
	for _, name := range []string{".plt", ".iplt"} {
		plt := ef.Section(name)
		if plt == nil || plt.Type != elf.SHT_PROGBITS || plt.Size == 0 ||
			plt.Flags&elf.SHF_EXECINSTR == 0 {
			continue
		}
		if intervals.Find(plt.Addr) != nil || intervals.Find(plt.Addr+plt.Size-1) != nil {
			// Already covered by .eh_frame.
			continue
		}
		bb := sdtypes.BasicBlock{
			Start: plt.Addr,
			End:   plt.Addr + plt.Size,
		}
		bb.Deltas.Add(0, sdtypes.UnwindInfoLR)
		intervals.Add(bb)
	}
	if len(intervals.Blocks) != numBlocks {
		intervals.Sort()
	}
}
