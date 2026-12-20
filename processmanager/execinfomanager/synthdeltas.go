// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package execinfomanager // import "go.opentelemetry.io/ebpf-profiler/processmanager/execinfomanager"

import (
	"debug/elf"
	"slices"
	"sort"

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
	// bad is true if the frame state is not known any more: the code does
	// something which is not tracked. It is never reset.
	bad bool

	spOff, fpBaseOff int32

	// raOff and fpOff are the CFA offsets of the saved ra and s0.
	// Zero indicates that the value of the caller is in the register.
	raOff, fpOff int32
}

// update applies the effect of the instruction to the frame state. The function
// prologue and epilogue instructions generated by the compilers are tracked. The
// frame state turns bad on any other change of ra, sp or s0 which loses the CFA
// or the value of the caller.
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
		// Only the first store saves the value of the caller. It is saved
		// below the CFA: the offset zero cannot be expressed.
		off := mem.Ofs.Imm - f.spOff
		if src == ra.X1 && f.raOff == 0 {
			f.raOff = off
			f.bad = f.bad || off >= 0
		} else if src == ra.X8 && f.fpOff == 0 && !f.fpValid {
			f.fpOff = off
			f.bad = f.bad || off >= 0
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
				// The stack pointer is never above the CFA.
				f.bad = f.bad || f.spOff < 0
			}
			return
		case dst == ra.X2 && src == ra.X8 && f.fpValid:
			// The stack pointer is restored from the frame pointer.
			f.spValid = true
			f.spOff = f.fpBaseOff - imm.Imm
			f.bad = f.bad || f.spOff < 0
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
		f.clobber(dst)
	}
}

// clobber records a write to the register which update does not track.
func (f *riscvFrame) clobber(reg ra.Reg) {
	switch reg {
	case ra.X1:
		// The return address is lost unless it is saved.
		f.bad = f.bad || f.raOff == 0
	case ra.X2:
		// A dynamic stack allocation needs the frame pointer.
		f.spValid = false
		f.bad = f.bad || !f.fpValid
	case ra.X8:
		// s0 is a general purpose register for the code built without
		// frame pointers, and the value of the caller is saved first.
		f.fpValid = false
		f.bad = f.bad || f.fpOff == 0 || !f.spValid
	}
}

// unwindInfo returns the unwind information matching the frame state.
func (f *riscvFrame) unwindInfo() sdtypes.UnwindInfo {
	var info sdtypes.UnwindInfo
	switch {
	case f.bad:
		return sdtypes.UnwindInfoInvalid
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
	// frame is the frame state with which the instruction was reached.
	frame riscvFrame
	// fn is the entry address of the function from which the instruction
	// was reached.
	fn uint64
	// size is the instruction length in bytes, or zero if not visited.
	size uint8
}

// riscvIsTrap checks if the instruction always traps. The compilers end the
// code paths which do not return with 'ebreak' or 'unimp'.
func riscvIsTrap(inst *ra.Inst) bool {
	switch inst.Op {
	case ra.EBREAK:
		return true
	case ra.CSRRW:
		// unimp is 'csrrw x0, cycle, x0'
		dst, _ := inst.Args[0].(ra.Reg)
		csr, _ := inst.Args[1].(ra.CSR)
		src, _ := inst.Args[2].(ra.Reg)
		return dst == ra.X0 && csr == ra.CYCLE && src == ra.X0
	}
	return false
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
// All instructions of a function get the invalid stack delta if the function does
// something which is not tracked: a call with a link register other than ra, a
// write to ra, sp or s0 which loses the CFA or the value of the caller, a stack
// pointer above the CFA, reaching the entry of another function with a frame, or
// reaching an instruction which is reached with another frame state as well.
//
// Code for which covered returns true is not followed. Code which is not
// reachable from the entries gets no stack deltas.
func synthesizeRiscvDeltas(base uint64, code []byte, entries []uint64,
	covered func(pc uint64) bool,
) []riscvInst {
	type location struct {
		addr, fn uint64
		frame    riscvFrame
	}

	end := base + uint64(len(code))
	if end < base {
		return nil
	}
	entryFrame := riscvFrame{spValid: true}

	isEntry := make(map[uint64]struct{}, len(entries))
	entries = slices.Clone(entries)
	for _, addr := range entries {
		isEntry[addr] = struct{}{}
	}

	var insts []riscvInst
	var invalid map[uint64]struct{}

	// The functions called are found during the first pass. The second pass
	// knows all function entries from its start, which makes its result
	// independent of the order in which the code is followed.
	for range 2 {
		// RISC-V instructions are aligned to two bytes.
		insts = make([]riscvInst, len(code)/2)
		invalid = make(map[uint64]struct{})

		queue := make([]location, 0, len(entries))
		for _, addr := range entries {
			queue = append(queue, location{addr: addr, fn: addr, frame: entryFrame})
		}
		call := func(target uint64) {
			if _, ok := isEntry[target]; ok {
				return
			}
			isEntry[target] = struct{}{}
			entries = append(entries, target)
			queue = append(queue, location{addr: target, fn: target, frame: entryFrame})
		}

		for len(queue) > 0 {
			pc, fn, frame := queue[0].addr, queue[0].fn, queue[0].frame
			queue = queue[1:]

			// auipcReg and auipcVal track the 'auipc' of an 'auipc' and 'jalr'
			// pair, which is a call or jump to a PC relative address.
			auipcReg, auipcVal := ra.X0, uint64(0)
		path:
			// A jump can target any address: the comparisons must not overflow.
			for pc >= base && pc < end && end-pc >= 2 && pc&1 == 0 {
				if _, ok := isEntry[pc]; ok && (pc != fn || frame != entryFrame) {
					// The code continues at a function entry, which is
					// followed from there: it is a tail call unless this
					// function has a frame.
					if frame != entryFrame {
						invalid[fn] = struct{}{}
					}
					break
				}
				inst := &insts[(pc-base)/2]
				if inst.size != 0 {
					// Already visited. The code paths which join there
					// have to agree on the frame state.
					if inst.frame != frame {
						invalid[fn] = struct{}{}
						invalid[inst.fn] = struct{}{}
					}
					break
				}
				if covered(pc) {
					// Covered by .eh_frame.
					break
				}
				decoded, err := ra.Decode(code[pc-base:])
				if err != nil || decoded.Enc == 0 {
					// The zero instruction is the defined illegal instruction,
					// and it is used as padding.
					break
				}
				inst.info = frame.unwindInfo()
				inst.frame = frame
				inst.fn = fn
				inst.size = uint8(decoded.Len)
				if riscvIsTrap(&decoded) {
					break
				}

				pcrelReg, pcrelVal := auipcReg, auipcVal
				auipcReg = ra.X0

				switch decoded.Op {
				case ra.AUIPC:
					if imm, ok := decoded.Args[1].(ra.Uimm); ok {
						auipcReg, _ = decoded.Args[0].(ra.Reg)
						auipcVal = pc + uint64(int64(int32(imm.Imm<<12)))
					}
					frame.update(&decoded)
				case ra.JAL, ra.JALR:
					link, _ := decoded.Args[0].(ra.Reg)
					var target uint64
					hasTarget := false
					if decoded.Op == ra.JAL {
						imm, _ := decoded.Args[1].(ra.Simm)
						target, hasTarget = pc+uint64(int64(imm.Imm)), true
					} else if mem, _ := decoded.Args[1].(ra.RegOffset); pcrelReg != ra.X0 &&
						mem.OfsReg == pcrelReg {
						target, hasTarget = pcrelVal+uint64(int64(mem.Ofs.Imm)), true
					}
					switch link {
					case ra.X0:
						// A jump inside the function, a return, a tail call
						// or an indirect jump.
						if hasTarget {
							queue = append(queue, location{addr: target, fn: fn, frame: frame})
						}
						break path
					case ra.X1:
						if hasTarget {
							call(target)
						}
						// The call overwrites ra.
						frame.clobber(ra.X1)
					default:
						// The code called with another link register does not
						// follow the calling convention: the millicode of
						// -msave-restore sets up the frame of its caller.
						frame.bad = true
					}
				case ra.BEQ, ra.BNE, ra.BLT, ra.BGE, ra.BLTU, ra.BGEU:
					if imm, ok := decoded.Args[2].(ra.Simm); ok {
						target := pc + uint64(int64(imm.Imm))
						queue = append(queue, location{addr: target, fn: fn, frame: frame})
					}
				default:
					frame.update(&decoded)
				}
				if frame.bad {
					invalid[fn] = struct{}{}
				}
				pc += uint64(decoded.Len)
			}
		}
	}

	for i := range insts {
		if _, ok := invalid[insts[i].fn]; ok && insts[i].size != 0 {
			insts[i].info = sdtypes.UnwindInfoInvalid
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
			// Its symbol size is not trusted: the block ends at the end of
			// the executable segment, or at the next block.
			bbEnd := addr + min(sym.Size, end-addr)
			for _, other := range intervals.Blocks {
				if other.Start > addr {
					bbEnd = min(bbEnd, other.Start)
				}
			}
			if bbEnd == addr {
				return true
			}
			bb := sdtypes.BasicBlock{Start: addr, End: bbEnd}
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
	// The stack deltas extracted from .eh_frame are sorted by address.
	covered := intervals.Blocks
	// The PLT entries of the IFUNC symbols of a static executable are in .iplt.
	for _, name := range []string{".plt", ".iplt"} {
		plt := ef.Section(name)
		if plt == nil || plt.Type != elf.SHT_PROGBITS || plt.Size == 0 ||
			plt.Flags&elf.SHF_EXECINSTR == 0 {
			continue
		}
		// The section headers are not used to load the file, and nothing
		// checks them: the PLT has to be inside of an executable segment.
		start, end := plt.Addr, plt.Addr+plt.Size
		p := ef.ProgByVirtualAddress(start)
		if end < start || p == nil || p.Flags&elf.PF_X == 0 || end-p.Vaddr > p.Memsz {
			continue
		}
		// The parts which .eh_frame covers keep their stack deltas.
		for start < end {
			idx := sort.Search(len(covered), func(i int) bool {
				return covered[i].End > start
			})
			gapEnd := end
			if idx < len(covered) {
				gapEnd = min(end, covered[idx].Start)
			}
			if gapEnd > start {
				// Add merges a block into the last one if they are alike,
				// which is not the block preceding this one.
				bb := &sdtypes.BasicBlock{Start: start, End: gapEnd}
				bb.Deltas.Add(0, sdtypes.UnwindInfoLR)
				intervals.Blocks = append(intervals.Blocks, bb)
				intervals.NumDeltas++
			}
			if idx == len(covered) {
				break
			}
			start = covered[idx].End
		}
	}
	if len(intervals.Blocks) != len(covered) {
		intervals.Sort()
	}
}
