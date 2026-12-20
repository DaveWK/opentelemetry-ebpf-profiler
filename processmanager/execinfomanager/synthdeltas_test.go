// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package execinfomanager // import "go.opentelemetry.io/ebpf-profiler/processmanager/execinfomanager"

import (
	"encoding/binary"
	"math/rand/v2"
	"os"
	"testing"

	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/nativeunwind/elfunwindinfo"
	sdtypes "go.opentelemetry.io/ebpf-profiler/nativeunwind/stackdeltatypes"
	pmebpf "go.opentelemetry.io/ebpf-profiler/processmanager/ebpfapi"
	"go.opentelemetry.io/ebpf-profiler/support"

	"github.com/stretchr/testify/require"
)

func TestVDSOArm64(t *testing.T) {
	frameSize16 := sdtypes.UnwindInfo{
		BaseReg:    support.UnwindRegFp,
		Param:      16,
		AuxBaseReg: support.UnwindRegFp,
		AuxParam:   8,
	}

	testCases := map[string]sdtypes.IntervalData{
		"vdso.arch64.withframe": {
			NumDeltas: 9,

			Blocks: []*sdtypes.BasicBlock{
				{
					Start: 0,
					End:   0x7d0,
					Deltas: sdtypes.StackDeltaArray{
						{0, sdtypes.UnwindInfoLR},
					},
				},
				{
					Start: 0x7d0,
					End:   0x7d0 + 40,
					Deltas: sdtypes.StackDeltaArray{
						{0, sdtypes.UnwindInfoLR},
						{8, frameSize16},
						{20, sdtypes.UnwindInfoLR},
					},
				},
				{
					Start: 0x7f8,
					End:   0x7f8 + 40,
					Deltas: sdtypes.StackDeltaArray{
						{0, sdtypes.UnwindInfoLR},
						{8, frameSize16},
						{20, sdtypes.UnwindInfoLR},
					},
				},
				{
					Start: 0x820,
					End:   0x820 + 172,
					Deltas: sdtypes.StackDeltaArray{
						{0, sdtypes.UnwindInfoLR},
					},
				},
				{
					Start: 0x8f8,
					End:   0x8f8 + 8,
					Deltas: sdtypes.StackDeltaArray{
						{0, sdtypes.UnwindInfoSignal},
					},
				},
			},
		},
	}

	for name, expected := range testCases {
		t.Run(name, func(t *testing.T) {
			ef, err := pfelf.Open("testdata/" + name)
			require.NoError(t, err)
			defer ef.Close()

			intervals := synthesizeIntervalData(ef, &sdtypes.IntervalData{})
			require.Equal(t, expected, *intervals, "vdso deltas wrong")
		})
	}
}

// extractAndSynthesize returns the stack deltas of the test ELF file: the
// ones extracted from its `.eh_frame`, and the synthesized ones.
func extractAndSynthesize(t *testing.T, name string) *sdtypes.IntervalData {
	t.Helper()
	elfRef := pfelf.NewReference("/"+name, os.DirFS("testdata"))
	defer elfRef.Close()

	intervals, err := elfunwindinfo.ExtractELF(elfRef)
	require.NoError(t, err)
	ef, err := elfRef.GetELF()
	require.NoError(t, err)
	return synthesizeIntervalData(ef, intervals)
}

// riscvDelta returns a RISC-V unwind info with the CFA at 'baseReg + param'.
// With raOff the return address is saved at the CFA offset raOff and s0 just
// below it. Otherwise the return address is in the link register, and a
// non-zero fpOff is the CFA offset of the saved s0.
func riscvDelta(baseReg uint8, param, raOff, fpOff int32) sdtypes.UnwindInfo {
	if raOff != 0 {
		return sdtypes.UnwindInfo{
			Flags:      support.UnwindFlagFrame,
			BaseReg:    baseReg,
			Param:      param,
			AuxBaseReg: support.UnwindRegCfa,
			AuxParam:   raOff,
		}
	}
	return sdtypes.UnwindInfo{
		BaseReg:    baseReg,
		Param:      param,
		AuxBaseReg: support.UnwindRegLr,
		AuxParam:   fpOff,
	}
}

// TestVDSORiscv64 verifies the stack deltas synthesized for a stand-in of the
// RISC-V kernel vDSO. See testdata/vdso-riscv64.S for its functions.
func TestVDSORiscv64(t *testing.T) {
	const (
		sp = support.UnwindRegSp
		fp = support.UnwindRegFp
	)
	expected := sdtypes.IntervalData{
		NumDeltas: 50,
		Blocks: []*sdtypes.BasicBlock{
			{
				// __vdso_rt_sigreturn, from .eh_frame
				Start: 0x340,
				End:   0x348,
				Deltas: sdtypes.StackDeltaArray{
					{Offset: 0, Info: sdtypes.UnwindInfoSignal},
				},
			},
			{
				// do_gettime and do_syscall, found by the calls to them
				Start: 0x350,
				End:   0x392,
				Deltas: sdtypes.StackDeltaArray{
					{Offset: 0, Info: sdtypes.UnwindInfoLR},
					// the frame of the slow path
					{Offset: 0x12, Info: riscvDelta(sp, 48, 0, 0)},
					{Offset: 0x14, Info: riscvDelta(sp, 48, 0, -16)},
					{Offset: 0x16, Info: riscvDelta(sp, 48, -8, 0)},
					{Offset: 0x18, Info: riscvDelta(fp, 0, -8, 0)},
					// the first epilogue
					{Offset: 0x28, Info: riscvDelta(fp, 0, 0, -16)},
					{Offset: 0x2a, Info: riscvDelta(sp, 48, 0, 0)},
					{Offset: 0x2c, Info: sdtypes.UnwindInfoLR},
					// the second epilogue, with the frame state of the branch to it
					{Offset: 0x2e, Info: riscvDelta(fp, 0, -8, 0)},
					{Offset: 0x32, Info: riscvDelta(fp, 0, 0, -16)},
					{Offset: 0x34, Info: riscvDelta(sp, 48, 0, 0)},
					// the last instruction, and do_syscall
					{Offset: 0x36, Info: sdtypes.UnwindInfoLR},
				},
			},
			{
				// __vdso_clock_gettime
				Start: 0x3a0,
				End:   0x3b4,
				Deltas: sdtypes.StackDeltaArray{
					{Offset: 0, Info: sdtypes.UnwindInfoLR},
					{Offset: 2, Info: riscvDelta(sp, 16, 0, 0)},
					{Offset: 4, Info: riscvDelta(sp, 16, 0, -16)},
					{Offset: 6, Info: riscvDelta(sp, 16, -8, 0)},
					{Offset: 8, Info: riscvDelta(fp, 0, -8, 0)},
					{Offset: 0xe, Info: riscvDelta(fp, 0, 0, -16)},
					{Offset: 0x10, Info: riscvDelta(sp, 16, 0, 0)},
					{Offset: 0x12, Info: sdtypes.UnwindInfoLR},
				},
			},
			{
				// __vdso_gettimeofday
				Start: 0x3c0,
				End:   0x3c8,
				Deltas: sdtypes.StackDeltaArray{
					{Offset: 0, Info: sdtypes.UnwindInfoLR},
				},
			},
			{
				// __vdso_getrandom: s0 is saved and set up before ra is saved
				Start: 0x3d0,
				End:   0x3ea,
				Deltas: sdtypes.StackDeltaArray{
					{Offset: 0, Info: sdtypes.UnwindInfoLR},
					{Offset: 2, Info: riscvDelta(sp, 128, 0, 0)},
					{Offset: 4, Info: riscvDelta(sp, 128, 0, -16)},
					{Offset: 6, Info: riscvDelta(fp, 0, 0, -16)},
					{Offset: 8, Info: riscvDelta(fp, 0, -8, 0)},
					{Offset: 0x14, Info: riscvDelta(fp, 0, 0, -16)},
					{Offset: 0x16, Info: riscvDelta(sp, 128, 0, 0)},
					{Offset: 0x18, Info: sdtypes.UnwindInfoLR},
				},
			},
			{
				// chacha, found by the 'auipc' and 'jalr' pair calling it:
				// s0 is saved at the bottom of the frame, and ra is not saved
				Start: 0x3ec,
				End:   0x400,
				Deltas: sdtypes.StackDeltaArray{
					{Offset: 0, Info: sdtypes.UnwindInfoLR},
					{Offset: 2, Info: riscvDelta(sp, 96, 0, 0)},
					{Offset: 4, Info: riscvDelta(sp, 96, 0, -96)},
					{Offset: 0xe, Info: riscvDelta(sp, 96, 0, 0)},
					{Offset: 0x12, Info: sdtypes.UnwindInfoLR},
				},
			},
			{
				// __vdso_getcpu, from .eh_frame
				Start: 0x400,
				End:   0x40a,
				Deltas: sdtypes.StackDeltaArray{
					{Offset: 0, Info: sdtypes.UnwindInfoLR},
				},
			},
			{
				// __vdso_riscv_hwprobe: a dynamic frame
				Start: 0x410,
				End:   0x42c,
				Deltas: sdtypes.StackDeltaArray{
					{Offset: 0, Info: sdtypes.UnwindInfoLR},
					{Offset: 2, Info: riscvDelta(sp, 32, 0, 0)},
					// ra is saved, and s0 is not yet saved
					{Offset: 4, Info: sdtypes.UnwindInfo{
						BaseReg:    sp,
						Param:      32,
						AuxBaseReg: support.UnwindRegCfa,
						AuxParam:   -8,
					}},
					{Offset: 6, Info: riscvDelta(sp, 32, -8, 0)},
					{Offset: 8, Info: riscvDelta(fp, 0, -8, 0)},
					{Offset: 0x16, Info: riscvDelta(fp, 0, 0, -16)},
					{Offset: 0x18, Info: riscvDelta(sp, 32, 0, 0)},
					{Offset: 0x1a, Info: sdtypes.UnwindInfoLR},
				},
			},
			{
				// __vdso_clock_getres: a leaf function with a frame pointer,
				// s0 is saved and ra is not
				Start: 0x430,
				End:   0x442,
				Deltas: sdtypes.StackDeltaArray{
					{Offset: 0, Info: sdtypes.UnwindInfoLR},
					{Offset: 2, Info: riscvDelta(sp, 16, 0, 0)},
					{Offset: 4, Info: riscvDelta(sp, 16, 0, -8)},
					{Offset: 6, Info: riscvDelta(fp, 0, 0, -8)},
					{Offset: 0xe, Info: riscvDelta(sp, 16, 0, 0)},
					{Offset: 0x10, Info: sdtypes.UnwindInfoLR},
				},
			},
			// The function which is not referenced has no stack deltas.
		},
	}

	intervals := extractAndSynthesize(t, "vdso.riscv64")
	require.Equal(t, expected, *intervals, "vdso deltas wrong")
}

// TestPLTRiscv64 verifies that the PLT of a RISC-V ELF file gets the link
// register rule. See testdata/plt-riscv64.S.
func TestPLTRiscv64(t *testing.T) {
	intervals := extractAndSynthesize(t, "libplt.riscv64.so")
	require.Len(t, intervals.Blocks, 2)

	// The PLT header and two PLT entries
	plt := intervals.Blocks[0]
	require.Equal(t, sdtypes.BasicBlock{
		Start: 0x290,
		End:   0x2d0,
		Deltas: sdtypes.StackDeltaArray{
			{Offset: 0, Info: sdtypes.UnwindInfoLR},
		},
	}, *plt)

	// call_external, from .eh_frame
	require.Equal(t, uint64(0x2d0), intervals.Blocks[1].Start)
	require.Len(t, intervals.Blocks[1].Deltas, 5)
	require.Equal(t, uint32(6), intervals.NumDeltas)
}

// TestPLTRiscv64Covered verifies that the parts of the PLT of a RISC-V ELF file
// which have stack deltas keep them, and that a PLT which is not inside of an
// executable segment gets no stack deltas.
func TestPLTRiscv64Covered(t *testing.T) {
	ef, err := pfelf.Open("testdata/libplt.riscv64.so")
	require.NoError(t, err)
	defer ef.Close()

	// The second half of the PLT header and the first half of the second
	// PLT entry have stack deltas, as does the code which follows the PLT.
	covered := func(start, end uint64) sdtypes.BasicBlock {
		return sdtypes.BasicBlock{
			Start: start,
			End:   end,
			Deltas: sdtypes.StackDeltaArray{
				{Offset: 0, Info: sdtypes.UnwindInfoStop},
				{Offset: 2, Info: sdtypes.UnwindInfoSignal},
			},
		}
	}
	lr := func(start, end uint64) sdtypes.BasicBlock {
		return sdtypes.BasicBlock{
			Start: start,
			End:   end,
			Deltas: sdtypes.StackDeltaArray{
				{Offset: 0, Info: sdtypes.UnwindInfoLR},
			},
		}
	}
	intervals := &sdtypes.IntervalData{}
	intervals.Add(covered(0x2a0, 0x2b0))
	intervals.Add(covered(0x2c0, 0x2c8))
	intervals.Add(covered(0x2d0, 0x2e2))

	addPLTSyntheticRecordRiscv64(ef, intervals)
	blocks := make([]sdtypes.BasicBlock, 0, len(intervals.Blocks))
	for _, bb := range intervals.Blocks {
		blocks = append(blocks, *bb)
	}
	require.Equal(t, []sdtypes.BasicBlock{
		lr(0x290, 0x2a0),
		covered(0x2a0, 0x2b0),
		lr(0x2b0, 0x2c0),
		covered(0x2c0, 0x2c8),
		lr(0x2c8, 0x2d0),
		covered(0x2d0, 0x2e2),
	}, blocks)
	require.Equal(t, uint32(9), intervals.NumDeltas)

	// The section header of the PLT gives a size which ends after the
	// executable segment, and one which wraps around the address space.
	plt := ef.Section(".plt")
	require.NotNil(t, plt)
	require.Equal(t, uint64(0x290), plt.Addr)
	for _, size := range []uint64{0x1000, 1 << 40, ^uint64(0x28f), ^uint64(0x27f)} {
		plt.Size = size
		intervals = &sdtypes.IntervalData{}
		addPLTSyntheticRecordRiscv64(ef, intervals)
		require.Emptyf(t, intervals.Blocks, "size %#x", size)
	}
}

// TestVDSORiscv64TextLimit verifies that the executable segment of the vDSO is
// read only if it is not larger than the limit.
func TestVDSORiscv64TextLimit(t *testing.T) {
	ef, err := pfelf.Open("testdata/vdso.riscv64")
	require.NoError(t, err)
	defer ef.Close()

	// The executable segment is the first one of the file.
	const textSize = 0x4d4

	base, code := riscvVDSOText(ef, maxVDSOCodeSize)
	require.Equal(t, uint64(0), base)
	require.Len(t, code, textSize)

	_, code = riscvVDSOText(ef, textSize)
	require.Len(t, code, textSize)

	_, code = riscvVDSOText(ef, textSize-1)
	require.Empty(t, code)
}

// TestVDSORiscv64Wrap verifies that a jump to the last instruction address of
// the address space ends the code path. See testdata/vdso-edge-riscv64.S.
func TestVDSORiscv64Wrap(t *testing.T) {
	intervals := extractAndSynthesize(t, "vdso-edge.riscv64")

	wrap := intervals.Find(0x1000)
	require.NotNil(t, wrap)
	require.Equal(t, sdtypes.BasicBlock{
		Start: 0x1000,
		End:   0x1004,
		Deltas: sdtypes.StackDeltaArray{
			{Offset: 0, Info: sdtypes.UnwindInfoLR},
		},
	}, *wrap)
}

// TestVDSORiscv64GiveUp verifies where the stack delta synthesis ends a code
// path, and that all instructions of a function which does something untracked
// get the invalid stack delta. See testdata/vdso-edge-riscv64.S.
func TestVDSORiscv64GiveUp(t *testing.T) {
	const sp = support.UnwindRegSp
	// raSaved returns the unwind info of a frame which has saved ra only.
	raSaved := func(frameSize int32) sdtypes.UnwindInfo {
		return sdtypes.UnwindInfo{
			BaseReg:    sp,
			Param:      frameSize,
			AuxBaseReg: support.UnwindRegCfa,
			AuxParam:   -8,
		}
	}
	lr := sdtypes.UnwindInfoLR
	invalid := sdtypes.UnwindInfoInvalid

	intervals := extractAndSynthesize(t, "vdso-edge.riscv64")

	// The unwind info of each instruction, or nil if it has no stack delta.
	expected := []struct {
		addr uint64
		info *sdtypes.UnwindInfo
	}{
		// __vdso_trap: the path which does not branch ends at 'ebreak'
		{0x1010, &lr},
		{0x1012, new(riscvDelta(sp, 32, 0, 0))},
		{0x1014, new(raSaved(32))},
		{0x1016, new(raSaved(32))},
		// internal: it is not reached with the frame of __vdso_trap
		{0x1018, &lr},
		{0x101a, &lr},
		{0x101c, &lr},
		// __vdso_trap continues
		{0x101e, new(raSaved(32))},
		{0x1022, new(raSaved(32))},
		{0x1024, new(riscvDelta(sp, 32, 0, 0))},
		{0x1026, &lr},
		{0x1028, nil},

		// __vdso_unimp: 'unimp' is reached by the branch
		{0x1034, new(raSaved(32))},
		{0x1036, new(raSaved(32))},
		{0x1038, new(riscvDelta(sp, 32, 0, 0))},
		{0x103a, &lr},
		{0x103c, new(raSaved(32))},
		// __vdso_after_unimp
		{0x1040, &lr},
		{0x1042, &lr},

		// __vdso_altlink: the call with the link register t0
		{0x1050, &invalid},
		{0x1054, &invalid},
		{0x1056, &invalid},
		{0x1058, &invalid},
		{0x105a, &invalid},
		// save_helper is not followed
		{0x105c, nil},
		{0x105e, nil},
		{0x1060, nil},

		// __vdso_raclobber: ra is overwritten, and it is not saved
		{0x1070, &invalid},
		{0x1072, &invalid},
		{0x1074, &invalid},
		{0x1076, &invalid},

		// __vdso_pop: the stack pointer is above the CFA
		{0x1080, &invalid},
		{0x1082, &invalid},
		{0x1084, &invalid},

		// __vdso_fall: it reaches __vdso_after_fall with its frame
		{0x1090, &invalid},
		{0x1092, &invalid},
		{0x1094, &invalid},
		// __vdso_after_fall
		{0x1098, &lr},
		{0x109a, &lr},

		// __vdso_tail: it reaches callee without a frame
		{0x10a0, &lr},
		// callee
		{0x10a2, &lr},
		{0x10a4, new(riscvDelta(sp, 16, 0, 0))},
		{0x10a6, new(raSaved(16))},
		{0x10aa, new(raSaved(16))},
		{0x10ac, new(riscvDelta(sp, 16, 0, 0))},
		{0x10ae, &lr},
		{0x10b0, nil},

		// __vdso_join: 'li a0, 0' is reached with a frame and without
		{0x10c0, &invalid},
		{0x10c2, &invalid},
		{0x10c4, &invalid},
		{0x10c6, &invalid},
		{0x10c8, &invalid},

		// __vdso_samejoin: 'ld ra, 8(sp)' is reached with the same frame twice
		{0x10d0, &lr},
		{0x10d2, new(riscvDelta(sp, 16, 0, 0))},
		{0x10d4, new(raSaved(16))},
		{0x10d6, new(raSaved(16))},
		{0x10d8, new(raSaved(16))},
		{0x10da, new(riscvDelta(sp, 16, 0, 0))},
		{0x10dc, &lr},
		{0x10de, nil},
	}

	for _, e := range expected {
		bb := intervals.Find(e.addr)
		if e.info == nil {
			require.Nilf(t, bb, "address %#x", e.addr)
			continue
		}
		require.NotNilf(t, bb, "address %#x", e.addr)
		var info sdtypes.UnwindInfo
		for _, delta := range bb.Deltas {
			if bb.Start+uint64(delta.Offset) > e.addr {
				break
			}
			info = delta.Info
		}
		require.Equalf(t, *e.info, info, "address %#x", e.addr)
	}
}

// riscvRandomInst returns the encoding of a random RISC-V instruction. The
// instructions which the stack delta synthesis follows and tracks are
// generated more often than others, and so are the register operands and the
// immediates with a meaning for it.
func riscvRandomInst(rnd *rand.Rand) []byte {
	// zero, ra, sp, t0, s0 and a0
	regs := []uint32{0, 1, 2, 5, 8, 10}
	reg := func() uint32 { return regs[rnd.IntN(len(regs))] }
	imm := func(bits int) uint32 {
		switch rnd.IntN(4) {
		case 0:
			// the most negative value
			return 1 << (bits - 1)
		case 1:
			// the most positive value
			return 1<<(bits-1) - 1
		case 2:
			// a small multiple of 8, negative or positive
			return uint32(rnd.IntN(33)-16) * 8 & (1<<bits - 1)
		default:
			return rnd.Uint32() & (1<<bits - 1)
		}
	}
	// The immediate of the branches and of 'jal' is in multiples of two.
	immB := func() uint32 {
		v := imm(12)
		return v>>11<<31 | v>>4&0x3f<<25 | v&0xf<<8 | v>>10&1<<7
	}
	immJ := func() uint32 {
		v := imm(20)
		return v>>19<<31 | v&0x3ff<<21 | v>>10&1<<20 | v>>11&0xff<<12
	}

	var inst uint32
	switch rnd.IntN(16) {
	case 0: // jal
		inst = immJ() | reg()<<7 | 0x6f
	case 1: // jalr
		inst = imm(12)<<20 | reg()<<15 | reg()<<7 | 0x67
	case 2: // beq, bne
		inst = immB() | reg()<<20 | reg()<<15 | uint32(rnd.IntN(2))<<12 | 0x63
	case 3, 4: // addi
		inst = imm(12)<<20 | reg()<<15 | reg()<<7 | 0x13
	case 5, 6: // sd
		v := imm(12)
		inst = v>>5<<25 | reg()<<20 | reg()<<15 | 3<<12 | v&0x1f<<7 | 0x23
	case 7, 8: // ld
		inst = imm(12)<<20 | reg()<<15 | 3<<12 | reg()<<7 | 0x03
	case 9: // auipc
		inst = imm(20)<<12 | reg()<<7 | 0x17
	case 10: // add
		inst = reg()<<20 | reg()<<15 | reg()<<7 | 0x33
	case 11: // ebreak, unimp
		inst = []uint32{0x00100073, 0xc0001073}[rnd.IntN(2)]
	case 12: // c.ret, c.nop, c.ebreak, c.unimp
		v := []uint16{0x8082, 0x0001, 0x9002, 0x0000}[rnd.IntN(4)]
		return binary.LittleEndian.AppendUint16(nil, v)
	case 13: // any compressed instruction
		v := uint16(rnd.Uint32())
		if v&3 == 3 {
			v &^= 1
		}
		return binary.LittleEndian.AppendUint16(nil, v)
	default: // any other instruction
		inst = rnd.Uint32() | 3
	}
	return binary.LittleEndian.AppendUint32(nil, inst)
}

// TestSynthesizeRiscvDeltasRandom follows random code images made of the
// instructions which matter for the stack delta synthesis. The code has no
// meaning: the synthesis has to end, and to stay inside the image.
func TestSynthesizeRiscvDeltasRandom(t *testing.T) {
	// The seed is fixed to make a failure reproducible.
	rnd := rand.New(rand.NewPCG(0x5eed, 64))

	for range 2000 {
		size := 2 + rnd.IntN(511)
		code := make([]byte, 0, size+4)
		for len(code) < size {
			code = append(code, riscvRandomInst(rnd)...)
		}
		// The image can end in the middle of an instruction.
		code = code[:size]

		// The image is also placed at both ends of the address space.
		base := []uint64{
			0, 2, 0x1000, 1 << 63,
			-uint64(size), -uint64(size) - 2, -uint64(size) - 0x1000,
		}[rnd.IntN(7)]
		entries := make([]uint64, 1+rnd.IntN(8))
		for i := range entries {
			// Some of the entries are odd, or outside of the image.
			entries[i] = base + uint64(rnd.IntN(size+8)) - 4
		}
		covered := base + uint64(rnd.IntN(size))

		insts := synthesizeRiscvDeltas(base, code, entries, func(pc uint64) bool {
			return pc >= covered && pc < covered+8
		})
		if base+uint64(size) < base {
			require.Nil(t, insts)
			continue
		}
		require.Len(t, insts, size/2)
		for i := range insts {
			switch insts[i].size {
			case 0:
			case 2, 4:
				require.LessOrEqual(t, i*2+int(insts[i].size), size)
			default:
				require.Failf(t, "invalid instruction", "size %d", insts[i].size)
			}
		}
	}
}

// sigreturnTestEbpf is the eBPF interface for the loading of the stack deltas of
// TestVDSORiscv64SigreturnSize.
type sigreturnTestEbpf struct {
	pmebpf.EbpfHandler
}

func (sigreturnTestEbpf) UpdateUnwindInfo(uint16, sdtypes.UnwindInfo) error {
	return nil
}

func (sigreturnTestEbpf) UpdateExeIDToStackDeltas(host.FileID, []pmebpf.StackDelta,
	[]pmebpf.StackDeltaPageDesc, uint64) (uint16, error) {
	return support.StackDeltaBucketSmallest, nil
}

// TestVDSORiscv64SigreturnSize verifies that the block of a signal return
// trampoline without an FDE ends at the next block, or at the end of the
// executable segment, whatever the size of its symbol. See
// testdata/vdso-sigreturn-riscv64.S.
func TestVDSORiscv64SigreturnSize(t *testing.T) {
	tests := map[string]struct {
		start, end uint64
	}{
		// It ends where the FDE of __vdso_getcpu starts.
		"vdso-sigreturn.riscv64": {start: 0x250, end: 0x260},
		// It ends at the end of the executable segment.
		"vdso-sigreturn-last.riscv64": {start: 0x260, end: 0x2a8},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			intervals := extractAndSynthesize(t, name)
			bb := intervals.Find(test.start)
			require.NotNil(t, bb)
			require.Equal(t, sdtypes.BasicBlock{
				Start:  test.start,
				End:    test.end,
				Deltas: sdtypes.StackDeltaArray{{Offset: 0, Info: sdtypes.UnwindInfoSignal}},
			}, *bb)

			state := &executableInfoManagerState{
				ebpf:            sigreturnTestEbpf{},
				unwindInfoIndex: map[sdtypes.UnwindInfo]uint16{},
			}
			_, err := state.loadDeltas(host.FileID(1), intervals)
			require.NoError(t, err)
		})
	}
}
