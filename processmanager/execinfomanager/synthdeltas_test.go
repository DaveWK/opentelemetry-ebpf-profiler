// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package execinfomanager // import "go.opentelemetry.io/ebpf-profiler/processmanager/execinfomanager"

import (
	"os"
	"testing"

	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/nativeunwind/elfunwindinfo"
	sdtypes "go.opentelemetry.io/ebpf-profiler/nativeunwind/stackdeltatypes"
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
