// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package elfunwindinfo

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"strings"
	"testing"
	"unsafe"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	sdtypes "go.opentelemetry.io/ebpf-profiler/nativeunwind/stackdeltatypes"
	"go.opentelemetry.io/ebpf-profiler/support"
	"go.opentelemetry.io/ebpf-profiler/testsupport"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Go 1.2 spec Appendix: PC-Value Table Encoding example
func TestPcval(t *testing.T) {
	res := []struct {
		val int32
		pc  uint
	}{
		{0, 0x2019},
		{32, 0x206b},
		{40, 0x206d},
		{48, 0x2073},
		{40, 0x2074},
		{32, 0x209b},
		{0, 0x209c},
	}
	data := []byte{
		0x02, 0x19, 0x40, 0x52, 0x10, 0x02, 0x10, 0x06,
		0x0f, 0x01, 0x0f, 0x27, 0x3f, 0x01, 0x00}
	p, ok := newPcval(data, 0x2000, 1)
	require.True(t, ok)
	i := 0
	for ; ok; ok = p.step() {
		t.Logf("Pcval %d, %x", p.val, p.pcEnd)
		// Guard the indexing below: a regression that makes the table step
		// further than expected should fail here, not panic.
		require.Less(t, i, len(res))
		assert.Equal(t, res[i].val, p.val)
		assert.Equal(t, res[i].pc, p.pcEnd)
		i++
	}
	assert.Equal(t, len(res), i)
}

// Pcval with sequence that would result in out-of-bound read. The truncated
// varint must be rejected rather than decoded as a zero delta: doing so would
// leave val at its -1 sentinel while reporting success.
func TestPcvalInvalid(t *testing.T) {
	data := []byte{0x81}
	p, ok := newPcval(data, 0x2000, 1)
	assert.False(t, ok)
	assert.Equal(t, int32(-1), p.val)
	assert.False(t, p.step())
}

// TestNewPcvalEmpty verifies that newPcval reports failure when the table has
// no decodable first entry, so that callers never see the -1 sentinel in val.
// The parse loops read val before their first step, so a sentinel would be
// emitted as unwind information: 7 on x86 (val+8) and -1 on arm64.
func TestNewPcvalEmpty(t *testing.T) {
	for _, test := range []struct {
		name string
		data []byte
	}{
		{"nil", nil},
		{"empty", []byte{}},
		{"terminator", []byte{0x00}},
		{"terminatorThenData", []byte{0x00, 0x02, 0x19}},
		{"truncatedFirstVarint", []byte{0x81}},
		{"truncatedSecondVarint", []byte{0x02}},
		{"truncatedContinuation", []byte{0x02, 0x81}},
	} {
		t.Run(test.name, func(t *testing.T) {
			p, ok := newPcval(test.data, 0x2000, 1)
			assert.False(t, ok)
			assert.Equal(t, int32(-1), p.val)
		})
	}
}

// Some strategy tests
func TestGoStrategy(t *testing.T) {
	res := []struct {
		file   string
		result strategy
	}{
		{"foo.go", strategyUnknown},
		{"foo.s", strategyDeltasWithoutFrame},
		{"go/src/crypto/elliptic/p256_asm.go", strategyDeltasWithFrame},
	}
	for _, x := range res {
		s := getSourceFileStrategyX86(x.file)
		assert.Equal(t, x.result, s)
	}
}

func TestParseGoPclntab(t *testing.T) {
	tests := map[string]struct {
		elfFile string
	}{
		// helloworld is a very basic Go binary without special build flags.
		"regular Go binary":       {elfFile: "testdata/helloworld"},
		"regular ARM64 Go binary": {elfFile: "testdata/helloworld.arm64"},
		// helloworld.pie is a Go binary that is build with PIE enabled.
		"PIE Go binary": {elfFile: "testdata/helloworld.pie"},
		// helloworld.stripped.pie is a Go binary that is build with PIE enabled and all debug
		// information stripped.
		"stripped PIE Go binary": {elfFile: "testdata/helloworld.stripped.pie"},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			testsupport.RequireGeneratedTestFile(t, test.elfFile)
			ef, err := pfelf.Open(test.elfFile)
			require.NoError(t, err)

			ee := elfExtractor{
				file:      ef,
				hooks:     &extractionFilter{},
				intervals: &sdtypes.IntervalData{},
			}
			err = ee.parseGoPclntab()
			require.NoError(t, err)
			assert.NotEmpty(t, ee.intervals.Blocks)
		})
	}
}

// TestRiscv64PclntabFunc verifies the stack deltas generated from the pcsp
// table of a riscv64 function, with the PC quantum of Go 1.26 and later, and
// with the one of the earlier Go versions.
func TestRiscv64PclntabFunc(t *testing.T) {
	// The frame of 32 bytes is set up after the stack check and the store of
	// LR, which are four PC quanta, and it is removed before the return.
	data := []byte{
		0x02, 0x04, // 0 for 4 quanta
		0x40, 0x12, // 32 for 18 quanta
		0x3f, 0x01, // 0 for 1 quantum
		0x00,
	}
	frame := sdtypes.UnwindInfo{
		BaseReg:    support.UnwindRegSp,
		Param:      32,
		AuxBaseReg: support.UnwindRegSp,
		AuxParam:   0,
	}

	for _, quantum := range []uint8{2, 4} {
		bb := sdtypes.BasicBlock{}
		parseRiscv64pclntabFunc(&bb, testPcvalEntries(t, data, quantum), strategyDeltasWithFrame)
		assert.Equal(t, sdtypes.StackDeltaArray{
			{Offset: 0, Info: sdtypes.UnwindInfoLR},
			{Offset: 4 * uint32(quantum), Info: frame},
			{Offset: 22 * uint32(quantum), Info: sdtypes.UnwindInfoLR},
		}, bb.Deltas, "quantum %d", quantum)
	}
}

// encodePcvalTable returns the pcvalue table with the given values, each for the
// given number of PC quanta.
func encodePcvalTable(vals []int32, quanta []uint32) []byte {
	var data []byte
	last := int32(-1)
	for i, val := range vals {
		delta := val - last
		data = binary.AppendUvarint(data, uint64(uint32(delta<<1)^uint32(delta>>31)))
		data = binary.AppendUvarint(data, uint64(quanta[i]))
		last = val
	}
	return append(data, 0)
}

// TestRiscv64SwitchFunc verifies the stack deltas of the assembly functions of
// the Go runtime which switch stacks on riscv64, and that only they get them.
func TestRiscv64SwitchFunc(t *testing.T) {
	lr := sdtypes.UnwindInfoLR
	frame8 := riscv64FrameInfo(8)
	frame48 := riscv64FrameInfo(48)

	tests := map[string]struct {
		name   string
		pcsp   []int32
		quanta []uint32
		ok     bool
		deltas sdtypes.StackDeltaArray
	}{
		"systemstack": {
			name: "runtime.systemstack",
			pcsp: []int32{0, 8, 0, 8, 0}, quanta: []uint32{3, 46, 2, 3, 2},
			ok: true,
			deltas: sdtypes.StackDeltaArray{
				{Offset: 0, Info: lr},
				{Offset: 6, Info: sdtypes.UnwindInfoGoSystemstack},
				{Offset: 98, Info: lr},
				{Offset: 102, Info: frame8},
				{Offset: 108, Info: lr},
			},
		},
		"morestack": {
			name: "runtime.morestack",
			pcsp: []int32{0, 8}, quanta: []uint32{39, 3},
			ok:     true,
			deltas: sdtypes.StackDeltaArray{{Offset: 0, Info: sdtypes.UnwindInfoGoMorestack}},
		},
		"mcall": {
			name: "runtime.mcall",
			pcsp: []int32{0, 16}, quanta: []uint32{23, 6},
			ok:     true,
			deltas: sdtypes.StackDeltaArray{{Offset: 0, Info: sdtypes.UnwindInfoGoMcall}},
		},
		"asmcgocall": {
			name: "runtime.asmcgocall",
			pcsp: []int32{0, 8, 24, 16}, quanta: []uint32{4, 30, 28, 2},
			ok: true,
			deltas: sdtypes.StackDeltaArray{
				{Offset: 0, Info: lr},
				{Offset: 8, Info: sdtypes.UnwindInfoGoSystemstack},
				{Offset: 68, Info: sdtypes.UnwindInfoGoAsmcgocall},
				{Offset: 124, Info: lr},
			},
		},
		"asmcgocall of Go 1.27": {
			name: "runtime.asmcgocall",
			pcsp: []int32{0, 8, 24, 16, 24, 40, 32}, quanta: []uint32{3, 25, 19, 2, 4, 8, 2},
			ok: true,
			deltas: sdtypes.StackDeltaArray{
				{Offset: 0, Info: lr},
				{Offset: 6, Info: sdtypes.UnwindInfoGoSystemstack},
				{Offset: 56, Info: sdtypes.UnwindInfoGoAsmcgocall},
				{Offset: 94, Info: lr},
				{Offset: 98, Info: frame8},
				{Offset: 106, Info: sdtypes.UnwindInfoGoAsmcgocall},
				{Offset: 122, Info: lr},
			},
		},
		"nanotime1": {
			name: "runtime.nanotime1",
			pcsp: []int32{0, 48, 72, 24, 72, 24}, quanta: []uint32{3, 32, 46, 2, 17, 2},
			ok: true,
			deltas: sdtypes.StackDeltaArray{
				{Offset: 0, Info: lr},
				{Offset: 6, Info: sdtypes.UnwindInfoGoVdsosetup},
				{Offset: 70, Info: sdtypes.UnwindInfoGoVdsocall},
				{Offset: 162, Info: lr},
				{Offset: 166, Info: frame48},
				{Offset: 200, Info: lr},
			},
		},
		// The wrapper for the calls with the other ABI is Go code.
		"asmcgocall wrapper": {
			name: "runtime.asmcgocall",
			pcsp: []int32{0, 32, 0}, quanta: []uint32{3, 8, 2},
		},
		"walltime wrapper": {
			name: "runtime.walltime",
			pcsp: []int32{0, 24, 0}, quanta: []uint32{3, 8, 2},
		},
		// Unknown code of the assembly function ends the stack.
		"unknown asmcgocall": {
			name: "runtime.asmcgocall",
			pcsp: []int32{0, 8, 24, 16, 8}, quanta: []uint32{3, 25, 19, 2, 4},
			ok:     true,
			deltas: sdtypes.StackDeltaArray{{Offset: 0, Info: sdtypes.UnwindInfoStop}},
		},
		"unknown systemstack": {
			name: "runtime.systemstack",
			pcsp: []int32{0, 8, 0}, quanta: []uint32{3, 46, 2},
			ok:     true,
			deltas: sdtypes.StackDeltaArray{{Offset: 0, Info: sdtypes.UnwindInfoStop}},
		},
		"unknown mcall": {
			name: "runtime.mcall",
			pcsp: []int32{0}, quanta: []uint32{29},
			ok:     true,
			deltas: sdtypes.StackDeltaArray{{Offset: 0, Info: sdtypes.UnwindInfoStop}},
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			funcs, ok := riscv64SwitchFuncs[test.name]
			require.True(t, ok)
			entries := testPcvalEntries(t, encodePcvalTable(test.pcsp, test.quanta), 2)
			bb := sdtypes.BasicBlock{}
			assert.Equal(t, test.ok, parseRiscv64SwitchFunc(&bb, entries, funcs))
			assert.Equal(t, test.deltas, bb.Deltas)
		})
	}
}

// TestRiscv64InjectedCall verifies the stack deltas of a function which the
// signal handler of the Go runtime makes the interrupted code call, with the
// pcsp table of runtime.asyncPreempt: its frame of 464 bytes is removed
// together with the link register which the signal handler pushed.
func TestRiscv64InjectedCall(t *testing.T) {
	data := encodePcvalTable([]int32{0, 464, -8}, []uint32{3, 120, 2})

	bb := sdtypes.BasicBlock{}
	require.True(t, parseRiscv64InjectedCall(&bb, testPcvalEntries(t, data, 2)))
	assert.Equal(t, sdtypes.StackDeltaArray{
		{Offset: 0, Info: sdtypes.UnwindInfo{
			Flags:      support.UnwindFlagInjectedCall,
			BaseReg:    support.UnwindRegSp,
			Param:      8,
			AuxBaseReg: support.UnwindRegLr,
		}},
		{Offset: 6, Info: sdtypes.UnwindInfo{
			Flags:      support.UnwindFlagInjectedCall,
			BaseReg:    support.UnwindRegSp,
			Param:      472,
			AuxBaseReg: support.UnwindRegSp,
		}},
		{Offset: 246, Info: sdtypes.UnwindInfoInvalid},
	}, bb.Deltas)

	for _, name := range []string{"runtime.asyncPreempt", "runtime.sigpanic",
		"runtime.debugCallV2"} {
		assert.NotNil(t, getRiscv64FuncParser(name), name)
	}
	assert.Nil(t, getRiscv64FuncParser("runtime.asyncPreempt2"))

	// Other code with a negative value has no valid stack delta there.
	bb = sdtypes.BasicBlock{}
	parseRiscv64pclntabFunc(&bb, testPcvalEntries(t, data, 2), strategyDeltasWithFrame)
	assert.Equal(t, sdtypes.StackDeltaArray{
		{Offset: 0, Info: sdtypes.UnwindInfoLR},
		{Offset: 6, Info: riscv64FrameInfo(464)},
		{Offset: 246, Info: sdtypes.UnwindInfoInvalid},
	}, bb.Deltas)
}

// TestParseGoPclntabRiscv64 verifies the stack deltas of a riscv64 Go binary,
// which has no frame pointers.
func TestParseGoPclntabRiscv64(t *testing.T) {
	testsupport.RequireGeneratedTestFile(t, "testdata/helloworld.riscv64")
	ef, err := pfelf.Open("testdata/helloworld.riscv64")
	require.NoError(t, err)
	defer ef.Close()
	require.Equal(t, elf.EM_RISCV, ef.Machine)

	ee := elfExtractor{
		file:      ef,
		hooks:     &extractionFilter{},
		intervals: &sdtypes.IntervalData{},
	}
	err = ee.parseGoPclntab()
	require.NoError(t, err)

	g, err := NewGopclntab(ef)
	require.NoError(t, err)
	defer g.Close()
	// Go 1.26 and later generate compressed instructions.
	assert.Contains(t, []uint8{2, 4}, g.quantum)

	// deltasAt returns the stack deltas of the code from start to end.
	deltasAt := func(name string, start, end uint64) []sdtypes.UnwindInfo {
		var infos []sdtypes.UnwindInfo
		for addr := start; addr < end; {
			bb := ee.intervals.Find(addr)
			require.NotNilf(t, bb, "%s at %#x", name, addr)
			for i, delta := range bb.Deltas {
				deltaStart := bb.Start + uint64(delta.Offset)
				deltaEnd := bb.End
				if i+1 < len(bb.Deltas) {
					deltaEnd = bb.Start + uint64(bb.Deltas[i+1].Offset)
				}
				if deltaEnd > start && deltaStart < end {
					infos = append(infos, delta.Info)
				}
			}
			addr = bb.End
		}
		return infos
	}
	// deltas returns the stack deltas of the function.
	deltas := func(name string) []sdtypes.UnwindInfo {
		sym, err := g.LookupSymbol(libpf.SymbolName(name))
		require.NoError(t, err, name)
		return deltasAt(name, uint64(sym.Address), uint64(sym.Address)+sym.Size)
	}

	// A function with a frame: LR is valid until the frame is set up, and
	// after it is removed. The return address is at the top-of-stack between.
	// The call to runtime.morestack_noctxt follows the return.
	mainFunc := deltas("main.main")
	require.GreaterOrEqual(t, len(mainFunc), 3)
	assert.Equal(t, sdtypes.UnwindInfoLR, mainFunc[0])
	assert.Equal(t, uint8(support.UnwindRegSp), mainFunc[1].BaseReg)
	assert.Positive(t, mainFunc[1].Param)
	assert.Zero(t, mainFunc[1].Param%8)
	assert.Equal(t, uint8(support.UnwindRegSp), mainFunc[1].AuxBaseReg)
	assert.Zero(t, mainFunc[1].AuxParam)
	assert.Equal(t, sdtypes.UnwindInfoLR, mainFunc[len(mainFunc)-1])

	// A leaf function without a frame.
	assert.Equal(t, []sdtypes.UnwindInfo{sdtypes.UnwindInfoLR}, deltas("runtime.memequal"))

	// The call trampolines of the linker have no pcsp table, and no frame.
	for i := 0; i < g.numFuncs; i++ {
		_, funcOff := g.getFuncMapEntry(i)
		_, fun := g.getFunc(funcOff)
		require.NotNil(t, fun)
		name := getString(g.funcnametab, int(fun.nameOff))
		if strings.Contains(name, "-tramp") {
			assert.Zero(t, fun.pcspOff, name)
			assert.Equal(t, []sdtypes.UnwindInfo{sdtypes.UnwindInfoLR}, deltas(name), name)
		}
	}

	// The functions which end a stack. The entry of the Go runtime sets up a
	// frame which holds no return address.
	for _, name := range []string{"runtime.goexit", "runtime.mstart", "runtime.rt0_go"} {
		assert.Equal(t, []sdtypes.UnwindInfo{sdtypes.UnwindInfoStop}, deltas(name), name)
	}

	// The functions which switch to another stack are unwound from what they
	// save. Go 1.27 adds the code for a thread without a g to asmcgocall, and
	// the wrapper for the calls with the other ABI has its name.
	lr := sdtypes.UnwindInfoLR
	vdsoCall := []sdtypes.UnwindInfo{lr, sdtypes.UnwindInfoGoVdsosetup, sdtypes.UnwindInfoGoVdsocall,
		lr, riscv64FrameInfo(48), lr}
	asmcgocall := []sdtypes.UnwindInfo{lr, sdtypes.UnwindInfoGoSystemstack,
		sdtypes.UnwindInfoGoAsmcgocall, lr}
	switchFuncs := map[string][][]sdtypes.UnwindInfo{
		"runtime.morestack": {{sdtypes.UnwindInfoGoMorestack}},
		"runtime.mcall":     {{sdtypes.UnwindInfoGoMcall}},
		"runtime.systemstack": {{lr, sdtypes.UnwindInfoGoSystemstack, lr,
			riscv64FrameInfo(8), lr}},
		"runtime.nanotime1": {vdsoCall},
		"runtime.walltime":  {vdsoCall},
		"runtime.asmcgocall": {asmcgocall,
			append(append([]sdtypes.UnwindInfo{}, asmcgocall...), riscv64FrameInfo(8),
				sdtypes.UnwindInfoGoAsmcgocall, lr)},
	}
	found := map[string]int{}
	for i := 0; i < g.numFuncs; i++ {
		_, funcOff := g.getFuncMapEntry(i)
		funcPc, fun := g.getFunc(funcOff)
		require.NotNil(t, fun)
		name := getString(g.funcnametab, int(fun.nameOff))
		want, ok := switchFuncs[name]
		if !ok {
			continue
		}
		endPc, _ := g.getFuncMapEntry(i + 1)
		infos := deltasAt(name, uint64(funcPc), uint64(endPc))
		if len(infos) == 3 && infos[1].Flags&support.UnwindFlagCommand == 0 {
			// The wrapper: Go code with a frame.
			assert.Equal(t, []sdtypes.UnwindInfo{lr, riscv64FrameInfo(infos[1].Param), lr},
				infos, name)
			continue
		}
		assert.Contains(t, want, infos, name)
		found[name]++
	}
	for name := range switchFuncs {
		assert.Equal(t, 1, found[name], name)
	}

	// The functions which the signal handler makes the interrupted code call:
	// its frame is 8 bytes above theirs.
	for _, name := range []string{"runtime.asyncPreempt", "runtime.sigpanic"} {
		infos := deltas(name)
		require.GreaterOrEqual(t, len(infos), 2, name)
		assert.Equal(t, uint8(support.UnwindFlagInjectedCall), infos[0].Flags, name)
		assert.Equal(t, int32(8), infos[0].Param, name)
		assert.Equal(t, uint8(support.UnwindRegLr), infos[0].AuxBaseReg, name)
		assert.Equal(t, uint8(support.UnwindFlagInjectedCall), infos[1].Flags, name)
		assert.Greater(t, infos[1].Param, int32(8), name)
		assert.Zero(t, infos[1].Param%8, name)
		assert.Equal(t, uint8(support.UnwindRegSp), infos[1].AuxBaseReg, name)
		for _, info := range infos {
			if info != sdtypes.UnwindInfoInvalid {
				assert.Equal(t, uint8(support.UnwindFlagInjectedCall), info.Flags, name)
			}
		}
	}
	asyncPreempt := deltas("runtime.asyncPreempt")
	assert.Equal(t, sdtypes.UnwindInfoInvalid, asyncPreempt[len(asyncPreempt)-1])

	// time.now is Go code.
	now := deltas("time.now")
	require.Len(t, now, 3)
	assert.Equal(t, []sdtypes.UnwindInfo{lr, riscv64FrameInfo(now[1].Param), lr}, now)

	// No function uses the frame pointer.
	for _, bb := range ee.intervals.Blocks {
		for _, delta := range bb.Deltas {
			require.NotEqual(t, sdtypes.UnwindInfoFramePointer, delta.Info)
			require.NotEqual(t, uint8(support.UnwindRegFp), delta.Info.BaseReg)
		}
	}
}

// TestSearchGoPclntabRiscv64 verifies that the pclntab of a riscv64 Go binary
// is found by its header.
func TestSearchGoPclntabRiscv64(t *testing.T) {
	testsupport.RequireGeneratedTestFile(t, "testdata/helloworld.riscv64")
	ef, err := pfelf.Open("testdata/helloworld.riscv64")
	require.NoError(t, err)
	defer ef.Close()

	section := ef.Section(".gopclntab")
	require.NotNil(t, section)

	data, offset, err := searchGoPclntab(ef)
	require.NoError(t, err)
	require.NotEmpty(t, data)
	assert.Equal(t, int64(section.Offset), offset)

	// The signatures differ by the PC quantum.
	assert.Equal(t, [][]byte{
		{0xff, 0xff, 0xff, 0x00, 0x00, 0x02, 0x08},
		{0xff, 0xff, 0xff, 0x00, 0x00, 0x04, 0x08},
	}, pclntabHeaderSignatures(elf.EM_RISCV))
}

func TestTextStart(t *testing.T) {
	testsupport.RequireGeneratedTestFile(t, "testdata/helloworld.linkexternal")
	ef, err := pfelf.Open("testdata/helloworld.linkexternal")
	require.NoError(t, err)
	defer ef.Close()

	var runtimeTextAddr uintptr
	ef.VisitSymbols(func(sym libpf.Symbol) bool {
		if sym.Name == "runtime.text" {
			runtimeTextAddr = uintptr(sym.Address)
			return false
		}
		return true
	})
	require.NotZero(t, runtimeTextAddr)

	g, err := NewGopclntab(ef)
	require.NoError(t, err)
	require.NotNil(t, g)
	defer g.Close()

	require.Equal(t, runtimeTextAddr, g.textStart)

	// stripped binary should have the same text start
	testsupport.RequireGeneratedTestFile(t, "testdata/helloworld.linkexternal.stripped")
	efStripped, err := pfelf.Open("testdata/helloworld.linkexternal.stripped")
	require.NoError(t, err)
	defer efStripped.Close()
	gStripped, err := NewGopclntab(efStripped)
	require.NoError(t, err)
	require.NotNil(t, gStripped)
	defer gStripped.Close()

	require.Equal(t, runtimeTextAddr, gStripped.textStart)
}

// TestGetPcvalBounds verifies that an out-of-range pcval offset, which is
// untrusted data from the pclntab function descriptor, is rejected rather than
// slicing out of bounds. The negative cases must not panic with "slice bounds
// out of range".
func TestGetPcvalBounds(t *testing.T) {
	g := &Gopclntab{
		pctab:   []byte{0x02, 0x19, 0x00},
		quantum: 1,
	}
	for _, test := range []struct {
		name    string
		offs    int32
		wantErr string
	}{
		{"negative", -1, "out of bounds"},
		{"minInt32", math.MinInt32, "out of bounds"},
		{"pastEnd", int32(len(g.pctab) + 1), "out of bounds"},
		{"maxInt32", math.MaxInt32, "out of bounds"},
		// An offset of exactly len(pctab) yields an empty table rather than an
		// out of range slice, so it has to be caught by the bounds check and
		// not by the empty table check further down.
		{"atEnd", int32(len(g.pctab)), "out of bounds"},
		// In bounds, but pointing at the end-of-table marker.
		{"terminator", 2, "has no valid first entry"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := g.getPcval(test.offs, 0x2000)
			require.ErrorContains(t, err, test.wantErr)
		})
	}

	// A valid offset still decodes the table.
	p, err := g.getPcval(0, 0x2000)
	require.NoError(t, err)
	assert.Equal(t, int32(0), p.val)
	assert.Equal(t, uint(0x2019), p.pcEnd)
}

// TestGetPcvalSentinel verifies that a table whose first entry steps
// successfully, but leaves val negative, is rejected. Rejecting truncated
// varints is not enough on its own: a non-canonical encoding of zero decodes
// fine, so the -1 sentinel survives a successful step and would be emitted as
// unwind information, as Param 7 on x86 (val+8) or -1 on arm64.
//
// The expected reason is asserted, not just that some error is returned, so
// that a case cannot silently start being caught by an earlier check and stop
// testing what its name says.
func TestGetPcvalSentinel(t *testing.T) {
	for _, test := range []struct {
		name    string
		pctab   []byte
		wantErr string
	}{
		// 0x80 0x00 is a non-canonical encoding of 0, then a pc delta of 2.
		// The value is unchanged, so val is still the sentinel, but unlike a
		// truncated table this steps successfully.
		{"nonCanonicalZero", []byte{0x80, 0x00, 0x02, 0x00},
			"starts with negative value -1"},
		// The same value, with the maximum padding getInt will consume before
		// the shift stops contributing.
		{"nonCanonicalZeroLong", []byte{0x80, 0x80, 0x80, 0x00, 0x02, 0x00},
			"starts with negative value -1"},
		// A negative delta, taking val below the sentinel rather than leaving
		// it there. Rejected by value, not by being the sentinel.
		{"negativeDelta", []byte{0x03, 0x02, 0x00},
			"starts with negative value -3"},
		// A canonical zero cannot be encoded as a leading 0x00, because that
		// byte is the end-of-table marker. That is precisely why the
		// non-canonical encoding above is the interesting case. Kept to pin
		// that behavior: this is rejected as an empty table, not by value.
		{"leadingTerminator", []byte{0x00, 0x02, 0x00},
			"has no valid first entry"},
	} {
		t.Run(test.name, func(t *testing.T) {
			g := &Gopclntab{pctab: test.pctab, quantum: 1}
			_, err := g.getPcval(0, 0x2000)
			require.ErrorContains(t, err, test.wantErr)
		})
	}
}

// TestGetFuncOverflow verifies that a function offset near the top of the
// address space does not wrap around the bounds check in getFunc. funcOff is
// read verbatim from the file as a 64-bit value for pre-Go1.18 pclntab.
// Check that these cases don't panic with "index out of range", and that the
// accepted ones return a pclntabFunc that fits in the table.
//
// go1_2 is not covered because NewGopclntab rejects it as an unsupported
// header, so getFunc is unreachable for it.
func TestGetFuncOverflow(t *testing.T) {
	// getFunc skips over the function start PC, whose width depends on the
	// pclntab version, before returning the pclntabFunc that follows it.
	// funSize has to account for both parts. This mirrors how NewGopclntab
	// sets funSize; the test builds the struct directly, so it covers getFunc
	// rather than that assignment, which real binaries exercise.
	for _, version := range []uint8{go1_16, go1_18, go1_20} {
		t.Run(fmt.Sprintf("version%d", version), func(t *testing.T) {
			g := &Gopclntab{
				functab: make([]byte, 128),
				version: version,
				ptrSize: 8,
			}
			if version >= go1_18 {
				g.funSize = 4 + uint8(unsafe.Sizeof(pclntabFunc{}))
			} else {
				g.funSize = g.ptrSize + uint8(unsafe.Sizeof(pclntabFunc{}))
			}
			tabStart := uintptr(unsafe.Pointer(&g.functab[0]))
			tabEnd := tabStart + uintptr(len(g.functab))

			for _, test := range []struct {
				name    string
				funcOff uintptr
			}{
				{"maxUintptr", ^uintptr(0)},
				{"wrapsToZero", ^uintptr(0) - uintptr(g.funSize) + 1},
				{"justPastEnd", uintptr(len(g.functab))},
				{"lastByte", uintptr(len(g.functab) - 1)},
				{"oneTooFar", uintptr(len(g.functab)) - uintptr(g.funSize) + 1},
			} {
				t.Run(test.name, func(t *testing.T) {
					pc, fun := g.getFunc(test.funcOff)
					assert.Zero(t, pc)
					assert.Nil(t, fun)
				})
			}

			// The last offset that still fits a full function descriptor is
			// accepted, and the descriptor ends exactly at the end of the
			// table: the bound is tight, and never returns a pclntabFunc
			// reaching past the mapping.
			lastValid := uintptr(len(g.functab)) - uintptr(g.funSize)
			_, fun := g.getFunc(lastValid)
			require.NotNil(t, fun)
			funEnd := uintptr(unsafe.Pointer(fun)) + unsafe.Sizeof(pclntabFunc{})
			assert.Equal(t, tabEnd, funEnd)

			// An in-range offset is still accepted, and stays in bounds.
			_, fun = g.getFunc(0)
			require.NotNil(t, fun)
			funEnd = uintptr(unsafe.Pointer(fun)) + unsafe.Sizeof(pclntabFunc{})
			assert.GreaterOrEqual(t, tabEnd, funEnd)
		})
	}
}

// testPcvalEntries returns the entries of the pcval table in data of a function
// which ends with the table.
func testPcvalEntries(t *testing.T, data []byte, quantum uint8) []pcvalEntry {
	t.Helper()
	p, ok := newPcval(data, 0, quantum)
	require.True(t, ok)
	entries, err := funcPcvalEntries(nil, p, math.MaxUint64)
	require.NoError(t, err)
	return entries
}

// TestFuncPcvalEntries verifies that only the entries of a pcval table which
// describe the code of the function are read.
func TestFuncPcvalEntries(t *testing.T) {
	data := encodePcvalTable([]int32{0, 32, 0, 48, 0}, []uint32{2, 10, 1, 6, 1})
	p, ok := newPcval(data, 0, 2)
	require.True(t, ok)

	tests := map[string]struct {
		size    uint64
		entries []pcvalEntry
	}{
		"whole table": {
			size:    40,
			entries: []pcvalEntry{{0, 0}, {4, 32}, {24, 0}, {26, 48}, {38, 0}},
		},
		"larger function": {
			size:    1 << 40,
			entries: []pcvalEntry{{0, 0}, {4, 32}, {24, 0}, {26, 48}, {38, 0}},
		},
		"entry ending at the function end": {
			size:    24,
			entries: []pcvalEntry{{0, 0}, {4, 32}},
		},
		"entry reaching past the function end": {
			size:    25,
			entries: []pcvalEntry{{0, 0}, {4, 32}, {24, 0}},
		},
		"empty function": {
			size:    0,
			entries: []pcvalEntry{{0, 0}},
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			entries, err := funcPcvalEntries([]pcvalEntry{{1, 1}}, p, test.size)
			require.NoError(t, err)
			assert.Equal(t, test.entries, entries)
		})
	}

	// An entry which does not advance the pc is an error.
	data = encodePcvalTable([]int32{0, 32, 0}, []uint32{2, 0, 1})
	p, ok = newPcval(data, 0, 2)
	require.True(t, ok)
	_, err := funcPcvalEntries(nil, p, 40)
	require.ErrorContains(t, err, "does not advance")

	// So is a first entry which does not.
	data = encodePcvalTable([]int32{0, 32, 0}, []uint32{0, 2, 1})
	p, ok = newPcval(data, 0, 2)
	require.True(t, ok)
	_, err = funcPcvalEntries(nil, p, 40)
	require.ErrorContains(t, err, "does not advance")

	// So is a pc which wraps around.
	data = encodePcvalTable([]int32{0, 32, 0}, []uint32{2, math.MaxUint32, 1})
	p, ok = newPcval(data, 0, math.MaxUint8)
	require.True(t, ok)
	p.pcEnd = math.MaxUint - 3
	_, err = funcPcvalEntries(nil, p, math.MaxUint64)
	require.ErrorContains(t, err, "does not advance")
}

// TestFuncPcvalEntriesLimit verifies that a function with more pcval entries than
// the largest stack delta map holds is an error.
func TestFuncPcvalEntriesLimit(t *testing.T) {
	vals := make([]int32, maxStackDeltas)
	quanta := make([]uint32, maxStackDeltas)
	for i := range vals {
		vals[i] = int32(i&1) * 8
		quanta[i] = 1
	}
	p, ok := newPcval(encodePcvalTable(vals[:maxStackDeltas-1], quanta), 0, 2)
	require.True(t, ok)
	entries, err := funcPcvalEntries(nil, p, math.MaxUint64)
	require.NoError(t, err)
	assert.Len(t, entries, maxStackDeltas-1)

	p, ok = newPcval(encodePcvalTable(vals, quanta), 0, 2)
	require.True(t, ok)
	_, err = funcPcvalEntries(nil, p, math.MaxUint64)
	require.ErrorIs(t, err, errTooManyDeltas)
}

// TestParseGoPclntabSharedTable verifies that the stack deltas of a riscv64 Go
// binary whose functions all share one long pcsp table cover only the code of
// each function: their number is bounded by the size of the code.
func TestParseGoPclntabSharedTable(t *testing.T) {
	testsupport.RequireGeneratedTestFile(t, "testdata/helloworld.riscv64")
	data, err := os.ReadFile("testdata/helloworld.riscv64")
	require.NoError(t, err)
	ef, err := pfelf.NewFile(bytes.NewReader(data), 0, false)
	require.NoError(t, err)
	section := ef.Section(".gopclntab")
	require.NotNil(t, section)
	g, err := NewGopclntab(ef)
	require.NoError(t, err)
	require.GreaterOrEqual(t, g.version, uint8(go1_18))
	base := int(section.Offset)
	pctab := data[base+int(g.pctabOffset) : base+int(g.pclnOffset)]
	functab := data[base+int(g.pclnOffset):]
	numFuncs := g.numFuncs
	textStart, _ := g.getFuncMapEntry(0)
	textEnd, _ := g.getFuncMapEntry(numFuncs)
	funcOffs := make([]uintptr, numFuncs)
	for i := range funcOffs {
		_, funcOffs[i] = g.getFuncMapEntry(i)
	}
	require.NoError(t, g.Close())
	require.NoError(t, ef.Close())

	// The table at the offset 1 starts with the value 0 for one quantum, and
	// continues with the values 8 and 0 in turn, one quantum each.
	table := []byte{0x02, 0x01}
	for len(table) < len(pctab)-8 {
		table = append(table, 0x10, 0x01, 0x0f, 0x01)
	}
	clear(pctab)
	copy(pctab[1:], table)
	// Each function of Go 1.18 and later starts with its entry offset, name
	// offset, argument size, deferreturn offset, and its pcsp, pcfile and
	// pcln offsets.
	for _, funcOff := range funcOffs {
		fields := functab[funcOff:]
		binary.LittleEndian.PutUint32(fields[16:], 1)
		binary.LittleEndian.PutUint32(fields[20:], 0)
	}
	require.Greater(t, uint64(len(table)/2)*uint64(numFuncs), uint64(1)<<24)

	ef, err = pfelf.NewFile(bytes.NewReader(data), 0, false)
	require.NoError(t, err)
	defer ef.Close()
	ee := elfExtractor{
		file:      ef,
		hooks:     &extractionFilter{},
		intervals: &sdtypes.IntervalData{},
	}
	require.NoError(t, ee.parseGoPclntab())

	// Each delta is at an instruction of its function.
	numDeltas := 0
	for _, bb := range ee.intervals.Blocks {
		for _, delta := range bb.Deltas {
			require.Less(t, uint64(delta.Offset), bb.End-bb.Start)
		}
		numDeltas += len(bb.Deltas)
	}
	assert.Equal(t, int(ee.intervals.NumDeltas), numDeltas)
	assert.LessOrEqual(t, uint64(numDeltas), uint64(textEnd-textStart)/2+uint64(numFuncs))
}

// TestFunctionUnwindInfoRiscv64 verifies the functions which end the stack only on
// riscv64.
func TestFunctionUnwindInfoRiscv64(t *testing.T) {
	for _, name := range []string{"runtime.rt0_go", "crosscall2"} {
		assert.Equal(t, &sdtypes.UnwindInfoStop,
			getFunctionUnwindInfo(name, elf.EM_RISCV, false), name)
		for _, arch := range []elf.Machine{elf.EM_X86_64, elf.EM_AARCH64} {
			for _, useFP := range []bool{false, true} {
				assert.Nil(t, getFunctionUnwindInfo(name, arch, useFP), name)
			}
		}
	}
}

// BenchmarkParseGoPclntabRiscv64 measures the stack delta extraction of a riscv64
// Go binary, in which every function gets the stack deltas of its pcsp table.
func BenchmarkParseGoPclntabRiscv64(b *testing.B) {
	ef, err := pfelf.Open("testdata/helloworld.riscv64")
	if err != nil {
		b.Skipf("generated test file: %v", err)
	}
	defer ef.Close()

	b.ReportAllocs()
	for b.Loop() {
		ee := elfExtractor{
			file:      ef,
			hooks:     &extractionFilter{},
			intervals: &sdtypes.IntervalData{},
		}
		require.NoError(b, ee.parseGoPclntab())
	}
}
