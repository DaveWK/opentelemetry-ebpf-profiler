package support

import (
	"runtime"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"
)

func TestSizeOfCGoStruct(t *testing.T) {
	tests := []struct {
		// Name of Go wrapper struct
		name  string
		input uintptr
		want  uintptr
	}{
		{name: "PHPProcInfo", input: unsafe.Sizeof(PHPProcInfo{}),
			want: sizeof_PHPProcInfo},
		{name: "RubyProcInfo", input: unsafe.Sizeof(RubyProcInfo{}),
			want: sizeof_RubyProcInfo},
		{name: "ThreadContextProcInfo", input: unsafe.Sizeof(ThreadContextProcInfo{}),
			want: sizeof_ThreadContextProcInfo},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equalf(t, tt.want, tt.input,
				"unsafe.Sizeof(%v{}) = %v, want %v", tt.name, tt.input, tt.want)
		})
	}
}

func TestLoadCollectionSpecProgFlags(t *testing.T) {
	coll, err := LoadCollectionSpec()
	require.NoError(t, err)
	require.NotEmpty(t, coll.Programs)

	var want uint32
	if runtime.GOARCH == "riscv64" {
		want = bpfFAnyAlignment
	}
	for name, prog := range coll.Programs {
		require.Equalf(t, want, prog.Flags, "unexpected load flags for %s", name)
	}
}
