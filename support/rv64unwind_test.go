// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"bufio"
	"bytes"
	"errors"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// rv64UnwindDir holds the tests of the riscv64 code of the eBPF unwinder.
const rv64UnwindDir = "ebpf/testdata/rv64unwind"

// TestRiscv64EBPFUnwinders runs the tests of the riscv64 code of the eBPF unwinder
// in ebpf/testdata/rv64unwind/harness.c. They are built for riscv64 with clang and
// ld.lld, without a C library, and run under qemu-riscv64-static or qemu-riscv64
// unless the host is riscv64. The test is skipped if one of these tools is missing.
func TestRiscv64EBPFUnwinders(t *testing.T) {
	clang := lookPathOrSkip(t, "clang")
	lookPathOrSkip(t, "ld.lld")
	var runner []string
	if runtime.GOARCH != "riscv64" {
		qemu, err := exec.LookPath("qemu-riscv64-static")
		if err != nil {
			qemu = lookPathOrSkip(t, "qemu-riscv64")
		}
		runner = []string{qemu}
	}

	flags := []string{
		"--target=riscv64-linux-gnu", "-march=rv64gc", "-mabi=lp64d", "-mno-relax",
		"-ffreestanding", "-nostdlib", "-static", "-fno-pic", "-fuse-ld=lld",
		"-fno-stack-protector", "-O1", "-std=gnu17",
		"-Wall", "-Wextra", "-Werror", "-Wno-address-of-packed-member", "-Wno-unused-label",
		"-Wno-sign-compare", "-Wno-unused-parameter", "-Wno-unused-function",
		"-fno-strict-aliasing",
	}
	if out, err := exec.Command(clang, "-print-targets").Output(); err != nil ||
		!bytes.Contains(out, []byte("riscv64")) {
		t.Skipf("the riscv64 eBPF unwinder tests need a clang with the riscv64 target: %v", err)
	}

	bin := filepath.Join(t.TempDir(), "harness")
	build := exec.Command(clang, append(flags, "-I", "ebpf", "-o", bin,
		filepath.Join(rv64UnwindDir, "harness.c"))...)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building %s/harness.c: %v\n%s", rv64UnwindDir, err, out)
	}

	cmd := append(runner, bin)
	out, err := exec.Command(cmd[0], cmd[1:]...).Output()
	var exitErr *exec.ExitError
	if err != nil && !errors.As(err, &exitErr) {
		t.Fatalf("running %v: %v", cmd, err)
	}

	cases, failed := 0, 0
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := scanner.Text()
		result, rest, _ := strings.Cut(line, " ")
		if result != "PASS" && result != "FAIL" {
			continue
		}
		name, _, _ := strings.Cut(rest, ":")
		cases++
		if result == "FAIL" {
			failed++
		}
		t.Run(name, func(t *testing.T) {
			if result == "FAIL" {
				t.Error(line)
			}
		})
	}
	if cases == 0 {
		t.Fatalf("no test cases in the output of %v:\n%s", cmd, out)
	}
	if (err != nil) != (failed != 0) {
		t.Errorf("%v: exit status %v with %d of %d cases failed:\n%s", cmd, err, failed,
			cases, out)
	}
}

func lookPathOrSkip(t *testing.T, name string) string {
	t.Helper()
	path, err := exec.LookPath(name)
	if err != nil {
		t.Skipf("the riscv64 eBPF unwinder tests need %s: %v", name, err)
	}
	return path
}
