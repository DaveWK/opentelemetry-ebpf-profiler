// Code which the stack delta synthesis of the riscv64 vDSO has to survive. The
// file is named as the vDSO of the Linux kernel, but none of it is found there.
//
// vdso-edge.riscv64 is built from this file with GCC 16.2.1 and binutils 2.47:
//   riscv64-linux-gnu-gcc -shared -nostdlib -s -Wl,-soname,linux-vdso.so.1 \
//     -Wl,--build-id=none -Wl,--hash-style=gnu -Wl,--section-start=.text=0x1000 \
//     -o vdso-edge.riscv64 vdso-edge-riscv64.S

	.text

// A jump to the last instruction address of the address space, 2^64-2. The
// function is the first one of .text, which is at the address 0x1000.
	.globl	__vdso_wrap
	.type	__vdso_wrap, @function
__vdso_wrap:
	j	.-0x1002
	.size	__vdso_wrap, .-__vdso_wrap
