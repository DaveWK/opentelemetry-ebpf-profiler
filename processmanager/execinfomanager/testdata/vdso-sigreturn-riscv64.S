// Stand-ins of a vDSO whose signal return trampoline has no FDE, and a symbol
// size far beyond the end of the file. It is followed by a function with an FDE,
// unless LAST is defined, in which case it is the last function of the file.
//
// vdso-sigreturn.riscv64 and vdso-sigreturn-last.riscv64 are built from this
// file with GCC 16.2.1 and binutils 2.47:
//   riscv64-linux-gnu-gcc -shared -nostdlib -s -Wl,-soname,linux-vdso.so.1 \
//     -Wl,--build-id=none -Wl,--hash-style=gnu -o vdso-sigreturn.riscv64 \
//     vdso-sigreturn-riscv64.S
//   riscv64-linux-gnu-gcc -DLAST -shared -nostdlib -s -Wl,-soname,linux-vdso.so.1 \
//     -Wl,--build-id=none -Wl,--hash-style=gnu -o vdso-sigreturn-last.riscv64 \
//     vdso-sigreturn-riscv64.S

	.text

#ifdef LAST
	.globl	__vdso_getcpu
	.type	__vdso_getcpu, @function
__vdso_getcpu:
	.cfi_startproc
	li	a7, 168
	ecall
	ret
	.cfi_endproc
	.size	__vdso_getcpu, .-__vdso_getcpu
	.balign	16
#endif

	.globl	__vdso_rt_sigreturn
	.type	__vdso_rt_sigreturn, @function
__vdso_rt_sigreturn:
	li	a7, 139
	ecall
	.size	__vdso_rt_sigreturn, 0xfffffffffffff000

#ifndef LAST
	.balign	16
	.globl	__vdso_getcpu
	.type	__vdso_getcpu, @function
__vdso_getcpu:
	.cfi_startproc
	li	a7, 168
	ecall
	ret
	.cfi_endproc
	.size	__vdso_getcpu, .-__vdso_getcpu
#endif
