// A stand-in for the riscv64 vDSO of the Linux kernel, with the frame layouts
// found in it: only the assembly functions have an FDE, the internal functions
// have no symbol, and the frames are set up where the compiler needs them.
//
// vdso.riscv64 is built from this file with GCC 16.2.1 and binutils 2.47:
//   riscv64-linux-gnu-gcc -shared -nostdlib -s -Wl,-soname,linux-vdso.so.1 \
//     -Wl,--build-id=none -Wl,--hash-style=gnu -o vdso.riscv64 vdso-riscv64.S

	.text

// The signal return trampoline has an FDE with the signal frame augmentation.
	.globl	__vdso_rt_sigreturn
	.type	__vdso_rt_sigreturn, @function
__vdso_rt_sigreturn:
	.cfi_startproc
	.cfi_signal_frame
	li	a7, 139
	ecall
	.cfi_endproc
	.size	__vdso_rt_sigreturn, .-__vdso_rt_sigreturn

// An internal function without a frame on its fast path. The slow path sets up
// a frame, and has two epilogues.
	.balign	16
do_gettime:
	li	a5, 23
	bltu	a5, a0, 2f
	rdtime	a5
	sd	a5, 0(a1)
	li	a0, 0
	ret
2:	addi	sp, sp, -48
	sd	s0, 32(sp)
	sd	ra, 40(sp)
	addi	s0, sp, 48
	sd	a1, -40(s0)
	call	do_syscall
	ld	a1, -40(s0)
	bnez	a0, 3f
	ld	ra, 40(sp)
	ld	s0, 32(sp)
	addi	sp, sp, 48
	ret
3:	li	a0, -1
	ld	ra, 40(sp)
	ld	s0, 32(sp)
	addi	sp, sp, 48
	ret

// An internal leaf function.
	.balign	4
do_syscall:
	li	a7, 113
	ecall
	ret

// An exported function with a frame record calling an internal function.
	.balign	16
	.globl	__vdso_clock_gettime
	.type	__vdso_clock_gettime, @function
__vdso_clock_gettime:
	addi	sp, sp, -16
	sd	s0, 0(sp)
	sd	ra, 8(sp)
	addi	s0, sp, 16
	call	do_gettime
	ld	ra, 8(sp)
	ld	s0, 0(sp)
	addi	sp, sp, 16
	ret
	.size	__vdso_clock_gettime, .-__vdso_clock_gettime

// An exported function with a tail call.
	.balign	16
	.globl	__vdso_gettimeofday
	.type	__vdso_gettimeofday, @function
__vdso_gettimeofday:
	beqz	a0, 1f
	tail	do_syscall
1:	li	a0, 0
	ret
	.size	__vdso_gettimeofday, .-__vdso_gettimeofday

// An exported function setting up the frame pointer before saving ra. It calls
// an internal function with a call which is not relaxed to a single instruction.
	.balign	16
	.globl	__vdso_getrandom
	.type	__vdso_getrandom, @function
__vdso_getrandom:
	addi	sp, sp, -128
	sd	s0, 112(sp)
	addi	s0, sp, 128
	sd	ra, 120(sp)
	beqz	a1, 1f
	.option	push
	.option	norelax
	call	chacha
	.option	pop
1:	ld	ra, 120(sp)
	ld	s0, 112(sp)
	addi	sp, sp, 128
	ret
	.size	__vdso_getrandom, .-__vdso_getrandom

// An internal leaf function using s0 as a callee saved register.
	.balign	4
chacha:
	addi	sp, sp, -96
	sd	s0, 0(sp)
	sd	s1, 8(sp)
	mv	s0, a0
	add	s1, s0, a1
	ld	s0, 0(sp)
	ld	s1, 8(sp)
	addi	sp, sp, 96
	ret

// An exported assembly function with an FDE.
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

// An exported function with a dynamic frame.
	.balign	16
	.globl	__vdso_riscv_hwprobe
	.type	__vdso_riscv_hwprobe, @function
__vdso_riscv_hwprobe:
	addi	sp, sp, -32
	sd	ra, 24(sp)
	sd	s0, 16(sp)
	addi	s0, sp, 32
	sub	sp, sp, a0
	call	do_syscall
	addi	sp, s0, -32
	ld	ra, 24(sp)
	ld	s0, 16(sp)
	addi	sp, sp, 32
	ret
	.size	__vdso_riscv_hwprobe, .-__vdso_riscv_hwprobe

// An exported leaf function with a frame pointer, as built by the compilers
// which save only s0 in a leaf function: ra is not saved.
	.balign	16
	.globl	__vdso_clock_getres
	.type	__vdso_clock_getres, @function
__vdso_clock_getres:
	addi	sp, sp, -16
	sd	s0, 8(sp)
	addi	s0, sp, 16
	sd	zero, 0(a1)
	li	a0, 0
	ld	s0, 8(sp)
	addi	sp, sp, 16
	ret
	.size	__vdso_clock_getres, .-__vdso_clock_getres

// An internal function which is not referenced.
	.balign	16
unreferenced:
	addi	sp, sp, -16
	sd	ra, 8(sp)
	ld	ra, 8(sp)
	addi	sp, sp, 16
	ret
