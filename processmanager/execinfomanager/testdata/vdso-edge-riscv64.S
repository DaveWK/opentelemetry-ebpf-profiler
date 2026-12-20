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

// A code path which does not return ends in a trap, which is followed by an
// internal function without a symbol.
	.balign	16
	.globl	__vdso_trap
	.type	__vdso_trap, @function
__vdso_trap:
	addi	sp, sp, -32
	sd	ra, 24(sp)
	beqz	a0, 1f
	ebreak
internal:
	li	a0, 0
	addi	a0, a0, 1
	ret
1:	call	internal
	ld	ra, 24(sp)
	addi	sp, sp, 32
	ret
	.size	__vdso_trap, .-__vdso_trap

// The trap is the four byte 'unimp', and an exported function follows it.
	.balign	16
	.globl	__vdso_unimp
	.type	__vdso_unimp, @function
__vdso_unimp:
	addi	sp, sp, -32
	sd	ra, 24(sp)
	beqz	a0, 1f
	ld	ra, 24(sp)
	addi	sp, sp, 32
	ret
	.option	push
	.option	norvc
1:	unimp
	.option	pop
	.size	__vdso_unimp, .-__vdso_unimp
	.globl	__vdso_after_unimp
	.type	__vdso_after_unimp, @function
__vdso_after_unimp:
	li	a0, 0
	ret
	.size	__vdso_after_unimp, .-__vdso_after_unimp

// A call with the alternate link register t0 to a helper which sets up the
// frame of its caller, as the millicode of -msave-restore does.
	.balign	16
	.globl	__vdso_altlink
	.type	__vdso_altlink, @function
__vdso_altlink:
	jal	t0, save_helper
	li	a0, 0
	ld	ra, 8(sp)
	addi	sp, sp, 16
	ret
	.size	__vdso_altlink, .-__vdso_altlink
save_helper:
	addi	sp, sp, -16
	sd	ra, 8(sp)
	jr	t0

// ra is used as a scratch register after it is moved to another register.
	.balign	16
	.globl	__vdso_raclobber
	.type	__vdso_raclobber, @function
__vdso_raclobber:
	mv	t1, ra
	li	ra, 5
	add	a0, a0, ra
	jr	t1
	.size	__vdso_raclobber, .-__vdso_raclobber

// The stack pointer is moved above the CFA.
	.balign	16
	.globl	__vdso_pop
	.type	__vdso_pop, @function
__vdso_pop:
	li	a0, 0
	addi	sp, sp, 16
	ret
	.size	__vdso_pop, .-__vdso_pop

// The code continues with a frame in the next function. The function called
// has a symbol, and it is followed only from the call.
	.balign	16
	.globl	__vdso_fall
	.type	__vdso_fall, @function
__vdso_fall:
	addi	sp, sp, -16
	sd	ra, 8(sp)
	call	callee
	.size	__vdso_fall, .-__vdso_fall
	.globl	__vdso_after_fall
	.type	__vdso_after_fall, @function
__vdso_after_fall:
	li	a0, 0
	ret
	.size	__vdso_after_fall, .-__vdso_after_fall

// A function without a frame continues in the function it calls: a tail call
// without a jump.
	.balign	16
	.globl	__vdso_tail
	.type	__vdso_tail, @function
__vdso_tail:
	li	a1, 0
	.size	__vdso_tail, .-__vdso_tail
callee:
	addi	sp, sp, -16
	sd	ra, 8(sp)
	call	internal
	ld	ra, 8(sp)
	addi	sp, sp, 16
	ret

// Two code paths reach an instruction with different frame states: one of them
// sets up a frame, and the other does not.
	.balign	32
	.globl	__vdso_join
	.type	__vdso_join, @function
__vdso_join:
	beqz	a0, 1f
	addi	sp, sp, -16
1:	li	a0, 0
	li	a1, 0
	ret
	.size	__vdso_join, .-__vdso_join

// Two code paths reach an instruction with the same frame state.
	.balign	16
	.globl	__vdso_samejoin
	.type	__vdso_samejoin, @function
__vdso_samejoin:
	addi	sp, sp, -16
	sd	ra, 8(sp)
	beqz	a0, 1f
	li	a0, 1
1:	ld	ra, 8(sp)
	addi	sp, sp, 16
	ret
	.size	__vdso_samejoin, .-__vdso_samejoin
