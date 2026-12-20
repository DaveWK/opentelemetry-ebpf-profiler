// Hand written functions for the riscv64 .eh_frame test.

	.text

// An entry point: the undefined ra ends the stack, as in the _start of glibc.
	.globl	asm_start
	.type	asm_start, @function
asm_start:
	.cfi_startproc
	.cfi_undefined ra
	call	fp_variadic
	call	nofp_variadic
	ebreak
	.cfi_endproc
	.size	asm_start, .-asm_start

// The signal return trampoline of the kernel, with an ordinary FDE: it is
// detected by its code.
	.balign	16
	.globl	asm_sigreturn
	.type	asm_sigreturn, @function
asm_sigreturn:
	.cfi_startproc
	li	a7, 139
	ecall
	.cfi_endproc
	.size	asm_sigreturn, .-asm_sigreturn

// A function with a signal frame FDE.
	.balign	16
	.globl	asm_sigframe
	.type	asm_sigframe, @function
asm_sigframe:
	.cfi_startproc
	.cfi_signal_frame
	nop
	ret
	.cfi_endproc
	.size	asm_sigframe, .-asm_sigframe

// A leaf function using s0 as a callee saved register, with the save slot
// at the bottom of its frame.
	.balign	16
	.globl	asm_leaf_s0
	.type	asm_leaf_s0, @function
asm_leaf_s0:
	.cfi_startproc
	addi	sp, sp, -32
	.cfi_def_cfa_offset 32
	sd	s0, 0(sp)
	.cfi_offset s0, -32
	mv	s0, a0
	add	a0, s0, a1
	ld	s0, 0(sp)
	.cfi_restore s0
	addi	sp, sp, 32
	.cfi_def_cfa_offset 0
	ret
	.cfi_endproc
	.size	asm_leaf_s0, .-asm_leaf_s0

// A function saving ra and s0 into slots which are not adjacent.
	.balign	16
	.globl	asm_split
	.type	asm_split, @function
asm_split:
	.cfi_startproc
	addi	sp, sp, -32
	.cfi_def_cfa_offset 32
	sd	ra, 24(sp)
	.cfi_offset ra, -8
	sd	s0, 0(sp)
	.cfi_offset s0, -32
	call	asm_leaf_s0
	ld	ra, 24(sp)
	.cfi_restore ra
	ld	s0, 0(sp)
	.cfi_restore s0
	addi	sp, sp, 32
	.cfi_def_cfa_offset 0
	ret
	.cfi_endproc
	.size	asm_split, .-asm_split

// A function keeping its return address in another register.
	.balign	16
	.globl	asm_ra_in_t0
	.type	asm_ra_in_t0, @function
asm_ra_in_t0:
	.cfi_startproc
	mv	t0, ra
	.cfi_register ra, t0
	call	asm_leaf_s0
	jr	t0
	.cfi_endproc
	.size	asm_ra_in_t0, .-asm_ra_in_t0
