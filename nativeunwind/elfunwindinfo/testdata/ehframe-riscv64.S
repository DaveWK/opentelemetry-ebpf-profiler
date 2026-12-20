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

// The functions below are local: an exported function would move the code,
// and the addresses which TestEhFrameRiscv64 knows.

// A frame with a scalable vector register spilled, as GCC sets it up with
// -march=rv64gcv: the CFA is an expression with the vlenb CSR, DWARF register
// 7202. 'csrr t0, vlenb' and 'sub sp, sp, t0' are replaced with 'nop', and so is
// their reverse, to build this file without the vector extension.
	.balign	16
	.type	asm_cfa_vlenb, @function
asm_cfa_vlenb:
	.cfi_startproc
	addi	sp, sp, -16
	.cfi_def_cfa_offset 16
	sd	ra, 8(sp)
	.cfi_offset ra, -8
	nop
	nop
	// DW_CFA_def_cfa_expression: DW_OP_breg2 (sp) 0, DW_OP_bregx 7202 16, DW_OP_plus
	.cfi_escape 0x0f, 0x07, 0x72, 0x00, 0x92, 0xa2, 0x38, 0x10, 0x22
	call	asm_leaf_s0
	nop
	nop
	.cfi_def_cfa sp, 16
	ld	ra, 8(sp)
	.cfi_restore ra
	addi	sp, sp, 16
	.cfi_def_cfa_offset 0
	ret
	.cfi_endproc
	.size	asm_cfa_vlenb, .-asm_cfa_vlenb

// A CFA expression of known operations which is not one of the expressions
// the compilers generate.
	.balign	16
	.type	asm_cfa_expr, @function
asm_cfa_expr:
	.cfi_startproc
	addi	sp, sp, -16
	// DW_CFA_def_cfa_expression: DW_OP_breg2 (sp) 0, DW_OP_lit16, DW_OP_plus
	.cfi_escape 0x0f, 0x04, 0x72, 0x00, 0x40, 0x22
	sd	ra, 8(sp)
	.cfi_offset ra, -8
	call	asm_leaf_s0
	ld	ra, 8(sp)
	.cfi_restore ra
	addi	sp, sp, 16
	.cfi_def_cfa sp, 0
	ret
	.cfi_endproc
	.size	asm_cfa_expr, .-asm_cfa_expr

// The return address is saved at an address, and then has a value, which only
// an expression gives.
	.balign	16
	.type	asm_ra_expr, @function
asm_ra_expr:
	.cfi_startproc
	addi	sp, sp, -16
	.cfi_def_cfa_offset 16
	sd	ra, 8(sp)
	// DW_CFA_expression: ra, DW_OP_breg2 (sp) 8, DW_OP_bregx 7202 0, DW_OP_plus
	.cfi_escape 0x10, 0x01, 0x07, 0x72, 0x08, 0x92, 0xa2, 0x38, 0x00, 0x22
	call	asm_leaf_s0
	// DW_CFA_val_expression: ra, DW_OP_breg5 (t0) 0
	.cfi_escape 0x16, 0x01, 0x02, 0x75, 0x00
	nop
	.cfi_offset ra, -8
	ld	ra, 8(sp)
	.cfi_restore ra
	addi	sp, sp, 16
	.cfi_def_cfa_offset 0
	ret
	.cfi_endproc
	.size	asm_ra_expr, .-asm_ra_expr
