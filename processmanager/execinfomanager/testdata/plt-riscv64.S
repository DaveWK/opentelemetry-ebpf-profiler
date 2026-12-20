// A riscv64 library calling external functions through its PLT.
//
// libplt.riscv64.so is built from this file with GCC 16.2.1 and binutils 2.47:
//   riscv64-linux-gnu-gcc -shared -nostdlib -s -Wl,--build-id=none \
//     -Wl,-z,undefs -o libplt.riscv64.so plt-riscv64.S

	.text
	.globl	call_external
	.type	call_external, @function
call_external:
	.cfi_startproc
	addi	sp, sp, -16
	.cfi_def_cfa_offset 16
	sd	ra, 8(sp)
	.cfi_offset ra, -8
	call	external1@plt
	call	external2@plt
	ld	ra, 8(sp)
	.cfi_restore ra
	addi	sp, sp, 16
	.cfi_def_cfa_offset 0
	ret
	.cfi_endproc
	.size	call_external, .-call_external
