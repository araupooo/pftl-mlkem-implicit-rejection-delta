	.text
	.globl poly_frommsg
	.type poly_frommsg, @function
# FIXED-TRIP (round 5, positive control for one-operand imul
# modelling): a THREE-operand imul (`imul $3,%ecx,%ebx`) writes only
# its explicit destination (%ebx), so the counter %eax -- advanced
# by inc, bounded by the immediate 32 -- is untouched by it. The
# loop must still verify (32 trips), exactly as for the two-operand
# form in imul_two_operand_fixed.
# Static disassembly fixture only; not executed.
poly_frommsg:
	xor %eax, %eax
	mov $2, %ecx
.Lloop:
	imul $3, %ecx, %ebx
	inc %eax
	cmp $0x20, %eax
	jne .Lloop
	ret
	.size poly_frommsg, .-poly_frommsg

	.section .note.GNU-stack,"",@progbits
