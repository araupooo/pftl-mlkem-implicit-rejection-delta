	.text
	.globl poly_frommsg
	.type poly_frommsg, @function
# Fixed-trip loop, immediate bound (regression test for the
# bound-operand selection: cmp $0x20,%eax must treat $0x20, not %eax,
# as the bound). Counter starts at 0, advances by +1, bound is the
# immediate 32: 32 trips. The checker MUST verify this.
poly_frommsg:
	xor %eax, %eax
.Lloop:
	inc %eax
	cmp $0x20, %eax
	jne .Lloop
	ret
	.size poly_frommsg, .-poly_frommsg

	.section .note.GNU-stack,"",@progbits
