	.text
	.globl poly_frommsg
	.type poly_frommsg, @function
# Fixed-trip loop, register bound loaded with an immediate before the
# loop. Counter starts at 0, advances by $0x10, bound is %r12 = 0x100:
# 16 trips. The checker MUST verify this.
poly_frommsg:
	mov $0x100, %r12
	xor %edx, %edx
.Lloop:
	add $0x10, %rdx
	cmp %rdx, %r12
	jne .Lloop
	ret
	.size poly_frommsg, .-poly_frommsg

	.section .note.GNU-stack,"",@progbits
