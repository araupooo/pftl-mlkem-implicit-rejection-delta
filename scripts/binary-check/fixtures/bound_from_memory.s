	.text
	.globl poly_frommsg
	.type poly_frommsg, @function
# ADVERSARIAL: the loop bound is loaded from memory (message-derived)
# BEFORE the loop. The bound is not a compile-time constant, so the
# trip count depends on message content. The checker MUST flag this
# (earlier versions accepted any register not written in the loop
# body, so a pre-loop memory load passed as "fixed-trip").
# Static disassembly fixture only; not executed.
poly_frommsg:
	mov 0(%rdi), %r12d
	xor %edx, %edx
.Lloop:
	add $0x10, %rdx
	cmp %rdx, %r12
	jne .Lloop
	ret
	.size poly_frommsg, .-poly_frommsg

	.section .note.GNU-stack,"",@progbits
