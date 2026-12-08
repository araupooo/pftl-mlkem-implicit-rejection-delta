	.text
	.globl poly_frommsg
	.type poly_frommsg, @function
# ADVERSARIAL: the loop condition reads a memory operand -- the
# counter is compared against a value loaded from memory on every
# iteration, so the trip count depends on message content. The
# checker MUST flag this.
# Static disassembly fixture only; not executed.
poly_frommsg:
	xor %edx, %edx
.Lloop:
	inc %rdx
	cmp (%rdi), %edx
	jne .Lloop
	ret
	.size poly_frommsg, .-poly_frommsg

	.section .note.GNU-stack,"",@progbits
