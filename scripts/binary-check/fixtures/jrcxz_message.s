	.text
	.globl poly_frommsg
	.type poly_frommsg, @function
# ADVERSARIAL: a message-dependent jrcxz. %rcx is loaded from the
# message, so the branch outcome depends on message content. The
# checker MUST enumerate the jrcxz (earlier versions missed jrcxz /
# jcxz / loop entirely and reported "zero branches") and flag it.
# Static disassembly fixture only; not executed.
poly_frommsg:
	movzbq (%rdi), %rcx
.Lloop:
	dec %rcx
	jrcxz .Lloop
	ret
	.size poly_frommsg, .-poly_frommsg

	.section .note.GNU-stack,"",@progbits
