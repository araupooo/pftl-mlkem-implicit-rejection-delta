	.text
	.globl poly_frommsg
	.type poly_frommsg, @function
# ADVERSARIAL (Hermes round-3 blocker 1): %rcx is loaded from the
# message, then only its low byte is zeroed. Writing %cl clears the
# low byte only -- the upper 56 bits still hold message-loaded
# values, so the jrcxz outcome depends on the message (0 vs 256 in
# the upper bits branch differently). The checker MUST NOT treat
# `mov $0,%cl` as establishing a full-%rcx constant 0: a partial-
# register write never establishes a full-register value.
# Static disassembly fixture only; not executed.
poly_frommsg:
	mov (%rsi), %rcx
	mov $0, %cl
.Lloop:
	nop
	jrcxz .Lloop
	ret
	.size poly_frommsg, .-poly_frommsg

	.section .note.GNU-stack,"",@progbits
