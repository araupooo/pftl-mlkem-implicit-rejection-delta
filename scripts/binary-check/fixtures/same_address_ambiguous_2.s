	.section .text.bad,"ax",@progbits
	.local poly_frommsg
	.type poly_frommsg,@function
# ADVERSARIAL (Hermes round-6 blocker, second of two same-named
# local functions; combine with same_address_ambiguous_1.s via
# `ld -r`): a message-dependent jrcxz in its OWN section
# (.text.bad). In the relocatable object both functions sit at
# address 0, so the address/name pair is ambiguous -- the checker
# must FAIL CLOSED on the combined object. Before the round-6 fix
# the checker printed the benign body twice ("0 branches" twice)
# and returned True, never examining this body.
# Static disassembly fixture only; not executed.
poly_frommsg:
	mov (%rsi), %rcx
.Lbad:
	nop
	jrcxz .Lbad
	ret
	.size poly_frommsg,.-poly_frommsg

	.section .note.GNU-stack,"",@progbits
