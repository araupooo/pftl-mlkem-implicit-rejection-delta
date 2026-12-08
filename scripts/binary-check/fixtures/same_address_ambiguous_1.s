	.section .text.good,"ax",@progbits
	.local poly_frommsg
	.type poly_frommsg,@function
# First of two same-named local functions for the same-address
# ambiguity regression fixture (round 6; combine with
# same_address_ambiguous_2.s via `ld -r`): a benign body, six nops
# plus ret, in its OWN section (.text.good). In the relocatable
# object both functions sit at address 0, so the address/name pair
# is ambiguous -- the checker must FAIL CLOSED on the combined
# object instead of silently checking this benign body twice and
# never seeing the unsafe one.
# Static disassembly fixture only; not executed.
poly_frommsg:
	nop
	nop
	nop
	nop
	nop
	nop
	ret
	.size poly_frommsg,.-poly_frommsg

	.section .note.GNU-stack,"",@progbits
