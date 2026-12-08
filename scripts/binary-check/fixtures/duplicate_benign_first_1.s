	.text
	.type poly_frommsg, @function
# First of two same-named local functions for the reverse-order
# duplicate-symbol regression fixture (link with
# duplicate_benign_first_2.s): a benign body, `nop; ret`, with no
# branches at all. The order must not matter: the checker examines
# EVERY same-named body against its OWN symbol-table extent, so
# this fixture is flagged because of the SECOND body, not this one.
# Static disassembly fixture only; not executed.
poly_frommsg:
	nop
	ret
	.size poly_frommsg, .-poly_frommsg

	.section .note.GNU-stack,"",@progbits
