	.text
	.type poly_frommsg, @function
# Second of two same-named local functions for the duplicate-symbol
# regression fixture (link with duplicate_unsafe_first_1.s): a benign
# body, `nop; ret`, with no branches at all. It must NOT hide the
# unsafe first body: the checker examines EVERY same-named body
# against its OWN symbol-table extent, so this fixture is flagged
# because of the first body, not this one.
# Static disassembly fixture only; not executed.
poly_frommsg:
	nop
	ret
	.size poly_frommsg, .-poly_frommsg

	.section .note.GNU-stack,"",@progbits
