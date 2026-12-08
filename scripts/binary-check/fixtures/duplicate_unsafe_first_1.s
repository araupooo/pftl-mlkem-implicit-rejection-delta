	.text
	.type poly_frommsg, @function
# ADVERSARIAL (Hermes round-5 blocker 1, exact case -- first of two
# same-named local functions; link with duplicate_unsafe_first_2.s):
# a message-dependent jrcxz. The message is loaded into %rcx, then
# jrcxz branches backward on it. The checker MUST flag this body --
# even though the SECOND same-named function (duplicate_unsafe_first_2.s)
# is a benign `nop; ret`. The old checker keyed function extents by
# symbol name alone (the second symbol overwrote the first) while the
# body lookup took the first matching header, so it examined the benign
# body twice and never saw this one. Bodies are now matched to their
# extents by address PLUS name, and every same-named body must pass.
# Static disassembly fixture only; not executed.
poly_frommsg:
	mov (%rsi), %rcx
.Lagain:
	nop
	jrcxz .Lagain
	ret
	.size poly_frommsg, .-poly_frommsg

	.section .note.GNU-stack,"",@progbits
