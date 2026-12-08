	.text
	.type poly_frommsg, @function
# ADVERSARIAL (Hermes round-5 blocker 1, reverse order -- second of
# two same-named local functions; link with duplicate_benign_first_1.s):
# a message-dependent jrcxz. The message is loaded into %rcx, then
# jrcxz branches backward on it. The checker MUST flag this body
# even though it comes SECOND, after a benign same-named function:
# bodies are matched to their extents by address PLUS name, and the
# function passes only if EVERY same-named body passes.
# Static disassembly fixture only; not executed.
poly_frommsg:
	mov (%rsi), %rcx
.Lagain:
	nop
	jrcxz .Lagain
	ret
	.size poly_frommsg, .-poly_frommsg

	.section .note.GNU-stack,"",@progbits
