	.text
	.globl poly_frommsg
	.type poly_frommsg, @function
# ADVERSARIAL (Hermes round-3 blocker 2): the loop counter %eax is
# advanced by a constant stride, but the loop body also calls a
# helper that loads (%rsi) into %eax -- overwriting the counter with
# a message-derived value. The checker MUST NOT treat the call as
# writing nothing: an unmodelled call in the loop body is a FINDING
# (a call clobbers caller-saved registers and the flags).
# Static disassembly fixture only; not executed.
poly_frommsg:
	xor %eax, %eax
.Lloop:
	call helper
	inc %eax
	cmp $0x20, %eax
	jne .Lloop
	ret
	.size poly_frommsg, .-poly_frommsg

	.globl helper
	.type helper, @function
helper:
	mov (%rsi), %eax
	ret
	.size helper, .-helper

	.section .note.GNU-stack,"",@progbits
