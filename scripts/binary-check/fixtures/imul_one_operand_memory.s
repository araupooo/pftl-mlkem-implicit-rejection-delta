	.text
	.globl poly_frommsg
	.type poly_frommsg, @function
# ADVERSARIAL (Hermes round-5 blocker 2, memory-operand form): a
# one-operand imul with a MEMORY source, `imulq (%rsi)`, resets the
# loop counter every iteration -- the multiplier is message-derived,
# so the trip count is message-dependent, exactly as in
# imul_one_operand_message. objdump prints the suffixed form
# ("imulq (%rsi)") because the operand size cannot be inferred from
# a memory operand; the opcode normalises to "imul" before the write
# model runs, so this is flagged for the imul write itself (the
# counter is not a verified constant-stride counter), not merely as
# an unmodelled instruction. The checker MUST flag this.
# Static disassembly fixture only; not executed.
poly_frommsg:
	xor %eax, %eax
.Lagain:
	imulq (%rsi)
	inc %rax
	cmp $32, %rax
	jne .Lagain
	ret
	.size poly_frommsg, .-poly_frommsg

	.section .note.GNU-stack,"",@progbits
