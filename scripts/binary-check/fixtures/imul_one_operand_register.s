	.text
	.globl poly_frommsg
	.type poly_frommsg, @function
# ADVERSARIAL (Hermes round-5 blocker 2, incoming-register form): a
# one-operand imul whose multiplier is an INCOMING register (%rdi,
# never loaded from the message) still resets the loop counter every
# iteration: %rax is rax * %rdi each iteration, so the trip count
# depends on the incoming %rdi (1 reaches 32 trips, 0 never does,
# 2 overshoots 32 and never hits it). The counter is not an
# established fixed trip count, whatever %rdi holds. The checker
# MUST flag this.
# Static disassembly fixture only; not executed.
poly_frommsg:
	xor %eax, %eax
.Lagain:
	imul %rdi
	inc %rax
	cmp $32, %rax
	jne .Lagain
	ret
	.size poly_frommsg, .-poly_frommsg

	.section .note.GNU-stack,"",@progbits
