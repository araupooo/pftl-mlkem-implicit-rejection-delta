	.text
	.globl poly_frommsg
	.type poly_frommsg, @function
# ADVERSARIAL (Hermes round-5 blocker 2, exact case): a one-operand
# imul resets the loop counter every iteration. The multiplier is
# message-derived (%rdi loaded from (%rsi)); %eax starts at 0, and
# the loop is `imul %rdi; inc %rax; cmp $32,%rax; jne`. A
# one-operand imul writes rdx:rax implicitly, so %rax is
# rax * multiplier each iteration: multiplier 1 reaches 32 trips,
# multiplier 0 never does. The old checker fell through to the
# default last-operand rule and treated `imul %rdi` as writing %rdi
# (its SOURCE) instead of %rax, so it verified the loop as a fixed
# 32 trips. The checker MUST flag this.
# Static disassembly fixture only; not executed.
poly_frommsg:
	mov (%rsi), %rdi
	xor %eax, %eax
.Lagain:
	imul %rdi
	inc %rax
	cmp $32, %rax
	jne .Lagain
	ret
	.size poly_frommsg, .-poly_frommsg

	.section .note.GNU-stack,"",@progbits
