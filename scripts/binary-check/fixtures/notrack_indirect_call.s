	.text
	.globl poly_frommsg
	.type poly_frommsg, @function
# ADVERSARIAL (Hermes round-4 blocker, exact case): a
# notrack-prefixed indirect call inside the loop overwrites the
# counter with a message-loaded value. objdump prints the
# instruction as "notrack call *%r8": the prefix is not the opcode,
# so the checker MUST classify it as a call -- an unmodelled call
# in the loop body is a FINDING. A second defect hid the same
# fixture: the loop label "again:" is a symbol, so a body bounded
# by the next symbol line ended before the loop and the checker
# reported "0 branches"; bodies are now bounded by the symbol table
# (nm -S), so the label cannot truncate the body.
# Static disassembly fixture only; not executed.
poly_frommsg:
	lea helper(%rip),%r8
	xor %eax,%eax
again:
	notrack call *%r8
	inc %eax
	cmp $32,%eax
	jne again
	ret
	.size poly_frommsg, .-poly_frommsg

helper:
	mov (%rsi),%eax
	ret

	.section .note.GNU-stack,"",@progbits
