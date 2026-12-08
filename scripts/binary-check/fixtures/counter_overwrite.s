	.text
	.globl poly_frommsg
	.type poly_frommsg, @function
# ADVERSARIAL: the counter is advanced by a constant stride but ALSO
# overwritten by another instruction in the loop body, so the
# per-iteration advance is not established. The checker MUST flag
# this (earlier versions accepted any constant stride anywhere in
# the body without checking for other writes to the counter).
# Static disassembly fixture only; not executed.
poly_frommsg:
	mov $0x100, %r12
	xor %edx, %edx
	xor %eax, %eax
.Lloop:
	add $0x10, %rdx
	mov %rax, %rdx
	cmp %rdx, %r12
	jne .Lloop
	ret
	.size poly_frommsg, .-poly_frommsg

	.section .note.GNU-stack,"",@progbits
