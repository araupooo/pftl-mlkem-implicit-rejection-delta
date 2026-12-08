	.text
	.globl poly_frommsg
	.type poly_frommsg, @function
# FIXED-TRIP (round 5, positive control for one-operand imul
# modelling): a TWO-operand imul writes only its explicit destination
# (%ebx), so the counter %eax -- advanced by inc, bounded by the
# immediate 32 -- is untouched by it. The loop must still verify
# (32 trips). A checker that claimed rax/rdx for every imul form
# would wrongly reject this loop; two/three-operand imul must NOT
# be modelled as writing rax/rdx.
# Static disassembly fixture only; not executed.
poly_frommsg:
	xor %eax, %eax
	mov $2, %ecx
.Lloop:
	imul %ecx, %ebx
	inc %eax
	cmp $0x20, %eax
	jne .Lloop
	ret
	.size poly_frommsg, .-poly_frommsg

	.section .note.GNU-stack,"",@progbits
