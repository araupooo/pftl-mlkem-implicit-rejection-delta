	.text
	.globl poly_frommsg
	.type poly_frommsg, @function
# ADVERSARIAL (round 4): a rep-prefixed string operation inside
# the loop clobbers the counter. objdump prints "rep movsb
# %ds:(%rsi),%es:(%rdi)": the rep prefix is not the opcode, so the
# checker MUST classify it as a string operation, and a string
# operation writes %rsi, %rdi and the count register %rcx (modelled
# conservatively as if rep-prefixed, since the prefix is stripped
# before classification). The counter %ecx is therefore not a
# verified constant-stride counter: a FINDING. This also guards the
# removal of the old `op.startswith("rep")` special case in
# _writes_reg, which the new explicit string-operation handling
# replaces. (A `notrack` direct call was tried as a second prefixed
# form and is NOT encodable: GAS rejects `notrack call helper`
# with "expecting indirect branch instruction after `notrack'".)
# Static disassembly fixture only; not executed.
poly_frommsg:
	xor %ecx,%ecx
.Lloop:
	rep movsb
	inc %ecx
	cmp $0x20,%ecx
	jne .Lloop
	ret
	.size poly_frommsg, .-poly_frommsg

	.section .note.GNU-stack,"",@progbits
