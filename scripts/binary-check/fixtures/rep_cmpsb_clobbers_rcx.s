	.text
	.globl poly_frommsg
	.type poly_frommsg, @function
# ADVERSARIAL (round 4): a rep-prefixed string comparison inside
# the loop clobbers the counter. objdump prints "repz cmpsb
# %es:(%rdi),%ds:(%rsi)": the repz prefix is not the opcode, so the
# checker MUST classify it as a string operation, and a string
# comparison writes %rsi, %rdi and the count register %rcx. The
# counter %ecx is therefore not a verified constant-stride counter:
# a FINDING. This also guards a latent modelling bug found while
# verifying the string-operation handling: `_writes_reg` matched
# `op.startswith("cmp")`, which swallowed the cmps* family (and
# cmpxchg, which always writes %rax) and returned "writes nothing"
# for them, so the cmps handling below that check never ran. Both
# the write model and the compare/test search now match cmp/test
# exactly (cmp/cmpb/cmpw/cmpl/cmpq, test/testb/testw/testl/testq).
# Static disassembly fixture only; not executed.
poly_frommsg:
	xor %ecx,%ecx
.Lloop:
	rep cmpsb
	inc %ecx
	cmp $0x20,%ecx
	jne .Lloop
	ret
	.size poly_frommsg, .-poly_frommsg

	.section .note.GNU-stack,"",@progbits
