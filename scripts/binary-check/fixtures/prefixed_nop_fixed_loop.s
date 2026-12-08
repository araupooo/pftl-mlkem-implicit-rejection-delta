	.text
	.globl poly_frommsg
	.type poly_frommsg, @function
# FIXED-TRIP (round 4, positive control for prefix stripping): the
# loop body contains a multi-prefix nop -- the standard 11-byte NOP
# padding the compiler emits between functions (bytes 66 66 2e 0f
# 1f 84 00 00 00 00 00), which objdump prints as "data16 cs nopw
# 0x0(%rax,%rax,1)". Stripping the data16 and cs prefixes must
# leave opcode "nopw" (a modelled no-write, whitelisted between a
# compare and its branch), so the loop still verifies as a
# fixed-trip loop (32 trips). Prefix stripping must not turn valid
# prefixed code into a FINDING. The bytes are emitted explicitly
# because GAS rejects `data16 nopw` ("same type of prefix used
# twice": nopw already implies the operand-size prefix).
# Static disassembly fixture only; not executed.
poly_frommsg:
	xor %eax,%eax
.Lloop:
	inc %eax
	cmp $0x20,%eax
	.byte 0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00
	jne .Lloop
	ret
	.size poly_frommsg, .-poly_frommsg

	.section .note.GNU-stack,"",@progbits
