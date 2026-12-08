#!/usr/bin/env python3
"""(d) Timing measurement: accept-path vs reject-path decapsulation.

Question: does decapsulation take measurably different time when the
ciphertext is rejected (implicit rejection, FIPS 203 Alg. 18 step 9)
versus accepted? A correct constant-time implementation must show no
difference beyond measurement noise; the KyberSlash (TCHES 2025) and
Clang poly_frommsg (CVE-2024-37880) cases show why the measurement must
be made on the compiled artefact, not the source.

Two backends are timed:
  1. liboqs (C, via liboqs-python when importable; current liboqs
     dispatches ML-KEM to mlkem-native) -- N=10,000 decapsulations per
     path per parameter set.
  2. The clean-room Python harness in this pack (mlkem.py) -- N=100
     per path per parameter set (pure Python is slow; the point is the
     same comparison on the harness itself, not speed).

For each backend and parameter set the script reports: N, mean, median,
stdev, p95, p99, min, max (nanoseconds per decapsulation), the
accept-minus-reject mean difference with a Welch 95% confidence
interval, and the 95% CI half-width (1.96 * standard error of the
difference) -- the measured uncertainty of the mean difference, not a
minimum reliably detectable effect at specified power. The expected
result is "no measurable difference" -- the interval, not a zero, is
the finding. A run that does not interleave accept/reject phases
(--no-interleave) is a method demonstration only: phase ordering can
manufacture a spurious difference, and the demonstration run is not
gated on its interval.

Binary check (--check-binary PATH): disassemble the mlkem-native
poly_frommsg function in a compiled binary built from the pinned
mlkem-native commit and verify each conditional branch inside it.
The enumeration covers every conditional branch, including jrcxz /
jcxz and the loop family (loop / loope / loopne), which earlier
versions of this check missed entirely. A backward conditional branch
on a compare/test is cleared ONLY if it is verified to be a
fixed-trip loop: exactly one compared register is a counter advanced
ONLY by constant-stride instructions inside the loop body (any other
write to it is a FINDING), and the bound minus the counter's value
at loop entry is a compile-time constant -- the bound is an immediate,
or a register whose pre-loop definition is a constant or an incoming
pointer plus a constant offset (never a value loaded from memory or
derived from message input), and the counter's starting value is
established the same way. A write to a partial (8/16-bit) register
form never establishes a full-register value: mov $0,%cl, add $1,%ax
and xor %al,%al leave the upper bits untouched, so the register's
value after such a write is unknown, never a constant. An unmodelled
call in the loop body is a FINDING: a call clobbers caller-saved
registers and the flags, so a counter or bound held in one of them
is not established across the call (the checker does not analyse
callees). Instruction prefixes are stripped before opcode
classification (notrack, lock, rep/repe/repne, data16, addr32,
rex.W and other rex prefixes, segment overrides): "notrack call
*%r8" classifies as a call and "rep movsb" as a string operation,
so a prefixed call or string operation in the loop body is a
FINDING exactly like the unprefixed form. An instruction whose
prefix-stripped opcode the checker does not model is a FINDING in
a loop body, and makes a register value unknown in the provenance
evaluation -- an unrecognized first token is never silently
ignored. Function bodies are bounded by the symbol table (nm -S):
a local label inside a function cannot truncate the body the
checker analyses, and same-named symbols are matched to their
bodies by address PLUS name, with a UNIQUE address required per
extent and a UNIQUE disassembly header per address: a binary may
contain two local poly_frommsg functions, and the checker
examines EVERY same-named body against its OWN extent (a
duplicate benign body must not hide an unsafe same-named one).
An ambiguous address/name pair -- two extents sharing one
address, or two headers matching one address, as in a
relocatable object with same-named functions in separate
sections at address 0 -- is a FINDING, not a silent reuse of
the first header. A one-operand imul writes rdx:rax
implicitly (two/three-operand imul writes only its explicit
destination); a call clobbers the caller-saved registers, a syscall
writes %rax/%rcx/%r11, and pop/popf/ret write %rsp -- the write
model covers every implicit write in the modelled opcode set, and
objdump size suffixes (e.g. "imulq (%rsi)") normalise to the bare
opcode before the model runs. A jrcxz / jcxz branch is cleared only if
%rcx is a compile-time constant at that point; a plain loop is
cleared only if %rcx holds a constant trip count at loop entry and
is written in the body only by the loop instruction itself.
loope / loopne also depend on flags, so they are always a FINDING.
A forward branch, a memory-operand condition, or anything the checker
cannot model exactly is a FINDING -- the checker fails closed:
unknown means flag, never clear. The Clang poly_frommsg defect
(CVE-2024-37880) was a secret-dependent branch emitted by the
compiler from branchless source, so a source audit alone cannot
clear it; this check inspects the artefact. The binary is not built
here: point the flag at a local pinned-commit build (see
fresh-clone-repro.md for the exact build command). The binary path is
printed as given when relative, or as its basename when absolute --
never as an absolute workspace path. Adversarial fixtures for the
checker (a message-derived bound loaded before the loop, a
message-dependent jrcxz, a counter overwritten in the body, a
condition reading a memory operand, a partial-register write before
a jrcxz, a call overwriting the counter inside the loop, a
notrack-prefixed indirect call overwriting the counter, a
rep-prefixed string operation clobbering the counter, a
rep-prefixed string comparison clobbering the counter, two
same-named local functions in both orders (unsafe first, benign
first), two same-named local functions at one shared address in
separate sections of a relocatable object (ambiguous input that
must fail closed), a one-operand imul resetting the counter with a
message-derived, memory, or incoming-register multiplier, and five
fixed-trip loops that must verify -- including one whose body
contains a multi-prefix nop and two whose bodies contain a
two/three-operand imul) live in
scripts/binary-check/fixtures/ with a test script; see
fresh-clone-repro.md §4.
never as an absolute workspace path.

Usage: python3 d_timing.py [--liboqs-n N] [--python-n N]
       [--check-binary PATH] [--no-interleave] [--require-liboqs]
       --no-interleave runs the liboqs timing with all accepts first
       and then all rejects (method demonstration only; not gated).
       --require-liboqs fails the run if the liboqs backend is
       unavailable or fails during measurement (CI uses this: liboqs
       is installed there, so a skip would hide a real failure).
Exit 0 iff timing completes and, where measured, the 95% CI for the
accept-reject difference includes zero (no measurable difference) OR
the difference is reported with its interval (the script never hides
a measured difference). Output is printed unedited.
"""
import argparse
import math
import os
import platform
import re
import statistics
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mlkem import MLKEM  # noqa: E402


def cpu_model():
    try:
        with open("/proc/cpuinfo") as f:
            for line in f:
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except Exception:
        pass
    return platform.processor() or "unknown"


def gcc_version():
    try:
        out = subprocess.check_output(["gcc", "--version"],
                                      text=True).splitlines()[0]
        return out
    except Exception as e:  # noqa: BLE001
        return "gcc not found (%s)" % e


def stats(samples):
    s = sorted(samples)
    n = len(s)
    mean = statistics.fmean(s)
    sd = statistics.stdev(s) if n > 1 else 0.0
    return {"n": n, "mean": mean, "median": statistics.median(s),
            "stdev": sd, "p95": s[int(0.95 * n) - 1], "p99": s[int(0.99 * n) - 1],
            "min": s[0], "max": s[-1]}


def welch_ci(a, b):
    """Mean(a)-mean(b) with Welch 95% CI. Returns (diff, lo, hi, se)."""
    ma, mb = statistics.fmean(a), statistics.fmean(b)
    va, vb = statistics.variance(a), statistics.variance(b)
    na, nb = len(a), len(b)
    se = math.sqrt(va / na + vb / nb)
    diff = ma - mb
    # Welch-Satterthwaite df, normal approx is fine at these N
    return diff, diff - 1.96 * se, diff + 1.96 * se, se


def report(name, acc, rej):
    sa, sr = stats(acc), stats(rej)
    diff, lo, hi, se = welch_ci(acc, rej)
    print("%s accept: n=%d mean=%.0fns median=%.0fns stdev=%.0fns "
          "p95=%.0fns p99=%.0fns min=%.0fns max=%.0fns" %
          (name, sa["n"], sa["mean"], sa["median"], sa["stdev"], sa["p95"],
           sa["p99"], sa["min"], sa["max"]))
    print("%s reject: n=%d mean=%.0fns median=%.0fns stdev=%.0fns "
          "p95=%.0fns p99=%.0fns min=%.0fns max=%.0fns" %
          (name, sr["n"], sr["mean"], sr["median"], sr["stdev"], sr["p95"],
           sr["p99"], sr["min"], sr["max"]))
    print("%s diff (accept-reject): mean=%+.0fns median=%+.0fns 95%% CI "
          "[%+.0f, %+.0f]ns 95%% CI half-width (1.96*SE)=%.0fns -> %s" %
          (name, diff, sa["median"] - sr["median"], lo, hi, 1.96 * se,
           "NO MEASURABLE DIFFERENCE" if lo <= 0 <= hi else
           "MEASURED DIFFERENCE (see interval)"))
    return lo <= 0 <= hi


def time_liboqs(n, interleave=True):
    import oqs
    import random
    print("--- liboqs backend (C) ---")
    print("liboqs version: %s" % getattr(oqs, "oqs_version", lambda: "?")())
    if interleave:
        print("order: accept/reject interleaved in seeded random order "
              "(random.Random(0xC0FFEE)) to cancel drift between phases")
    else:
        print("order: NON-INTERLEAVED (all accepts, then all rejects) -- "
              "method demonstration only; phase ordering can manufacture "
              "a spurious difference, so this run is not gated on its "
              "interval")
    all_ok = True
    for param in (512, 768, 1024):
        with oqs.KeyEncapsulation("ML-KEM-%d" % param) as kem:
            pk = kem.generate_keypair()
            c, K = kem.encap_secret(pk)
            assert kem.decap_secret(c) == K
            c_rej = bytearray(c)
            c_rej[0] ^= 0x01
            c_rej = bytes(c_rej)
            # warmup
            for _ in range(100):
                kem.decap_secret(c)
                kem.decap_secret(c_rej)
            if interleave:
                order = [True] * n + [False] * n
                random.Random(0xC0FFEE).shuffle(order)
            else:
                order = [True] * n + [False] * n
            acc, rej = [], []
            for is_acc in order:
                target = c if is_acc else c_rej
                t0 = time.perf_counter_ns()
                kem.decap_secret(target)
                dt = time.perf_counter_ns() - t0
                (acc if is_acc else rej).append(dt)
        ok = report("liboqs ML-KEM-%d" % param, acc, rej)
        all_ok = all_ok and ok
    return all_ok


def time_python(n):
    import random
    print("--- clean-room Python backend (mlkem.py) ---")
    print("order: accept/reject interleaved in seeded random order")
    all_ok = True
    for param in (512, 768, 1024):
        M = MLKEM(param)
        ek, dk = M.keygen_internal(bytes(range(32)), bytes([0xA5] * 32))
        K, c = M.encaps_internal(ek, bytes([0x5A] * 32))
        c_rej = bytearray(c)
        c_rej[0] ^= 0x01
        c_rej = bytes(c_rej)
        order = [True] * n + [False] * n
        random.Random(0xC0FFEE).shuffle(order)
        acc, rej = [], []
        for is_acc in order:
            target = c if is_acc else c_rej
            t0 = time.perf_counter_ns()
            M.decaps_internal(dk, target)
            dt = time.perf_counter_ns() - t0
            (acc if is_acc else rej).append(dt)
        ok = report("python ML-KEM-%d" % param, acc, rej)
        all_ok = all_ok and ok
    return all_ok


def _norm_reg(reg):
    """Map an x86 register name to its 64-bit base form for comparison
    (al/ax/eax/rax -> rax; r12d/r12w/r12b -> r12)."""
    r = reg.lstrip("%").lower()
    base = {"al": "rax", "ah": "rax", "ax": "rax", "eax": "rax",
            "bl": "rbx", "bh": "rbx", "bx": "rbx", "ebx": "rbx",
            "cl": "rcx", "ch": "rcx", "cx": "rcx", "ecx": "rcx",
            "dl": "rdx", "dh": "rdx", "dx": "rdx", "edx": "rdx",
            "di": "rdi", "dil": "rdi", "edi": "rdi",
            "si": "rsi", "sil": "rsi", "esi": "rsi",
            "spl": "rsp", "esp": "rsp",
            "bpl": "rbp", "ebp": "rbp"}
    if r in base:
        return base[r]
    m = re.match(r"^(r\d+)[dwb]?$", r)
    if m:
        return m.group(1)
    return r


def _insn_mnemonic(line):
    """Mnemonic + operands of an objdump line, or None."""
    m = re.match(r"\s*[0-9a-f]+:\t(?:[0-9a-f]{2} )+\s*\t(.*)$", line)
    if not m:
        m = re.match(r"\s*[0-9a-f]+:\t[^\t]*\t(.*)$", line)
    return m.group(1).strip() if m else None


def _is_memory_operand(op):
    return "(" in op


# Instruction prefixes as objdump prints them before the opcode.
# objdump prints these as separate leading tokens (e.g. "notrack
# call *%r8", "rep movsb ...", "data16 cs nopw ..."). They are NOT
# opcodes: without stripping them, _split_operands takes the prefix
# as the opcode, so a prefixed call classified as op "notrack" and
# both call guards missed it (round-4 blocker: a notrack indirect
# call overwriting the loop counter was verified as a fixed-trip
# loop). REX prefixes print as "rex", "rex.W", "rex.RB", etc.
_INSN_PREFIXES = frozenset({
    "lock", "notrack", "bnd", "xacquire", "xrelease",
    "rep", "repe", "repne", "repz", "repnz",
    "data16", "addr32",
    "cs", "ds", "es", "ss", "fs", "gs",
})
_REX_PREFIX_RE = re.compile(r"^rex(\.[rwxb]+)?$")


def _is_prefix_token(tok):
    return tok in _INSN_PREFIXES or _REX_PREFIX_RE.match(tok) is not None


def _split_operands(mnemonic):
    """Split 'cmp %rdx,%r12' into ('cmp', ['%rdx', '%r12']). Commas
    inside parentheses (SIB addressing, e.g. (%rdi,%rcx,1)) do not
    split. Leading instruction prefixes are stripped first, so
    'notrack call *%r8' splits as ('call', ['*%r8']), 'rep movsb
    ...' as ('movsb', [...]), and 'data16 cs nopw ...' as ('nopw',
    [...]); a prefix is never the opcode. If the line is a bare
    prefix with no opcode after it, the prefix itself is returned
    as the opcode -- it is not a modelled instruction, so the
    checker flags it rather than ignoring it."""
    parts = mnemonic.split(None, 1)
    if not parts:
        return "", []
    first = parts[0].lower()
    rest = parts[1] if len(parts) > 1 else ""
    while _is_prefix_token(first):
        nxt = rest.split(None, 1)
        if not nxt:
            return first, []
        first = nxt[0].lower()
        rest = nxt[1] if len(nxt) > 1 else ""
    # objdump prints a size suffix (b/w/l/q) when the operand size
    # cannot be inferred from the operands -- notably a one-operand
    # mul/div/idiv/imul with a MEMORY operand ("imulq (%rsi)"), where
    # the register-operand form prints bare ("imul %rcx"). The bare
    # form is what the checker models, so a suffixed form must
    # normalise to it: otherwise it is unmodelled (fail-closed, but
    # for the wrong reason -- the write model, not the unmodelled
    # tripwire, should flag a one-operand imul that resets the
    # counter). Strip the suffix ONLY when the bare stem is itself a
    # modelled opcode and the suffixed form is not already modelled:
    # that double guard keeps "cltq" (stem "clt" is not modelled),
    # "shl" (already modelled), "movsb" (already modelled -- a
    # string op, not a movzx) and the movzx family (already modelled
    # via the movzx pattern) intact. Widths are taken from the
    # operand registers, never from the opcode suffix, so
    # normalising the opcode cannot change a width-sensitive
    # decision. (_is_modelled_op is defined below; it is resolved at
    # call time, after the module has loaded.)
    if len(first) > 1 and first[-1] in ("b", "w", "l", "q") and \
            not _is_modelled_op(first) and \
            _is_modelled_op(first[:-1]):
        first = first[:-1]
    if not rest:
        return first, []
    ops, depth, cur = [], 0, ""
    for ch in rest:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            ops.append(cur.strip())
            cur = ""
        else:
            cur += ch
    ops.append(cur.strip())
    return first, ops


def _is_memory_operand(op):
    return "(" in op


def _is_immediate(op):
    return op.startswith("$")


def _is_register(op):
    return op.startswith("%")


def _is_32bit_reg(op):
    """True if op names a 32-bit register form (eax, r12d, ...)."""
    r = op.lstrip("%").lower()
    return r in ("eax", "ebx", "ecx", "edx", "esi", "edi", "esp", "ebp") or \
        re.match(r"^r\d+d$", r) is not None


def _reg_width(op):
    """Width in bits of a register operand (8, 16, 32 or 64), or None
    if op is not a register. A write to an 8/16-bit form (al, ah, ax,
    cl, r12b, ...) is a PARTIAL-register write: it preserves the
    upper bits of the full register, so it must never be treated as
    establishing a full-register constant or a full-register stride.
    A 32-bit write zero-extends to the full 64 bits, so 32/64-bit
    forms are full-width for this checker."""
    r = op.lstrip("%").lower()
    if r in ("al", "ah", "bl", "bh", "cl", "ch", "dl", "dh", "sil",
             "dil", "spl", "bpl") or re.match(r"^r\d+b$", r):
        return 8
    if r in ("ax", "bx", "cx", "dx", "si", "di", "sp", "bp") or \
            re.match(r"^r\d+w$", r):
        return 16
    if r in ("eax", "ebx", "ecx", "edx", "esi", "edi", "esp", "ebp") or \
            re.match(r"^r\d+d$", r):
        return 32
    if r in ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rsp", "rbp") or \
            re.match(r"^r\d+$", r):
        return 64
    return None


def _is_full_width_reg(op):
    """True if op names a 32- or 64-bit register form (a write to it
    determines the whole register: 64-bit writes set all bits,
    32-bit writes zero-extend). 8/16-bit forms are partial."""
    return _reg_width(op) in (32, 64)


def _parse_imm(op):
    """'$0x10' -> 16, '$-0x2' -> -2, or None if not an immediate."""
    if not op.startswith("$"):
        return None
    try:
        return int(op[1:], 0)
    except ValueError:
        return None


_CALLER_SAVED_REGS = {"rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9",
                      "r10", "r11"}


# Opcodes the checker models (after prefix stripping and size-suffix
# normalisation -- see _split_operands). An
# instruction whose opcode is not in this set is UNMODELLED: the
# checker cannot establish what it writes, so it is a FINDING in a
# loop body and makes a register value unknown in _reg_value_before
# -- never silently ignored. Membership means the generic write
# model in _writes_reg (an instruction writes its last register
# operand) is correct for it, or it is explicitly handled there.
# The allowlist was audited in full for implicit-write forms (round
# 5): one-operand imul (implicit rdx:rax), call (caller-saved
# clobber), syscall (implicit %rax return value), pop/popf/ret
# (implicit %rsp), and the flag-only forms bt/out (no register
# write) are all modelled correctly in _writes_reg now; the
# remaining implicit-write forms (cpuid, rdtsc, xgetbv, sahf/lahf,
# xlat, enter, pusha/popa, cmpxchg8b/16b, shld/shrd, rdfsbase,
# x87 ops, int, ...) are deliberately NOT in this set, so any loop
# body or value provenance running through one of them is a
# FINDING: cpuid, rdtsc, rdtscp, rdpmc, rdmsr, wrmsr, xgetbv,
# xsave/xrstor and friends, fxsave/fxrstor, sahf, lahf, xlat, enter,
# pusha/popa, iret, retf, sysenter, cmpxchg8b/cmpxchg16b, the x87
# floating-point ops, and the 32-bit-only
# cbw/cwde/cwd/cdq/daa/das/aaa/aas.
_MODELLED_OPS = frozenset({
    # Data movement / address computation
    "mov", "movabs", "movzx", "movsx", "movsxd", "movbe", "movq",
    "movd", "lea", "xchg", "xadd", "cmpxchg",
    # Arithmetic / logic / shifts / bit operations
    "add", "sub", "adc", "sbb", "inc", "dec", "neg", "not", "and",
    "or", "xor", "test", "cmp", "shl", "shr", "sar", "sal", "rol",
    "ror", "rcl", "rcr", "mul", "imul", "div", "idiv", "bswap",
    "bsf", "bsr", "bt", "bts", "btr", "btc", "popcnt", "lzcnt",
    "tzcnt", "crc32", "rdrand", "rdseed", "rdpid",
    # Branches / calls / returns
    "jmp", "je", "jne", "jz", "jnz", "ja", "jae", "jb", "jbe", "jc",
    "jnc", "jg", "jge", "jl", "jle", "jo", "jno", "js", "jns", "jp",
    "jnp", "jpe", "jpo", "jrcxz", "jecxz", "jcxz", "loop", "loope",
    "loopne", "loopz", "loopnz", "call", "ret", "syscall",
    # Stack / frame
    "push", "pop", "pushf", "popf", "leave", "cdqe", "cltq", "cqo",
    # No-ops / fences / flags (write no general-purpose register)
    "nop", "nopw", "nopl", "nopd", "nopq", "endbr64", "endbr32",
    "hlt", "int3", "ud2", "ud1", "pause", "cld", "std", "cli",
    "sti", "clc", "stc", "cmc", "lfence", "mfence", "sfence",
    "clflush", "clflushopt", "clwb", "ldmxcsr", "stmxcsr",
    "vzeroupper", "vzeroall", "emms", "fwait", "wait",
    # I/O (in writes its register destination; out writes none)
    "in", "out",
    # String operations (handled explicitly in _writes_reg; the rep
    # prefix is stripped in _split_operands, so they are modelled
    # conservatively as if rep-prefixed)
    "movs", "movsb", "movsw", "movsl", "movsq", "stos", "stosb",
    "stosw", "stosl", "stosq", "cmps", "cmpsb", "cmpsw", "cmpsl",
    "cmpsq", "scas", "scasb", "scasw", "scasl", "scasq", "lods",
    "lodsb", "lodsw", "lodsl", "lodsq", "ins", "insb", "insw",
    "insl", "outs", "outsb", "outsw", "outsl",
    # Common SSE data movement and arithmetic (write an xmm
    # register, or a general-purpose destination via movq/movd --
    # the generic last-operand model is correct for them)
    "movdqa", "movdqu", "movaps", "movups", "movapd", "movupd",
    "movss", "movsd", "movhlps", "movlhps", "movlps", "movhps",
    "movlpd", "movhpd", "movntdqa", "movntdq", "movntps", "movntpd",
    "movnti", "movmskps", "movmskpd", "pxor", "pand", "por",
    "pandn", "paddb", "paddw", "paddd", "paddq", "psubb", "psubw",
    "psubd", "psubq", "pmullw", "pmulld", "pmulhw", "pmulhuw",
    "pmuludq", "pcmpeqb", "pcmpeqw", "pcmpeqd", "pcmpgtb",
    "pcmpgtw", "pcmpgtd", "punpcklbw", "punpcklwd", "punpckldq",
    "punpcklqdq", "punpckhbw", "punpckhwd", "punpckhdq",
    "punpckhqdq", "pshufb", "pshufd", "pshuflw", "pshufhw",
    "psllw", "pslld", "psllq", "psrlw", "psrld", "psrlq", "psraw",
    "psrad", "pslldq", "psrldq", "pblendvb", "pblendw", "pextrb",
    "pextrw", "pextrd", "pextrq", "pinsrb", "pinsrw", "pinsrd",
    "pinsrq", "pmovmskb", "pmovsxbd", "pmovsxbw", "pmovsxdq",
    "pmovzxbd", "pmovzxbw", "pmovzxdq", "ptest", "pabsb", "pabsw",
    "pabsd", "packsswb", "packssdw", "packuswb", "packusdw",
    "pminub", "pminuw", "pminud", "pmaxub", "pmaxuw", "pmaxud",
    "pminsb", "pminsw", "pminsd", "pmaxsb", "pmaxsw", "pmaxsd",
    "pavgb", "pavgw", "psadbw", "psignb", "psignw", "psignd",
    "phaddw", "phaddd", "phaddsw", "phsubw", "phsubd", "phsubsw",
    "pmaddwd", "pmaddubsw", "palignr",
    # Common AVX data movement and arithmetic
    "vmovdqa", "vmovdqu", "vmovaps", "vmovups", "vmovapd",
    "vmovupd", "vmovss", "vmovsd", "vmovq", "vmovd", "vmovntdqa",
    "vmovntdq", "vmovntps", "vmovntpd", "vmovnti", "vmovmskps",
    "vmovmskpd", "vpxor", "vpand", "vpor", "vpandn", "vpaddb",
    "vpaddw", "vpaddd", "vpaddq", "vpsubb", "vpsubw", "vpsubd",
    "vpsubq", "vpmullw", "vpmulld", "vpmulhw", "vpmulhuw",
    "vpmuludq", "vpcmpeqb", "vpcmpeqw", "vpcmpeqd", "vpcmpgtb",
    "vpcmpgtw", "vpcmpgtd", "vpunpcklbw", "vpunpcklwd",
    "vpunpckldq", "vpunpcklqdq", "vpunpckhbw", "vpunpckhwd",
    "vpunpckhdq", "vpunpckhqdq", "vpshufb", "vpshufd", "vpshuflw",
    "vpshufhw", "vpsllw", "vpslld", "vpsllq", "vpsrlw", "vpsrld",
    "vpsrlq", "vpsraw", "vpsrad", "vpslldq", "vpsrldq", "vpblendvb",
    "vpblendw", "vpextrb", "vpextrw", "vpextrd", "vpextrq",
    "vpinsrb", "vpinsrw", "vpinsrd", "vpinsrq", "vpmovmskb",
    "vpmovsxbd", "vpmovsxbw", "vpmovsxdq", "vpmovzxbd",
    "vpmovzxbw", "vpmovzxdq", "vptest", "vpabsb", "vpabsw",
    "vpabsd", "vpacksswb", "vpackssdw", "vpackuswb", "vpackusdw",
    "vpminub", "vpminuw", "vpminud", "vpmaxub", "vpmaxuw",
    "vpmaxud", "vpminsb", "vpminsw", "vpminsd", "vpmaxsb",
    "vpmaxsw", "vpmaxsd", "vpavgb", "vpavgw", "vpsadbw",
    "vpsignb", "vpsignw", "vpsignd", "vphaddw", "vphaddd",
    "vphaddsw", "vphsubw", "vphsubd", "vphsubsw", "vpmaddwd",
    "vpmaddubsw", "vpermq", "vpermd", "vpermps", "vpermpd",
    "vperm2i128", "vperm2f128", "vbroadcastss", "vbroadcastsd",
    "vbroadcastf128", "vinsertf128", "vinserti128", "vextractf128",
    "vextracti128",
})
# Opcode families covered by pattern rather than by listing:
# cmovcc (cmove, cmovne, ...), setcc (sete, setne, ...), the
# suffixed movzx/movsx forms (movzbl, movzwl, ...), prefetch*.
_CMOV_RE = re.compile(r"^cmov[a-z]+$")
_SETCC_RE = re.compile(r"^set[a-z]{1,2}$")
_MOVZX_RE = re.compile(r"^mov[sz][bw][lq]?$")
_PREFETCH_RE = re.compile(r"^prefetch[a-z0-9]*$")


def _is_modelled_op(op):
    """True if op is an opcode the checker models (see
    _MODELLED_OPS)."""
    if op in _MODELLED_OPS:
        return True
    return _CMOV_RE.match(op) is not None or \
        _SETCC_RE.match(op) is not None or \
        _MOVZX_RE.match(op) is not None or \
        _PREFETCH_RE.match(op) is not None


def _unmodelled_in_body(body_mnemonics):
    """Mnemonics in the body whose (prefix-stripped) opcode the
    checker does not model. Such an instruction may write any
    register or clobber the flags in a way the checker cannot see:
    it is a FINDING, never silently ignored."""
    bad = []
    for mnem in body_mnemonics:
        if mnem is None:
            continue
        op, _ = _split_operands(mnem)
        if not _is_modelled_op(op):
            bad.append(mnem)
    return bad


def _writes_reg(op, operands, reg):
    """True if this instruction writes to reg (AT&T syntax). cmp/test
    and jumps never write a named register; push writes only %rsp;
    loop writes %rcx; mul/div write %rax and %rdx, as does a
    ONE-operand imul (two/three-operand imul writes only its explicit
    destination); call writes the caller-saved registers, syscall
    writes %rax/%rcx/%r11, pop/popf/ret write %rsp; bt and out write
    no register. Any other instruction writes its last operand if
    that is a register (xchg writes both operands). Unknown opcodes
    are treated as writing their last register operand --
    fail-closed. Every implicit write in the modelled set is listed
    here: an instruction whose implicit destination this function
    misses is a soundness hole, not a precision issue (round 5:
    one-operand imul, call return values, syscall %rax, pop/popf
    %rsp were all missed before)."""
    target = _norm_reg(reg)
    # Compare/test write no register -- but match the opcode
    # exactly: a bare startswith("cmp") would also swallow cmps*
    # (string compare, which writes %rsi/%rdi/%rcx) and cmpxchg
    # (which always writes %rax), whose handling below would then
    # never run.
    if op in ("cmp", "cmpb", "cmpw", "cmpl", "cmpq",
              "test", "testb", "testw", "testl", "testq"):
        return False
    if op in ("jmp",) or (op.startswith("j") and
                          op not in ("jrcxz", "jecxz", "jcxz")):
        return False
    if op in ("loop", "loope", "loopne", "loopz", "loopnz"):
        return target == "rcx"
    if op in ("jrcxz", "jecxz", "jcxz"):
        return False
    if op in ("push", "pushf"):
        return target == "rsp"
    if op in ("pop", "popf"):
        # pop writes its operand AND advances %rsp by the popped
        # width; popf restores the flags AND advances %rsp. The old
        # code modelled only the operand, so a pop/popf in the
        # provenance evaluation was stepped over as if %rsp were
        # unchanged -- a stack-pointer write the model missed (same
        # defect class as the one-operand imul below).
        if target == "rsp":
            return True
        return bool(operands) and _is_register(operands[-1]) and \
            _norm_reg(operands[-1]) == target
    if op == "call":
        # A call clobbers every caller-saved register (rax, rcx,
        # rdx, rsi, rdi, r8-r11: return value and temporaries); it
        # does not write callee-saved registers, and its %rsp effect
        # is net zero across a balanced call (the return address is
        # pushed, then popped on return). The old code modelled a
        # call as writing nothing, so the provenance evaluator
        # stepped over a call and attributed a call-return value to
        # the incoming register -- the same defect class as the
        # one-operand imul below. (A call in a loop body is already
        # a FINDING via _calls_in_body; this models what a call
        # writes for the provenance evaluation before a loop, where
        # a return value held in a caller-saved register must not be
        # mistaken for the incoming value.)
        return target in _CALLER_SAVED_REGS
    if op == "ret":
        # ret pops the return address: %rsp advances by the popped
        # width. (Anything after a ret in the same function is
        # reachable only via a jump, so this matters for register
        # provenance, not for the straight-line loop analysis.)
        return target == "rsp"
    if op in ("nop", "nopw", "nopl", "nopd", "endbr64",
              "endbr32", "hlt", "int3", "ud2", "pause", "cld", "std",
              "cli", "sti", "lfence", "mfence", "sfence"):
        return False
    if op == "leave":
        return target in ("rsp", "rbp")
    if op in ("cdqe", "cltq"):
        return target == "rax"
    if op == "cqo":
        return target in ("rax", "rdx")
    if op == "syscall":
        # syscall writes %rax (the return value) and clobbers %rcx
        # and %r11 (return address and flags are saved there). The
        # old code modelled only rcx/r11, so a syscall's return
        # value in %rax was stepped over in the provenance
        # evaluation -- an implicit write the model missed (same
        # defect class as the one-operand imul below).
        return target in ("rax", "rcx", "r11")
    if op in ("mul", "div", "idiv"):
        return target in ("rax", "rdx")
    if op == "imul":
        # One-operand imul (imul %rdi / imulq (%rsi)): the full
        # product goes to rdx:rax -- the instruction writes %rax and
        # %rdx implicitly, and its operand is a SOURCE, not a
        # destination. The old code fell through to the default
        # last-operand rule, so `imul %edi` was treated as writing
        # %edi (its source) and not %rax: a loop whose counter %rax
        # is reset by a message-derived multiplier every iteration
        # was verified as a fixed 32 trips (round-5 blocker). Two-
        # and three-operand forms (imul src,dst / imul imm,src,dst)
        # write only their explicit destination, so they keep the
        # default last-operand rule below -- rax/rdx must NOT be
        # claimed for those forms. (An 8/16-bit one-operand form
        # writes only ax / dx:ax; claiming rdx as well is
        # conservative -- it can only over-flag, never clear.)
        if len(operands) == 1:
            return target in ("rax", "rdx")
        # Two/three-operand: fall through to the default rule.
    if op in ("xchg", "xadd"):
        return any(_is_register(o) and _norm_reg(o) == target
                   for o in operands)
    # String operations. The rep/repe/repne prefix is stripped in
    # _split_operands, so the prefix information is gone by the time
    # this runs: model them conservatively as if rep-prefixed (the
    # count register %rcx is written). movs/cmps advance both
    # pointers; stos/scas/ins advance %rdi; lods/outs advance %rsi
    # (lods also loads %rax).
    if op in ("movs", "movsb", "movsw", "movsl", "movsq",
              "cmps", "cmpsb", "cmpsw", "cmpsl", "cmpsq"):
        return target in ("rsi", "rdi", "rcx")
    if op in ("stos", "stosb", "stosw", "stosl", "stosq",
              "scas", "scasb", "scasw", "scasl", "scasq",
              "ins", "insb", "insw", "insl"):
        return target in ("rdi", "rcx")
    if op in ("lods", "lodsb", "lodsw", "lodsl", "lodsq"):
        return target in ("rax", "rsi", "rcx")
    if op in ("outs", "outsb", "outsw", "outsl"):
        return target in ("rsi", "rcx")
    if op == "cmpxchg":
        return target == "rax" or (bool(operands) and
                                   _is_register(operands[-1]) and
                                   _norm_reg(operands[-1]) == target)
    if op == "bt":
        # bt (bit test) writes only the flags, never its operands:
        # the generic rule below would claim it writes its last
        # operand. (bts/btr/btc DO write their destination, so they
        # keep the generic rule.) A bt between a compare and its
        # branch still breaks the flag scan in check_binary, so a
        # branch whose flags come via bt is a FINDING.
        return False
    if op == "out":
        # out writes nothing: its last operand is the port (an
        # immediate, or %dx), not a destination. The generic rule
        # would claim `out %al,%dx` writes %rdx. (in writes its
        # last operand, the destination, so it keeps the generic
        # rule.)
        return False
    if not operands:
        return False
    last = operands[-1]
    return _is_register(last) and _norm_reg(last) == target


def _stride_of_insn(op, operands, reg):
    """Constant advance this instruction applies to reg, or None. The
    destination must be a full-width (32/64-bit) form: an increment
    of an 8/16-bit partial register (inc %al, add $1,%ax) advances
    only the low bits with wraparound, not the full register, so it
    is not a constant full-register stride."""
    target = _norm_reg(reg)
    if op == "add" and len(operands) == 2 and \
            _is_immediate(operands[0]) and _is_register(operands[1]) and \
            _norm_reg(operands[1]) == target and \
            _is_full_width_reg(operands[1]):
        return _parse_imm(operands[0])
    if op == "sub" and len(operands) == 2 and \
            _is_immediate(operands[0]) and _is_register(operands[1]) and \
            _norm_reg(operands[1]) == target and \
            _is_full_width_reg(operands[1]):
        imm = _parse_imm(operands[0])
        return -imm if imm is not None else None
    if op == "inc" and operands and _is_register(operands[0]) and \
            _norm_reg(operands[0]) == target and \
            _is_full_width_reg(operands[0]):
        return 1
    if op == "dec" and operands and _is_register(operands[0]) and \
            _norm_reg(operands[0]) == target and \
            _is_full_width_reg(operands[0]):
        return -1
    return None


def _stride_str(s):
    if s == 1:
        return "+1"
    if s == -1:
        return "-1"
    return "+$0x%x" % s if s > 0 else "-$0x%x" % -s


def _counter_analysis(body_mnemonics, reg):
    """(total_stride, True) if every write to reg in the body is a
    constant-stride advance and at least one exists (total_stride is
    the per-iteration advance, the sum of the stride writes -- an
    unrolled body may advance twice per iteration); else (None,
    False). A counter overwritten by any other instruction is not a
    verified counter. An unmodelled call in the body also fails the
    counter: a call clobbers caller-saved registers (rax, rcx, rdx,
    rsi, rdi, r8-r11) and the flags, so a counter or bound held in
    one of them is not established across the call."""
    total = 0
    found = False
    for mnem in body_mnemonics:
        if mnem is None:
            continue
        op, operands = _split_operands(mnem)
        if op in ("call", "syscall"):
            return None, False
        if not _writes_reg(op, operands, reg):
            continue
        s = _stride_of_insn(op, operands, reg)
        if s is None:
            return None, False
        total += s
        found = True
    if not found or total == 0:
        return None, False
    return total, True


def _reg_written_in_body(body_mnemonics, reg):
    """True if any instruction in the body writes to reg."""
    for mnem in body_mnemonics:
        if mnem is None:
            continue
        op, operands = _split_operands(mnem)
        if _writes_reg(op, operands, reg):
            return True
    return False


def _calls_in_body(body_mnemonics):
    """Call/syscall instructions in the body. A call is unmodelled:
    it clobbers caller-saved registers and the flags, so no counter,
    bound, or trip count held in one of them is established across
    it. The checker does not interprocedurally analyse callees."""
    calls = []
    for mnem in body_mnemonics:
        if mnem is None:
            continue
        op, _ = _split_operands(mnem)
        if op in ("call", "syscall"):
            calls.append(mnem)
    return calls


def _reg_loaded_from_memory(body_mnemonics, reg):
    """True if the body loads reg from a memory operand -- the value
    could be message-derived. lea is excluded: it computes an address
    and never dereferences memory."""
    target = _norm_reg(reg)
    for mnem in body_mnemonics:
        if mnem is None:
            continue
        op, operands = _split_operands(mnem)
        if op == "lea":
            continue
        if operands and _is_register(operands[-1]) and \
                _norm_reg(operands[-1]) == target and \
                any(_is_memory_operand(o) for o in operands[:-1]):
            return True
    return False


def _sym_add(v, delta):
    if v[0] == "const":
        return ("const", v[1] + delta)
    if v[0] == "arg":
        return ("arg", v[1], v[2] + delta)
    return ("unknown",)


def _sym_diff(a, b):
    """Constant (a - b) if both values are the same incoming register
    plus constants, or both constants; else None."""
    if a[0] == "const" and b[0] == "const":
        return a[1] - b[1]
    if a[0] == "arg" and b[0] == "arg" and a[1] == b[1]:
        return a[2] - b[2]
    return None


def _sym_str(v):
    if v[0] == "const":
        return "$0x%x" % v[1] if v[1] >= 0 else "-$0x%x" % -v[1]
    if v[0] == "arg":
        if v[2] == 0:
            return "%%%s (incoming)" % v[1]
        return "%%%s%+d (incoming + constant)" % (v[1], v[2])
    return "unknown (not established)"


def _reg_value_before(mnemonics, idx, reg, depth=0):
    """Symbolic value of reg just before instruction idx in the
    function body. Returns ("const", n), ("arg", base, offset) or
    ("unknown",). 'arg' is an incoming register value plus a constant
    offset (e.g. lea 0x200(%rdi) -> ('arg','rdi',0x200)). Anything the
    evaluator cannot model exactly -- a memory load, arithmetic on an
    unknown, a value that crossed a call in a caller-saved register --
    is 'unknown': fail-closed, never assumed constant. A write to a
    PARTIAL register (8/16-bit form: mov $0,%cl, add $1,%ax, xor
    %al,%al, ...) never establishes a full-register value: it leaves
    the upper bits untouched, so the last definition of a register
    whose destination is a partial form is 'unknown', even when the
    written bits are an immediate constant. A 32-bit write
    zero-extends, so a 32-bit destination establishes the full
    register (masked to 32 bits); a 64-bit destination establishes
    it directly. The evaluator only handles the small-constant
    patterns this checker is designed for; depth is capped (each
    recursion moves to an earlier instruction, so it always
    terminates)."""
    target = _norm_reg(reg)
    if depth > 8:
        return ("unknown",)
    for j in range(idx - 1, -1, -1):
        mnem = mnemonics[j]
        if mnem is None:
            continue
        op, operands = _split_operands(mnem)
        # An instruction the checker cannot model may write any
        # register (e.g. cpuid writes rax/rbx/rcx/rdx with no
        # register operand at all): the value is not established
        # past it. Fail closed -- never step over an unmodelled
        # instruction as if it wrote nothing.
        if not _is_modelled_op(op):
            return ("unknown",)
        if not _writes_reg(op, operands, target):
            continue
        # Last definition of target before idx is at j. A call between
        # the definition and idx clobbers caller-saved registers.
        if target in _CALLER_SAVED_REGS:
            for k in range(j + 1, idx):
                mk = mnemonics[k]
                if mk is None:
                    continue
                kop, _ = _split_operands(mk)
                if kop in ("call", "syscall"):
                    return ("unknown",)
        if op == "lea" and len(operands) == 2:
            # Destination must be 64-bit: a 32-bit lea truncates the
            # address, which the incoming-plus-constant model cannot
            # represent (unless the base is already a constant).
            # The base must be a 64-bit register: a 32-bit base is
            # zero-extended, so its value is not the incoming value.
            if not _is_register(operands[1]) or \
                    _reg_width(operands[1]) not in (32, 64):
                return ("unknown",)
            m = re.match(r"^(?:(-?0x[0-9a-f]+|-?\d+))?\((%[a-z0-9]+)\)$",
                         operands[0])
            if m is None:
                return ("unknown",)
            if _reg_width(m.group(2)) != 64:
                return ("unknown",)
            disp = int(m.group(1), 0) if m.group(1) else 0
            base = _reg_value_before(mnemonics, j, m.group(2), depth + 1)
            if _reg_width(operands[1]) == 32:
                if base[0] != "const":
                    return ("unknown",)
                return ("const", (base[1] + disp) & 0xFFFFFFFF)
            return _sym_add(base, disp)
        if op in ("mov", "movabs") and len(operands) == 2:
            # Partial-register destination (mov $0,%cl) leaves the
            # upper bits untouched: it does NOT establish a
            # full-register constant.
            if not _is_register(operands[1]) or \
                    not _is_full_width_reg(operands[1]):
                return ("unknown",)
            src = operands[0]
            if _is_immediate(src):
                imm = _parse_imm(src)
                if imm is None:
                    return ("unknown",)
                if _is_32bit_reg(operands[1]):
                    imm &= 0xFFFFFFFF
                elif imm >= 0x80000000:
                    imm -= 0x100000000
                return ("const", imm)
            if _is_register(src):
                # A partial source does not determine the full
                # destination; a 32-bit source/destination is
                # zero-extended, so an incoming (arg) value does not
                # survive it -- only a constant does, masked.
                if not _is_full_width_reg(src):
                    return ("unknown",)
                v = _reg_value_before(mnemonics, j, src, depth + 1)
                if _reg_width(operands[1]) == 32 or \
                        _reg_width(src) == 32:
                    if v[0] != "const":
                        return ("unknown",)
                    return ("const", v[1] & 0xFFFFFFFF)
                return v
            return ("unknown",)
        if op in ("xor", "sub") and len(operands) == 2 and \
                _is_register(operands[0]) and _is_register(operands[1]) and \
                _norm_reg(operands[0]) == target and \
                _norm_reg(operands[1]) == target:
            # xor %eax,%eax zeroes the whole register; xor %al,%al
            # zeroes only the low byte.
            if not _is_full_width_reg(operands[0]) or \
                    not _is_full_width_reg(operands[1]):
                return ("unknown",)
            return ("const", 0)
        if op in ("add", "sub") and len(operands) == 2 and \
                _is_immediate(operands[0]):
            if not _is_register(operands[1]) or \
                    not _is_full_width_reg(operands[1]):
                return ("unknown",)
            delta = _parse_imm(operands[0])
            if delta is None:
                return ("unknown",)
            if op == "sub":
                delta = -delta
            v = _reg_value_before(mnemonics, j, reg, depth + 1)
            if _is_32bit_reg(operands[1]):
                if v[0] != "const":
                    return ("unknown",)
                return ("const", (v[1] + delta) & 0xFFFFFFFF)
            return _sym_add(v, delta)
        if op in ("inc", "dec"):
            if not operands or not _is_register(operands[0]) or \
                    not _is_full_width_reg(operands[0]):
                return ("unknown",)
            delta = 1 if op == "inc" else -1
            v = _reg_value_before(mnemonics, j, reg, depth + 1)
            if _is_32bit_reg(operands[0]):
                if v[0] != "const":
                    return ("unknown",)
                return ("const", (v[1] + delta) & 0xFFFFFFFF)
            return _sym_add(v, delta)
        if op == "neg":
            if not operands or not _is_register(operands[0]) or \
                    not _is_full_width_reg(operands[0]):
                return ("unknown",)
            v = _reg_value_before(mnemonics, j, reg, depth + 1)
            if v[0] != "const":
                return ("unknown",)
            if _is_32bit_reg(operands[0]):
                return ("const", (-v[1]) & 0xFFFFFFFF)
            return ("const", -v[1])
        if op in ("and", "or", "xor") and len(operands) == 2 and \
                _is_immediate(operands[0]):
            if not _is_register(operands[1]) or \
                    not _is_full_width_reg(operands[1]):
                return ("unknown",)
            v = _reg_value_before(mnemonics, j, reg, depth + 1)
            if v[0] != "const":
                return ("unknown",)
            imm = _parse_imm(operands[0])
            if imm is None:
                return ("unknown",)
            if op == "and":
                res = v[1] & imm
            elif op == "or":
                res = v[1] | imm
            else:
                res = v[1] ^ imm
            if _is_32bit_reg(operands[1]):
                res &= 0xFFFFFFFF
            return ("const", res)
        return ("unknown",)
    return ("arg", target, 0)


def check_binary(path):
    # Never print an absolute workspace path.
    shown = path if not os.path.isabs(path) else os.path.basename(path)
    print("--- binary check: %s ---" % shown)
    try:
        out = subprocess.check_output(["objdump", "-d", path], text=True)
    except Exception as e:  # noqa: BLE001
        print("objdump failed: %s" % e)
        return False
    # find poly_frommsg function bodies (one per parameter set)
    import re
    funcs = re.findall(r"<([^>]*poly_frommsg[^>]*)>:", out)
    print("poly_frommsg functions found: %s" % funcs)
    if not funcs:
        print("no poly_frommsg symbol in binary")
        return False
    ok = True
    lines = out.splitlines()
    # Function extents from the symbol table (nm -S), grouped by
    # symbol name: a name may denote MORE THAN ONE function (two
    # local symbols with the same name -- e.g. two translation units
    # each defining a static poly_frommsg, linked into one binary).
    # The old code keyed the extent dictionary by name alone, so a
    # later same-named symbol overwrote the earlier one, while the
    # body lookup took the FIRST matching "<name>:" header: the
    # checker then examined one body twice (the benign one, if it
    # came second) and never saw the other (round-5 blocker: a
    # binary with two local poly_frommsg functions -- the first
    # message-dependent, the second `nop; ret` -- verified True
    # with "0 branches" twice). Each same-named symbol is now
    # checked against its OWN extent: the disassembly header AT
    # that extent's address, not the first matching name, and the
    # function passes only if EVERY same-named body passes. If the
    # symbol table cannot disambiguate (a size missing, no header
    # at an extent's address, or a header count that does not match
    # the extent count), the check fails closed.
    #
    # Round 6: address PLUS name is not enough on its own. In a
    # relocatable object two same-named local functions can live in
    # separate sections at the SAME address (both 0), so the
    # extent-matching loop's `hdr[0]` silently re-selected the first
    # header for both extents and the second body was never examined
    # (round-6 blocker: benign body printed twice, unsafe body
    # skipped, check returned True). The check therefore requires a
    # UNIQUE address per extent and a UNIQUE header per address:
    # two extents sharing one address, or two headers matching one
    # address, is ambiguous input and fails closed (FINDING) rather
    # than reusing the first header. A relocatable object with
    # same-address duplicates is not rejected outright -- it is
    # rejected only when the address/name pair is ambiguous, which
    # is exactly the case the checker cannot disambiguate.
    try:
        nm_out = subprocess.check_output(["nm", "-S", path], text=True)
    except Exception as e:  # noqa: BLE001
        print("nm -S failed: %s" % e)
        return False
    extents = {}
    for nm_line in nm_out.splitlines():
        parts = nm_line.split()
        # "ADDR SIZE TYPE NAME"; symbols without a size (local
        # labels such as "again:") have no SIZE field and are skipped.
        if len(parts) == 4 and \
                re.fullmatch(r"[0-9a-f]+", parts[0]) and \
                re.fullmatch(r"[0-9a-f]+", parts[1]):
            extents.setdefault(parts[3], []).append(
                (int(parts[0], 16), int(parts[1], 16)))
    # Disassembly headers, by name: (address, line index) each.
    headers = {}
    for i, ln in enumerate(lines):
        hm = re.match(r"\s*([0-9a-f]+) <([^>]+)>:", ln)
        if hm:
            headers.setdefault(hm.group(2), []).append(
                (int(hm.group(1), 16), i))
    for name in dict.fromkeys(funcs):
        name_extents = sorted(extents.get(name, []))
        name_headers = sorted(headers.get(name, []))
        if not name_extents or any(s == 0 for _, s in name_extents):
            print("%s: no symbol-table extent (nm -S) -- cannot bound "
                  "the function body" % name)
            ok = False
            continue
        if len(name_headers) != len(name_extents):
            print("%s: %d disassembly headers but %d symbol-table "
                  "extents -- cannot disambiguate the function bodies"
                  % (name, len(name_headers), len(name_extents)))
            ok = False
            continue
        # Round 6: an address must identify exactly one extent and
        # one header. Two extents at one address (e.g. two
        # same-named local functions in separate sections of a
        # relocatable object, both at address 0) cannot be told
        # apart by address plus name, so the input is ambiguous
        # and fails closed instead of checking one body twice.
        if len({a for a, _ in name_extents}) != len(name_extents):
            print("%s: %d symbol-table extents share %d distinct "
                  "addresses -- ambiguous, cannot disambiguate the "
                  "function bodies" % (name, len(name_extents),
                                       len({a for a, _ in
                                            name_extents})))
            ok = False
            continue
        for faddr, fsize in name_extents:
            hdr = [idx for (a, idx) in name_headers if a == faddr]
            if not hdr:
                print("%s: no disassembly header at symbol address "
                      "0x%x -- cannot bound the function body"
                      % (name, faddr))
                ok = False
                continue
            if len(hdr) > 1:
                print("%s: %d disassembly headers at symbol address "
                      "0x%x -- ambiguous, cannot disambiguate the "
                      "function bodies" % (name, len(hdr), faddr))
                ok = False
                continue
            start = hdr[0]
            body = [lines[start]]
            for ln in lines[start + 1:]:
                am = re.match(r"\s*([0-9a-f]+):", ln)
                if am is None:
                    continue
                a = int(am.group(1), 16)
                if a >= faddr + fsize:
                    break
                if a < faddr:
                    continue
                if _insn_mnemonic(ln) is None:
                    continue
                body.append(ln)
            ok = _check_one_function(name, faddr, body) and ok
    return ok


def _check_one_function(name, faddr, body):
    """Verify every conditional branch in one function body
    (one symbol-table extent). Returns True iff the body has no
    suspicious branch. Separated from check_binary so that a binary
    with several same-named poly_frommsg functions checks EACH body
    against its OWN extent (round 5: the old code examined the first
    matching header's body once per name, so a duplicate benign body
    hid an unsafe same-named one). Round 6: the caller guarantees
    the extent address identifies exactly one body -- two extents
    sharing one address, or two headers at one address, fail closed
    in check_binary before this function is reached, so a body is
    never silently checked twice in place of another."""
    # Enumerate EVERY conditional branch. jrcxz / jcxz and the
    # loop family are conditional branches too; earlier versions
    # of this check omitted them, so a message-dependent jrcxz
    # reported "zero branches".
    branch_re = re.compile(
        r"\b(jmp|je|jne|jz|jnz|ja|jb|jae|jbe|jg|jl|jge|jle|jo|jno|"
        r"js|jns|jp|jnp|jrcxz|jecxz|jcxz|loop|loope|loopne|loopz|"
        r"loopnz)\b")
    branches = [ln for ln in body if branch_re.search(ln)]
    cmovs = [ln for ln in body if re.search(r"\bcmov", ln)]
    print("%s @ 0x%x: %d instructions, %d conditional/unconditional branches, "
          "%d cmov" % (name, faddr, len(body), len(branches), len(cmovs)))
    cond = [ln for ln in branches if not re.search(r"\bjmp\b", ln)]
    func_mnemonics = [_insn_mnemonic(l) for l in body]
    # Verify each conditional branch's condition, not just its
    # direction. A backward compare/test branch is a fixed-trip
    # loop branch ONLY if exactly one compared register is a
    # counter advanced ONLY by constant strides in the loop body,
    # and the bound minus the counter's value at loop entry is a
    # compile-time constant (bound provenance traced before the
    # loop: an immediate, or a register defined by a constant /
    # an incoming pointer plus a constant offset -- never a value
    # loaded from memory). A partial-register write never
    # establishes a full-register value, and an unmodelled call
    # in the loop body is a FINDING (it can overwrite the counter
    # or bound). Instruction prefixes are stripped before opcode
    # classification, so a prefixed call or string operation is a
    # FINDING like the unprefixed form, and an instruction the
    # checker does not model is a FINDING too. A jrcxz / jcxz is
    # cleared only if %rcx
    # is a compile-time constant at that point; a plain loop only
    # if %rcx holds a constant trip count at loop entry. Anything
    # the checker cannot model exactly is a FINDING -- it fails
    # closed: unknown means flag, never clear.
    suspicious = []
    for ln in cond:
        # Parse through _insn_mnemonic / _split_operands, so a
        # prefixed branch ("data16 jne ...") classifies as the
        # branch it is instead of failing the parse.
        addr_m = re.match(r"\s*([0-9a-f]+):", ln)
        bmnem = _insn_mnemonic(ln)
        bop, boperands = _split_operands(bmnem) if bmnem else ("", [])
        tgt_m = re.match(r"(?:0x)?([0-9a-f]+)", boperands[-1]) \
            if boperands else None
        if addr_m is None or bmnem is None or tgt_m is None:
            suspicious.append(ln)
            print("  branch: %s (UNPARSEABLE -- inspect)" % ln.strip())
            continue
        addr, op, target = (int(addr_m.group(1), 16), bop,
                            int(tgt_m.group(1), 16))
        print("  branch: %s" % ln.strip())
        if target >= addr:
            suspicious.append(ln)
            print("    FINDING: branch at %x targets %x (FORWARD -- "
                  "inspect)" % (addr, target))
            continue
        bidx = body.index(ln)
        tgt_lines = [i for i, l in enumerate(body)
                     if re.match(r"\s*%x:" % target, l)]
        if not tgt_lines:
            suspicious.append(ln)
            print("    FINDING: branch target 0x%x is outside this "
                  "function -- inspect" % target)
            continue
        loop_start = tgt_lines[0]
        loop_body = body[loop_start:bidx + 1]
        loop_mnemonics = [x for x in
                          func_mnemonics[loop_start:bidx + 1] if x]
        if op in ("jrcxz", "jecxz", "jcxz"):
            # Condition is %rcx == 0 at this point: cleared only
            # if %rcx is a compile-time constant here.
            val = _reg_value_before(func_mnemonics, bidx, "rcx")
            if val[0] == "const":
                print("    VERIFIED: %s at 0x%x: %%rcx is the "
                      "constant %s here, so the branch outcome is "
                      "fixed" % (op, addr, _sym_str(val)))
            else:
                suspicious.append(ln)
                print("    FINDING: %s at 0x%x: %%rcx is %s -- the "
                      "branch outcome is not established constant"
                      % (op, addr, _sym_str(val)))
            continue
        if op in ("loop", "loope", "loopne", "loopz", "loopnz"):
            if op != "loop":
                suspicious.append(ln)
                print("    FINDING: %s also depends on flags from an "
                      "unverified compare -- inspect" % op)
                continue
            # Plain loop: %rcx is the counter, decremented by the
            # loop instruction itself. Cleared only if %rcx holds
            # a constant trip count at loop entry and is written
            # in the body only by this loop instruction.
            start_val = _reg_value_before(func_mnemonics, loop_start,
                                          "rcx")
            other_writes = [x for x in loop_mnemonics[:-1]
                            if _writes_reg(*_split_operands(x), "rcx")]
            body_calls = _calls_in_body(loop_mnemonics[:-1])
            body_unmodelled = _unmodelled_in_body(loop_mnemonics[:-1])
            if start_val[0] == "const" and not other_writes and \
                    not body_calls and not body_unmodelled:
                print("    VERIFIED fixed-trip loop: %%rcx holds the "
                      "constant trip count %s at loop entry and is "
                      "written in the body only by the loop "
                      "instruction itself (%d trips)"
                      % (_sym_str(start_val), start_val[1]))
            else:
                suspicious.append(ln)
                print("    FINDING: loop at 0x%x: %%rcx at loop entry "
                      "is %s; other writes to %%rcx in the body: %s; "
                      "unmodelled calls in the body: %s; unmodelled "
                      "instructions in the body: %s"
                      % (addr, _sym_str(start_val), other_writes,
                         body_calls, body_unmodelled))
            continue
        # An instruction the checker cannot model may write the
        # counter or the bound, or clobber the flags, in a way
        # the checker cannot see: it is a FINDING, never
        # silently ignored. (A prefixed instruction whose first
        # token is neither a known prefix nor a modelled opcode
        # lands here.)
        body_unmodelled = _unmodelled_in_body(loop_mnemonics)
        if body_unmodelled:
            suspicious.append(ln)
            print("    FINDING: unmodelled instruction in the loop "
                  "body %s -- the checker cannot establish what it "
                  "writes" % (body_unmodelled,))
            continue
        # An unmodelled call in the loop body can overwrite the
        # counter or the bound (a call clobbers caller-saved
        # registers and the flags), so the loop is not a verified
        # fixed-trip loop however clean its stride looks.
        body_calls = _calls_in_body(loop_mnemonics)
        if body_calls:
            suspicious.append(ln)
            print("    FINDING: unmodelled call in the loop body %s "
                  "-- the counter or bound may be overwritten by "
                  "the callee" % (body_calls,))
            continue
        # Conditional jump on flags: find the compare/test feeding it.
        cmp_line = None
        for prev in reversed(body[:bidx]):
            mnem = _insn_mnemonic(prev)
            if mnem is None:
                continue
            op2, _ = _split_operands(mnem)
            # Match compare/test exactly (see _writes_reg): a bare
            # startswith("cmp") would take cmps* or cmpxchg as the
            # flag-setting instruction, which compares different
            # operands than the analysis assumes.
            if op2 in ("cmp", "cmpb", "cmpw", "cmpl", "cmpq",
                       "test", "testb", "testw", "testl", "testq"):
                cmp_line = prev
                break
            # A conditional branch's flags come from the nearest
            # flag-setting instruction; stop at an instruction
            # that could itself set flags.
            if op2 not in ("mov", "lea", "nop", "endbr64", "push",
                           "pop", "xchg", "nopw", "nopl"):
                break
        if cmp_line is None:
            suspicious.append(ln)
            print("    FINDING: branch at %x (BACKWARD): no "
                  "compare/test found feeding it -- inspect"
                  % addr)
            continue
        cmp_mnem = _insn_mnemonic(cmp_line)
        _, cmp_ops = _split_operands(cmp_mnem)
        print("    branch at %x targets %x (BACKWARD); condition: %s"
              % (addr, target, cmp_mnem))
        if len(cmp_ops) != 2 or any(_is_memory_operand(o)
                                    for o in cmp_ops):
            suspicious.append(ln)
            print("    FINDING: condition reads a memory operand "
                  "(could be message-dependent): %s" % cmp_mnem)
            continue
        if _is_register(cmp_ops[0]) and _is_register(cmp_ops[1]) and \
                _norm_reg(cmp_ops[0]) == _norm_reg(cmp_ops[1]):
            suspicious.append(ln)
            print("    FINDING: condition compares a register with "
                  "itself: %s" % cmp_mnem)
            continue
        regs = []
        for o in cmp_ops:
            if _is_register(o) and _norm_reg(o) not in regs:
                regs.append(_norm_reg(o))
        # Identify the counter: the compared register advanced
        # ONLY by constant strides in the body. (The other
        # operand is selected by its original position, not by
        # the filtered register list's index -- cmp $0x20,%eax
        # used to treat %eax itself as the bound.)
        counters = {}
        for r in regs:
            stride, is_counter = _counter_analysis(loop_mnemonics, r)
            if is_counter:
                counters[r] = stride
        if len(counters) != 1:
            suspicious.append(ln)
            print("    FINDING: %d compared registers are verified "
                  "constant-stride counters (need exactly one): %s"
                  % (len(counters), cmp_mnem))
            continue
        counter = next(iter(counters))
        stride = counters[counter]
        bound_ops = [o for o in cmp_ops
                     if not (_is_register(o) and
                             _norm_reg(o) == counter)]
        if len(bound_ops) != 1:
            suspicious.append(ln)
            print("    FINDING: cannot isolate the loop bound: %s"
                  % cmp_mnem)
            continue
        bound_op = bound_ops[0]
        if _is_immediate(bound_op):
            bound_val = ("const", _parse_imm(bound_op))
            bound_desc = "immediate %s" % bound_op
        elif _is_register(bound_op):
            if _reg_written_in_body(loop_mnemonics, bound_op):
                suspicious.append(ln)
                print("    FINDING: bound register %s is written "
                      "inside the loop body: %s" % (bound_op, cmp_mnem))
                continue
            bound_val = _reg_value_before(func_mnemonics, loop_start,
                                         bound_op)
            bound_desc = "%s = %s" % (bound_op, _sym_str(bound_val))
        else:
            suspicious.append(ln)
            print("    FINDING: bound is neither an immediate nor a "
                  "register: %s" % cmp_mnem)
            continue
        counter_val = _reg_value_before(func_mnemonics, loop_start,
                                        counter)
        diff = _sym_diff(bound_val, counter_val)
        if bound_val[0] == "unknown" or counter_val[0] == "unknown" or \
                diff is None or diff == 0:
            suspicious.append(ln)
            print("    FINDING: bound minus counter start is not an "
                  "established constant (bound %s; counter starts "
                  "at %s): %s"
                  % (bound_desc, _sym_str(counter_val), cmp_mnem))
            continue
        if (diff > 0) != (stride > 0):
            suspicious.append(ln)
            print("    FINDING: counter moves away from the bound "
                  "(stride %s, bound - start %+d): %s"
                  % (_stride_str(stride), diff, cmp_mnem))
            continue
        if _reg_loaded_from_memory(loop_mnemonics, counter) or \
                (_is_register(bound_op) and
                 _reg_loaded_from_memory(loop_mnemonics, bound_op)):
            suspicious.append(ln)
            print("    FINDING: a compared register is loaded from "
                  "memory inside the loop body: %s" % cmp_mnem)
            continue
        if op in ("je", "jne", "jz", "jnz"):
            if diff % stride != 0:
                suspicious.append(ln)
                print("    FINDING: equality branch with bound - "
                      "start %+d not divisible by stride %s: %s"
                      % (diff, _stride_str(stride), cmp_mnem))
                continue
            trips = diff // stride
            print("    VERIFIED fixed-trip loop: %%%s advances by %s "
                  "per iteration (no other write to it in the body); "
                  "bound %s; counter starts at %s; bound - start = "
                  "%+d (constant); %d trips"
                  % (counter, _stride_str(stride), bound_desc,
                     _sym_str(counter_val), diff, trips))
        else:
            print("    VERIFIED fixed-trip loop: %%%s advances by %s "
                  "per iteration (no other write to it in the body); "
                  "bound %s; counter starts at %s; bound - start = "
                  "%+d (constant), so the trip count is fixed"
                  % (counter, _stride_str(stride), bound_desc,
                     _sym_str(counter_val), diff))
    if suspicious:
        print("  FINDING: %d suspicious conditional branches in %s @ 0x%x"
              % (len(suspicious), name, faddr))
        return False
    print("  OK: no secret-dependent branch in %s @ 0x%x (every "
          "conditional branch verified as a fixed-trip loop bound)"
          % (name, faddr))
    return True


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--liboqs-n", type=int, default=10000)
    ap.add_argument("--python-n", type=int, default=100)
    ap.add_argument("--check-binary", default=None)
    ap.add_argument("--no-interleave", action="store_true",
                    help="non-interleaved liboqs timing only; method "
                         "demonstration, not gated on its interval")
    ap.add_argument("--require-liboqs", action="store_true",
                    help="fail if the liboqs backend is unavailable or "
                         "fails during measurement (CI uses this: the "
                         "liboqs backend is installed there, so a skip "
                         "would hide a real failure)")
    args = ap.parse_args(argv)
    print("Accept-path vs reject-path decapsulation timing")
    print("host: %s" % platform.node())
    print("cpu: %s" % cpu_model())
    print("python: %s" % sys.version.split()[0])
    print("gcc: %s" % gcc_version())
    print("timing: time.perf_counter_ns around one decapsulation; "
          "accept = valid ct, reject = ct[0] low bit flipped")
    ok = True
    if args.no_interleave:
        # Method demonstration only: the interval is the finding (phase
        # ordering can manufacture a spurious difference); it does not
        # gate the exit status -- unless the backend fails while
        # measuring, which is a real failure.
        try:
            import oqs  # noqa: F401
        except (ImportError, OSError) as e:
            if args.require_liboqs:
                print("liboqs unavailable and --require-liboqs set: "
                      "FAIL (%s)" % e)
                return 1
            print("liboqs timing skipped (optional dependency "
                  "unavailable): %s" % e)
        else:
            try:
                time_liboqs(args.liboqs_n, interleave=False)
            except Exception as e:  # noqa: BLE001
                print("liboqs timing FAILED during measurement: %s" % e)
                return 1
        print("RESULT: PASS (non-interleaved demonstration run; compare "
              "its intervals with the interleaved run -- any difference "
              "here is a phase-order artefact, not an implementation "
              "finding)")
        return 0
    # An unavailable liboqs is a skip (optional dependency); an
    # installed backend failing during measurement is a FAIL. The two
    # were previously conflated: any exception printed "skipped" and
    # the run still reported PASS.
    try:
        import oqs  # noqa: F401
    except (ImportError, OSError) as e:
        if args.require_liboqs:
            print("liboqs unavailable and --require-liboqs set: "
                  "FAIL (%s)" % e)
            ok = False
        else:
            print("liboqs timing skipped (optional dependency "
                  "unavailable): %s" % e)
    else:
        try:
            ok = time_liboqs(args.liboqs_n) and ok
        except Exception as e:  # noqa: BLE001
            print("liboqs timing FAILED during measurement: %s" % e)
            ok = False
    ok = time_python(args.python_n) and ok
    if args.check_binary:
        ok = check_binary(args.check_binary) and ok
    print("RESULT: %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
