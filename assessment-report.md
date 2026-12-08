# ML-KEM Implicit-Rejection Assessment Delta

## Decapsulation failure modes, input validation, timing, and key-mismatch analysis, with runnable scripts

This is a design assessment with runnable analysis of ML-KEM implicit
rejection — the mechanism by which a failed decapsulation returns a
pseudorandom key instead of an error. It is a delta on an earlier test
pack (see §3): it proves the things that pack left open, and it does
not re-prove the things that pack already established.

**How to read the labels.** Every substantive claim carries one label,
following the three-type rule: [FAKTA] is verified against a primary
source cited in place; [ESTIMASI] is a reported or modelled number,
never a measured fact; [ANALISIS] is interpretation. Claims that could
not be verified are not asserted anywhere in this report; they are
listed in §10.

**Headline results** (all measured in this build, 8 Dec 2026; every
number traces to a script and its unedited log in `scripts/outputs/`):

| Check | Result |
|---|---|
| Byte-exact KAT verification, accept + reject paths (a) | 9,720 checks, 0 failed |
| ACVP VAL decapsulation cases that are reject cases | 15 of 30 (expected k == J(z‖c)) |
| Tail-mutation sweep, every byte position (b) | 3,424 / 3,424 positions rejected; 0 accepted |
| WolfSSL-class detector control (b) | AVX2-style truncated comparator accepts 24/32 tail mutations; NEON-style half comparator accepts 333–571 |
| §7.2/§7.3 input-check battery (c) | 0 invalid keys accepted by clean-room, PyCryptodome 4.3.0, and liboqs 0.16.0, across 128/132/136 invalid eks per set |
| Accept-vs-reject timing (d) | No measurable difference on liboqs (medians near-identical, +0/−1/−20 ns; 95% CIs include zero) or the Python harness |
| Binary check, poly_frommsg (d) | 1 conditional branch, a fixed-trip loop branch only; per-bit selection is branchless |
| Key-mismatch probe, CPA setting (e) | 256/256 secret coefficients recovered, 625 oracle queries total (624 recovery + 1 baseline), 2.438 recovery queries/coefficient vs Huffman bound 2.375 |
| Key-mismatch probe, CCA setting (e) | Oracle blind: 5/5 probes yield distinct J(z‖c) outputs |
| Key-mismatch probe, ephemeral keys (e) | Chance-level agreement, 6/32 (expected 7.5) |
| Caller-misuse transcripts (f) | 3 scenarios run; deterministic rejection confirmed (5 identical outputs) |
| Missing-FO-check detector (g) | 30/30 adversarial ciphertexts detected; round-trip tests pass on both correct and neutered implementations |

## 1. The mechanism (FIPS 203)

[FAKTA] ML-KEM is specified in NIST FIPS 203, *Module-Lattice-Based
Key-Encapsulation Mechanism Standard*, DOI 10.6028/NIST.FIPS.203,
published 13 Aug 2024. The standard's auxiliary functions (FIPS 203
§4.1, eq. 4.3–4.5) are: PRF_η(s,b) := SHAKE256(s‖b, 8·64·η);
H(s) := SHA3-256(s); J(s) := SHAKE256(s, 8·32); G(c) := SHA3-512(c);
XOF is SHAKE128. Parameters (§8, Table 2): n = 256, q = 3329 for all
sets; k = 2/3/4, (η1,η2) = (3,2)/(2,2)/(2,2), (du,dv) = (10,4)/(10,4)/
(11,5) for ML-KEM-512/768/1024. Sizes (§8, Table 3): ek 800/1184/1568
bytes, dk 1632/2400/3168 bytes, ct 768/1088/1568 bytes, K 32 bytes.
NIST recommends ML-KEM-768 as the default parameter set.

[FAKTA] Key generation (§6.1, Algorithm 16, ML-KEM.KeyGen_internal(d,
z)) produces dk = dkPKE ‖ ek ‖ H(ek) ‖ z, where z is a random 32-byte
value used in the implicit-rejection mechanism. Encapsulation (§6.2,
Algorithm 17) computes (K, r) ← G(m‖H(ek)) and c ← K-PKE.Encrypt(ek,
m, r). Decapsulation (§6.3, Algorithm 18, ML-KEM.Decaps_internal(dk,
c)) runs exactly these steps:

1. Parse dk into dkPKE, ekPKE, h, z.
2. m′ ← K-PKE.Decrypt(dkPKE, c).
3. (K′, r′) ← G(m′‖h).
4. K̄ ← J(z‖c).
5. c′ ← K-PKE.Encrypt(ekPKE, m′, r′).
6. If c ≠ c′ then K′ ← K̄. Return K′.

Decapsulation "does not use any randomness", so rejection is
deterministic for a given (dk, c). [FAKTA] The "implicit reject" flag
computed in step 9 (by comparing c and c′) "is a secret piece of
intermediate data", "shall be destroyed prior to
ML-KEM.Decaps_internal terminating", and "returning the value of the
flag as an output in any form is not permitted" (§6.3 text and §3.3).

[FAKTA] Decapsulation never explicitly fails; genuine failure rates
are 2^-138.8 (ML-KEM-512), 2^-164.8 (ML-KEM-768), 2^-174.8
(ML-KEM-1024) (§3.2, Table 1). [FAKTA] "While conforming
implementations must adhere to all of these requirements, adherence
does not guarantee that the result will be secure" (§3.3); K-PKE
"shall not be used as a stand-alone cryptographic scheme"; the
internal functions' interfaces "should not be made available to
applications other than for testing purposes"; and a combined KEM
including ML-KEM "might not meet IND-CCA2 security" (§3.3).

[FAKTA] Input checks (§7.2, §7.3). Encapsulation requires an ek type
check (length 384k+32) and a modulus check,
test ← ByteEncode12(ByteDecode12(ek[0:384k])); fail if test ≠
ek[0:384k]. "ML-KEM.Encaps shall not be run with an encapsulation key
that has not been checked as above" — but checking "need not be
performed by the encapsulating party, nor with every execution".
Decapsulation requires (1) a ciphertext type check (length
32(du·k+dv)), (2) a dk type check (length 768k+96), and (3) a hash
check, test ← H(dk[384k:768k+32]); fail if test ≠
dk[768k+32:768k+64]. "ML-KEM.Decaps shall not be run with a
decapsulation key or a ciphertext unless both have been checked" — but
the dk check need not be performed by the decapsulating party nor with
every execution. **"Ciphertext checking shall be performed with every
execution of ML-KEM.Decaps."**

[FAKTA] FIPS 203 errata (NIST CSRC FIPS 203 page, Planning Note
17 Nov 2025; errata spreadsheet, read in full 8 Dec 2026): the
spreadsheet contains exactly two items, and neither touches
decapsulation. (1) Appendix A: Algorithms 9 and 10 use zeta values
for i = 1, …, 127, but Appendix A also includes the value 1 (i = 0);
proposed correction adds a clarifying sentence. (2) Section 5.3:
Algorithm 15, line 7, comment reads "decode plaintext m from
polynomial v" but v is not used; proposed correction changes the
comment to "decode plaintext m from polynomial w". The spreadsheet's
own header states: "Potential corrections DO NOT introduce new
technical requirements" and "Potential corrections ARE NOT official
changes". [ANALISIS] The errata is a non-event for decapsulation
security: both items are editorial. The Planning Note sounds alarming;
the spreadsheet is not.

## 2. Implicit vs explicit rejection

[FAKTA] Hövelmanns & Kudinov, "Treating Dishonest Ciphertexts in
Post-quantum KEMs – Explicit vs. Implicit Rejection in the FO
Transform", IACR ePrint 2025/062 (14 Jan 2025), PQCrypto 2025, LNCS
15578, DOI 10.1007/978-3-031-86602-9_12 — abstract verified; full text
not obtained (see §10). From the abstract: "During the NIST
post-quantum standardization process, designers chose implicit
rejection, likely due to the availability of security proofs against
quantum attackers. On the other hand, implicit rejection introduces
complexity and can easily deteriorate into explicit rejection in
practice." It was proven (BHH+19) that implicit rejection is not less
secure than explicit rejection; the other direction was less clear.
The paper's result: "in the classical random oracle model, we show
that explicit rejection is not less secure than implicit rejection, up
to a rare edge case", lifted to the quantum world via the extractable
QROM (eQROM).

| Dimension | Implicit rejection (FIPS 203) | Explicit rejection |
|---|---|---|
| Failure signal | None: a pseudorandom key K̄ = J(z‖c) is returned (§6.3) | An error / ⊥ is returned |
| Security proof basis | Quantum-resistant proofs (the reason NIST chose it) | Now proven not less secure than implicit rejection, up to a rare edge case (ePrint 2025/062) |
| Oracle surface | No oracle at the KEM layer — provided the flag is never exposed | The error itself is the oracle; callers must handle it without leaking it further |
| Caller obligations | Must not log, time, retry, or otherwise expose the accept/reject outcome; must confirm keys at the protocol layer (see §8 and script (f)) | Must not let the error propagate into observable behaviour that an attacker can query |
| Diagnosability | A skipped FO check is invisible to correctness tests (see §5.6 and script (g)) | A skipped check is equally invisible; an explicit error makes a missing check observable only if the check is expected to fire |
| Failure mode when mishandled | Deteriorates into explicit rejection in practice (any exposed outcome bit) | Stays explicit; the risk is the error channel becoming an oracle |

[ANALISIS] Treat the choice as an engineering decision, not a settled
security hierarchy. The delta's measurements test whether a deployment
preserves implicit rejection end-to-end: the timing measurement (§4.4),
the misuse transcripts (§4.6), and the FO detector (§4.7) are the
checks that the rejection stays implicit past the KEM boundary.

## 3. What the earlier pack proved (cited, not redone)

[FAKTA] The earlier pack, "Measure ML-KEM Implicit Rejection Across
Five Implementations" (4 Dec 2026; repo
https://github.com/araupooo/pftl-mlkem-implicit-rejection-pack),
measured 102 PASS verdicts and 0 failures across five implementations
(abstract FIPS 203 model, PyCryptodome 4.3.0, liboqs 0.16.0,
mlkem-native commit 27601903, Kyber reference commit 3edd5af), with 18
N/A (T5–T7 inexpressible at the C fixed-size-array API level), on a
T1–T8 matrix per parameter set (Ubuntu 24.04, Python 3.12.3, gcc
13.3.0). Its findings reused here: F-1, no implementation deviated
from Algorithm 18 implicit rejection on any executed case; F-2, C APIs
enforce length by type and Python bindings at runtime (ValueError),
while FFI/raw-pointer callers can bypass the type-level protection;
F-7, the Kyber reference is pre-standard round-3 and its byte outputs
differ from FIPS 203 ML-KEM. The pack explicitly did not do byte-level
KAT cross-comparison, timing measurement, implementation modification,
or transcript-manipulation edge cases — those are this delta's floor.

[FAKTA] The earlier pack's own counts are 102 PASS / 18 N/A
(comparison.md, findings.md, index.md, outputs/, walkthrough.log in
the earlier pack's repo). The figures "KAT 240/240, rejection 9/9,
scan 8/8" appear nowhere in those files. This build counted the ACVP
corpus itself: 240 unique test cases (75 keyGen + 165 encapDecap; see
§4.1). The number 240 is real as a corpus size and is used correctly
in §4.1; it is not a pass count for the earlier pack.

[FAKTA] This build independently verified the earlier pack's Pages URL
live on 8 Dec 2026: https://araupooo.github.io/
pftl-mlkem-implicit-rejection-pack/ returns HTTP 200 (6,633 bytes,
SHA-256 6b34de39e97af37b898054e0a4c058fcdccffea8a7cc9eddfdaad7a72251ee50,
title "PFTL ML-KEM Implicit-Rejection Evidence Pack"). This delta
ships full unedited logs in-repo (scripts/outputs/) rather than
summarised log detail, and its own results page (index.html) is
published by the CI workflow.

## 4. Measurements

All measurements were made with the clean-room harness in
`scripts/mlkem.py` (stdlib only, written directly from FIPS 203
Algorithms 5–18) unless stated otherwise. The harness was verified
byte-exact against PyCryptodome 4.3.0 on all three parameter sets
(ek/dk identical for the same seeds; cross-encapsulation both
directions returns the same shared secret) before any measurement was
trusted. One real bug was found and fixed during that cross-check: the
first version of SampleNTT called `hashlib.shake_128().digest(3)`
repeatedly, which returns the same first 3 bytes on every call; the
fix squeezes the whole stream in one `digest()` call and slices it.
The bug is recorded here because it is exactly the class of silent
error this assessment is about: the harness still round-tripped
correctly with the bug, and only the independent implementation caught
it.

### 4.1 Script (a): byte-exact KAT verification, accept and reject paths

Corpora (vectors in `vectors/`, hashes in `vectors/SHA256SUMS.txt`):
NIST ACVP ML-KEM FIPS203 (usnistgov/ACVP-Server, vsId 42) and NIST KAT
`.rsp` vectors (post-quantum-cryptography/KAT, MLKEM/), plus
Wycheproof keygen-seed vectors (c2sp/wycheproof).

[FAKTA] The ACVP corpus as downloaded counts **240 unique test
cases**, not 180: 75 keyGen (25 per parameter set) + 165 encapDecap
(75 AFT encapsulation + 30 VAL decapsulation + 30 encapKeyCheck + 30
decapKeyCheck). The "180" figure (75 + 75 + 30) omits the 60
key-check tests; it is wrong and is not used in this report. Full
counts per file are in `sources/vectors/VECTORS.md` of the build
workspace and in the script (a) log header.

Results (`scripts/outputs/a_kat_verify.log`, 2m11s, exit 0):
**9,720 checks, 0 failed.** ACVP keyGen 75/75 byte-exact (ek, dk);
ACVP AFT encapsulation 75/75 (K, c); ACVP VAL decapsulation 30/30
(K); ACVP key checks 60/60 (the harness's §7.2/§7.3 check functions
agree with every expected `testPassed`); reject path on fresh valid
ciphertexts 150/150 (both ends flipped, K′ == J(z‖c) exactly, K′ ≠
K_valid); Wycheproof keygen-seed 300/300 (ek, dk from the 64-byte
seed); KAT `.rsp` 3,000 entries × (keygen + encaps + decaps) = 9,000
checks, all byte-exact, plus 30 reject-path samples.

[FAKTA] 15 of the 30 ACVP VAL decapsulation cases are themselves
reject cases: their expected k equals J(z‖c) exactly (5 per parameter
set). The vectors therefore test implicit rejection directly, not just
the accept path. A test-design lesson, learned the hard way in this
build: flipping the last byte of an already-modified VAL ciphertext
can restore the valid ciphertext, so reject-path assertions must use
fresh valid ciphertexts (as script (a) now does), never the VAL
vectors themselves.

### 4.2 Script (b): tail-mutation sweep, every byte position

For each parameter set, a fresh keypair is generated from fixed seeds,
one message is encapsulated, and the low bit of every byte position of
the ciphertext is flipped in turn (768 / 1088 / 1568 positions).
Results (`scripts/outputs/b_tail_mutation_sweep.log`, exit 0):
**ML-KEM-512: 768/768 rejected; ML-KEM-768: 1088/1088 rejected;
ML-KEM-1024: 1568/1568 rejected; 0 accepted, 0 wrong** (a "wrong"
position would be K′ neither J(z‖c) nor K_valid).

Detector controls (neutered comparators implemented in the script as
test controls): the AVX2-style comparator (first 1536 bytes of an
ML-KEM-1024 ciphertext, the CVE-2026-10097 shape) accepts **24 of 32**
tail mutations (bytes 1536–1567); the NEON-style half comparator
accepts 333 (ML-KEM-512), 461 (ML-KEM-768), and 571 (ML-KEM-1024)
mutations in its unchecked tail. The correct full-length comparator
accepts none there. The sweep therefore detects the defect class of
§5.1, with the control proving the detector works rather than merely
asserting it.

### 4.3 Script (c): §7.2/§7.3 input-check battery

Wycheproof invalid-input vectors, run against three implementations
(clean-room checks; PyCryptodome 4.3.0; liboqs 0.16.0 via
liboqs-python). Results (`scripts/outputs/c_input_check_battery.log`,
exit 0):

| Per parameter set | 512 | 768 | 1024 |
|---|---|---|---|
| Invalid encapsulation keys in corpus | 128 | 132 | 136 |
| Accepted by clean-room §7.2 check | 0 | 0 | 0 |
| Accepted by PyCryptodome 4.3.0 | 0 | 0 | 0 |
| Accepted by liboqs 0.16.0 | 0 | 0 | 0 |
| Valid encapsulation keys | 133 | 133 | 133 |
| False rejections by clean-room check | 0 | 0 | 0 |
| Invalid dk/ct (semi-expanded decaps) | 6 | 6 | 6 |
| Accepted by clean-room §7.3 check | 0 | 0 | 0 |
| Valid decapsulations, correct K | 3 | 3 | 3 |
| Malleable ciphertexts, rejection fired (exact J(z‖c)) | 7 | 8 | 9 |

[FAKTA] The liboqs column is measured through the real API: the
battery calls `KeyEncapsulation.encap_secret(ek)`, which returns
(ct, ss) on accept and raises on reject, and it gates on a valid-key
control — liboqs accepted all 133 valid eks per parameter set, so a
"0 invalid accepted" result cannot be a broken wrapper rejecting
everything. (An earlier version of this battery called a nonexistent
`.encaps` method, so every call raised AttributeError and its liboqs
column was vacuous; the numbers above are re-measured with the
corrected wrapper and the passing control.)

[FAKTA] The Wycheproof invalid-ek counts (128/132/136) differ from
the RUSTSEC-2026-0585 counts (108/112/116) because they are different
corpora: RUSTSEC's numbers are the pqcrypto-mlkem acceptance counts
over its vector set (§5.3), while these are the Wycheproof encaps-test
invalid counts. Do not compare them as if they were the same
measurement. [FAKTA] Two details of the Wycheproof files that this
build established by reading them: the MalleableCiphertext tests'
`K` field is the rejection value J(z‖c) itself (verified: file K ==
J(z‖c) for tc194 in all three sets), and the semi-expanded decaps
files contain 3 valid + 6 invalid cases per set. A first version of
this battery inverted the malleable check (treating K == file K as
"not rejected"); the correction above is why the check is written
against J(z‖c) directly.

### 4.4 Script (d): accept-vs-reject timing

Host: AMD EPYC 9D64, Python 3.12.3, gcc 13.3.0. Accept = valid ct;
reject = ct[0] low bit flipped. Accept and reject runs are
interleaved in seeded random order (random.Random(0xC0FFEE)) to cancel
drift. Results (`scripts/outputs/d_timing.log`, exit 0):

liboqs 0.16.0 (C, N=10,000 per path per set):

| Set | Accept mean | Reject mean | Median diff | 95% CI of mean diff | 95% CI half-width |
|---|---|---|---|---|---|
| 512 | 23,032 ns | 23,620 ns | +546 ns | [−3,993, +2,817] ns | 3,405 ns |
| 768 | 29,987 ns | 34,236 ns | +20 ns | [−11,273, +2,774] ns | 7,023 ns |
| 1024 | 36,560 ns | 37,259 ns | +0 ns | [−1,781, +383] ns | 1,082 ns |

Clean-room Python harness (N=100 per path per set; ~14.9/21.5/30.5 ms
per decapsulation): all three 95% CIs include zero (95% CI half-widths
610/576/1,307 µs). **No measurable difference on either backend.** The
finding is the measured uncertainty, not a zero: on the C backend the
95% CI half-widths are 3,405/7,023/1,082 ns. The run detected no
statistically significant difference, which is not a proof of
equivalence or of constant-timeness. The means are inflated by rare
multi-millisecond outliers (C-backend maxima 1.9–30.0 ms); the
medians are the stable comparison (~16.7/22.7/30.0 µs accept) and the
median differences are +546/+20/+0 ns.

Failed first run, disclosed (not hidden): in an earlier revision's
neutral-copy re-run, the first individual (d) run FAILED on one row
— liboqs ML-KEM-1024 measured −411 ns, 95% CI [−772, −51] ns —
while the other five rows showed no measurable difference and the
binary check verified; the full-suite run minutes earlier had passed
all six rows. The measurement was repeated once at the time: the
repeat passed all six rows and was the shipped log of that revision.
The nominal family-wise figure for six 95%
intervals is 1 − 0.95^6 = 26.49% — NOMINAL, not a measured
false-failure rate: the nominal figure assumes the six intervals are
independent, which they are not — the six rows share one host and
one load across two backends (liboqs C and the clean-room Python
harness), so dependence between rows, outliers, and calibration
affect the actual rate, and chance is a possible explanation for the
failed row, not an established one. The gate was NOT changed after observing the result
— disclosure only, no moving the goalposts: the gate still fails a
run on any single 95% CI excluding zero across six rows.

Second failed run, also disclosed (not hidden): in the previous
revision's
neutral-copy re-run, the first combined run (`run_all.sh`) FAILED on
one row — the Python-backend ML-KEM-1024 row measured a mean
difference of −1,808,233 ns, 95% CI [−3,187,091, −429,374] ns —
while the individual `d_timing.py` run had passed all six rows on its
first attempt, and its log was the shipped
`scripts/outputs/d_timing.log` of that revision. The combined run was repeated once:
the repeat passed 9/9 and was the shipped
`scripts/outputs/run_all.log` of that revision. The gate was NOT changed after
observing either failure — disclosure only, no moving the goalposts.

Third failed run, also disclosed (not hidden): in this revision's
neutral-copy re-run, the first individual (d) run FAILED on one row
— the Python-backend ML-KEM-768 row measured a mean difference of
+1,200,807 ns, 95% CI [+51,209, +2,350,406] ns — while the other
five rows showed no measurable difference and the binary check
verified; the combined run passed 9/9 on its first attempt. The
measurement was repeated once: the repeat passed all six rows and is
the shipped `scripts/outputs/d_timing.log`, whose values the table
above reports. The gate was NOT changed after observing the result
— disclosure only, no moving the goalposts.

Method note (measured, not assumed): a non-interleaved run (all
accepts, then all rejects; `scripts/outputs/
d_timing_noninterleaved.log`, produced by `d_timing.py
--no-interleave`) showed spurious differences on all three sets:
−1,485 ns for ML-KEM-512 (95% CI [−2,747, −224] ns), +3,386 ns for
ML-KEM-768 (95% CI [+2,268, +4,504] ns), and +9,186 ns for
ML-KEM-1024 (95% CI [+5,579, +12,793] ns) — "measured differences" that
vanished entirely under interleaving. Phase ordering, not the FO check,
produced them. The artefact is load-dependent: across nine
non-interleaved runs from the neutral copy (eight in previous
revisions, one in this revision), eight showed a spurious difference and
one showed none — which is exactly why the comparison
must interleave. Any accept-vs-reject timing claim that does not
interleave is suspect.

Binary check (same log): `poly_frommsg` in the mlkem-native
ML-KEM-1024 binary built from pinned commit 27601903 (gcc 13.3.0,
`-O2`, rebuilt from the release tarball at that commit per
`fresh-clone-repro.md` §4; the driver is `scripts/binary-check/
run_mlkem_native.c`) was disassembled with objdump. It contains
**one** conditional branch, a backward `jne` at 0x6e06 targeting
0x6d58. The checker verifies the branch condition rather than
trusting its direction, and enumerates every conditional branch
(including jrcxz / jcxz and the loop family, which earlier versions
missed): the compare feeding the branch is the output pointer
against the end pointer; the pointer advances by a constant 0x10
per iteration and is written in the loop body by no other
instruction; the end pointer's pre-loop definition is the incoming
pointer plus the constant offset 0x200, and the counter starts at
that same incoming pointer, so bound minus counter start is the
constant 0x200 — a verified fixed-trip loop branch (the loop runs
MLKEM_N/8 = 32 times). Neither compared register is loaded from
memory inside the loop body. The checker fails closed: anything it
cannot model exactly (a bound loaded from memory before the loop, a
message-dependent jrcxz, a counter overwritten in the body, a
condition reading a memory operand, a partial-register write treated
as a full-register constant, an unmodelled call in the loop body, a
notrack-prefixed indirect call overwriting the counter, a
rep-prefixed string operation clobbering the counter, a
rep-prefixed string comparison clobbering the counter, an instruction
whose prefix-stripped opcode the checker does not model, a duplicate
same-named function hiding an unsafe body, an ambiguous
same-address/same-name pair in a relocatable object, a one-operand imul
resetting the loop counter) is
a FINDING, proved against twenty fixtures in
`scripts/binary-check/fixtures/` (five fixed-trip loops verify,
including one whose body contains a multi-prefix nop and two whose
bodies contain a two/three-operand imul; fifteen
adversarial fixtures are flagged — see `fresh-clone-repro.md` §4).
The checker clears a branch only when the modelled pattern is
verified exactly; it certifies nothing about code it cannot model.
Function bodies are bounded by the symbol table (nm -S), so a local
label inside a function cannot truncate the body the checker
analyses; same-named symbols are matched to their bodies by address
plus name, with a unique address required per extent and a unique
disassembly header per address, so every same-named body is checked
against its own extent — and an ambiguous address/name pair (two
extents sharing one address, or two headers matching one address,
as in a relocatable object with same-named functions in separate
sections at address 0) is a FINDING, not a silent reuse of the
first header. The checker gaps fixed across revisions
(partial-register writes and in-loop calls in an earlier revision;
prefixed in-loop calls, prefixed string operations, unmodelled
instructions, and local-label body truncation in the previous
revision; duplicate same-named symbols and the one-operand imul
write model in this revision; ambiguous same-address duplicates
in this revision)
were defects in the checker, not findings
about the pinned ML-KEM binary: no secret-dependent branch was found
in the binary, and its single branch still verifies under the fixed
checker. The per-bit selection is branchless
arithmetic (`and` + `movzbl` + `neg` + `sar $0x10` +
`and $0x681`, where 0x681 = 1665 = (q+1)/2). The check is not part of
`run_all.sh` or CI: it needs the pinned-commit binary, which is
built by the reader (see `fresh-clone-repro.md` §4). [FAKTA] The
value barrier in mlkem-native's `mlk_poly_frommsg`
(`mlkem/src/compress.c`, lines 697–728 at commit 27601903; `mask =
mlk_value_barrier_u8(1u<<j)` at line 721,
`mlk_ct_sel_int16(MLKEM_Q_HALF, 0, msg[i] & mask)` at line 722) does
what it was designed to do in this build: GCC 13.3.0 `-O2` emitted no
secret-dependent branch. The check inspects the artefact, not the
source, which is the whole lesson of §5.5.

### 4.5 Script (e): lab key-mismatch / chosen-ciphertext probe

Lab only: the clean-room harness's own static key, ML-KEM-512.
Results (`scripts/outputs/e_kma_probe.log`, exit 0):

Part 1 (CPA setting — oracle is K-PKE decryption + G, no FO check):
**256/256 coefficients of s[0] recovered, 0 wrong, 625 oracle queries
total (624 recovery + 1 baseline), 2.438 recovery queries/coefficient,
1.045 queries/bit.** The centred binomial
distribution (η1 = 3) over {−3,…,3} has entropy 2.3334 bits and a
Huffman expected length of 2.3750 queries/coefficient, computed
exactly from the distribution in the script. The measured 2.438 is
within 2.7% of the Huffman bound — the greedy information-gain
search is essentially optimal, confirming the paper's
Huffman-bound claim in the lab (abstract-level claim; full query
tables not read, see §10).

Part 2 (CCA setting — full decapsulation with the FO check): a
separate sampled control — a fixed grid of 5 coefficient indices × 5
h′ values, each decapsulated with the FO check on — yields **5/5
probes with 5 distinct outputs**, all J(z‖c); the equality comparison
that powers Part 1 reveals nothing. Part 2 does not replay Part 1's
625-query transcript; it samples the CCA behaviour on a small fixed
grid.

Part 3 (ephemeral keys — a fresh keypair per query): recovered values
agreed with the baseline key's true coefficients on **6/32**
coefficients, against a chance expectation of 7.5: the all-different
recovery path always converges to the guess −1, and −1 has probability
15/64 under the centred binomial distribution (η1 = 3, C(6,2)/64), so
the expected agreement is 32 × 15/64 = 7.5 (SD 2.4; the script's PASS
bound is 12). No coefficient is actually recovered: the oracle
answers refer to a different secret on every query.

### 4.6 Script (f): caller-misuse transcripts

Three runnable transcripts (`scripts/outputs/f_caller_misuse.log`):
(1) No key confirmation — a swapped ciphertext gives Alice and Bob
different keys (K_alice ≠ K_bob); without confirmation both sides
proceed and the mismatch surfaces only when application data fails to
authenticate, or never; with a transcript MAC under the derived key,
confirmation fails before any application data flows. (2) Logging
decapsulation outcomes — a service that logs ACCEPT/REJECT per
decapsulation hands an attacker one ciphertext-validity bit per
query — whether the crafted ciphertext is a valid encryption of its
decrypted message. That is the whole of what this transcript shows;
it makes no claim about what further attacks this bit could or could
not power. (3) Retrying a rejected
ciphertext — five decapsulations of one rejected ciphertext return
byte-identical K̄ every time; retry never yields the valid key; the
correct recovery is a fresh encapsulation.

### 4.7 Script (g): missing-FO-check detector

Adversarial ciphertexts that decrypt to a chosen message but fail
re-encryption (K-PKE-encrypt m with randomness r ≠ G-derived r).
Results (`scripts/outputs/g_fo_detector.log`, exit 0): **30/30
adversarial ciphertexts (10 per parameter set) rejected with exact
K̄ by the correct implementation, and 30/30 returned the true shared
secret K by the deliberately neutered implementation — detected every
time.** The round-trip control passes on both implementations: honest
encapsulation followed by decapsulation returns the right key whether
or not the FO check exists. That is the Verifiable Decapsulation
point (§5.6): the skipped check is invisible to correctness tests.
Partial-comparison control (ML-KEM-1024, first 1536 bytes only): **23
of 32** tail mutations accepted, against 0 of 32 for the full-length
comparator (script (b) measured 24/32 with the same key seeds but a
different message and ciphertext — same defect class, same
conclusion).

## 5. Failure-mode cases

### 5.1 wolfSSL incomplete FO ciphertext comparison (2026)

[FAKTA] CVE-2026-10097 (High, CVSS 4.0 8.3 per NVD): "wolfSSL's
AVX2-optimized ML-KEM implementation (mlkem_cmp_avx2) compares only
1536 of the 1568 ciphertext bytes during the Fujisaki-Okamoto
re-encryption check in ML-KEM-1024 decapsulation. Ciphertexts that
differ from the expected re-encryption solely in bytes 1536–1567
bypass implicit rejection and are accepted as valid, breaking
IND-CCA2 security." Affected: wolfSSL 5.7.0–5.9.1. Fixed in 5.9.2
(23 Jun 2026), PR 10430. [FAKTA] CVE-2026-6330 (Medium, CVSS 6.5 per
trackers): "The ML-KEM ARM64 NEON ciphertext comparison only
compares half of the input, breaking the Fujisaki-Okamoto transform's
implicit rejection and weakening IND-CCA2 security on that code path."
Cause: an `ins` instruction where `ext` was intended. Fixed in 5.9.2,
PR 10192. The NEON affected-version floor differs between sources
(5.7.4 vs 5.8.4); it is not asserted here (see §10). [FAKTA] Das,
"Incomplete Ciphertext Comparison in ML-KEM: From an IND-CCA2 Break
to Key Recovery", IACR ePrint 2026/1682, 15 Aug 2026: the unchecked
ciphertext bytes encode the compressed tail of the decryption noise,
"an exact linear function of the secret key"; varying the unchecked
bytes and observing decapsulation output lets the attacker measure
the noise one coordinate at a time, build an overdetermined linear
system, and solve for the secret key by ordinary least squares. The
attack requires a static (reused) ML-KEM key and a plaintext-checking
oracle. The paper's exact recovery figures (chosen-ciphertext counts)
are reported differently by different secondary summaries (about 350
vs 400 AVX2 / 600 NEON chosen ciphertexts for ~98% of 2,048
coefficients); the paper PDF itself could not be fetched from this
environment (ePrint returns HTTP 403), so no exact figure from the
paper is asserted here (see §10).

Measured in this build (§4.2, §4.7): the tail-mutation sweep detects
this defect class (24/32 tail mutations accepted by the truncated
comparator, 0/32 by the correct one). Scope limit: static keys only;
ephemeral keys (one use per key) are not exposed, and the attack as
reported is against a decapsulation oracle, not demonstrated
end-to-end through a fielded HPKE or KEMTLS.

### 5.2 KyberSlash (2023–2025)

[FAKTA] "KyberSlash: Exploiting secret-dependent division timings in
Kyber implementations", IACR TCHES 2025, Vol. 2025 No. 2, pp.
209–234 (disclosed Dec 2023): two timing vulnerabilities in several
implementations "including the official reference code" of Kyber,
caused by divisions by q = 3329. KyberSlash1 is division in
`poly_tomsg` (message decoding in decryption); KyberSlash2 is
divisions in `poly_compress` and `polyvec_compress` (compression in
encryption — which is also used for re-encryption in FO
decapsulation, where the ciphertext output is sensitive). "Secret
keys are reliably recovered within minutes for KyberSlash2 and a few
hours for KyberSlash1" on Raspberry Pi 2 (Arm Cortex-A7) and Arm
Cortex-M4. [FAKTA] Mechanism: source code was carefully constant-time
(no secret-dependent branches or memory accesses), but compilers
emitted variable-time division instructions for `/ 3329` on some
targets. The fix replaces `/` and `%` with constant-time Barrett
multiplication and bit-shifts.

Measured in this build (§4.4): the accept-vs-reject timing on liboqs
shows no statistically detected difference on the C backend (95% CI
half-widths 3,405/7,023/1,082 ns — the measured uncertainty, not a minimum
detectable effect), and the compiled
`poly_frommsg` contains no secret-dependent branch. Scope limit: a timing measurement on one host, one compiler,
one backend is not a proof of constant-timeness everywhere; it is
evidence about this build. The lesson stands as a method rule: test
the compiled artefact, not just the source.

### 5.3 RUSTSEC-2026-0585: missing §7.2/§7.3 checks

[FAKTA] RustSec advisory RUSTSEC-2026-0585 (published 20 Nov 2026):
"`pqcrypto-mlkem` wraps PQClean's ML-KEM implementation, which does
not perform the input checks required by FIPS 203: encapsulation does
not perform the encapsulation key modulus check (section 7.2), so
encapsulation keys with coefficients that are not reduced modulo q
are accepted; decapsulation does not perform the decapsulation key
hash check (section 7.3), so a decapsulation key whose stored hash or
embedded encapsulation key has been altered is accepted. With the
Wycheproof ML-KEM vectors, **108 / 112 / 116 invalid encapsulation
keys (ML-KEM-512 / -768 / -1024) and 2 invalid decapsulation keys per
parameter set are accepted.** This does not disclose key material. It
is a FIPS 203 non-conformance, and an affected implementation can
disagree with a conforming one about which keys are valid." Affected:
all versions ≤ 0.1.1, no patched version; "The crate is unmaintained
(see RUSTSEC-2026-0161) and no patched version is expected. Migrating
to a maintained implementation, such as the `ml-kem` crate, is
recommended." [FAKTA] The same RatioLabs pass found liboqs 0.12.0
also "perform[s] neither" check (same 108/112/116 + 2 counts), while
current liboqs (0.16.0, and main as read 8 Dec 2026) passes
everything in their run.

Measured in this build (§4.3): the current liboqs 0.16.0 and
PyCryptodome 4.3.0 accept 0 of the 128/132/136 invalid eks in the
Wycheproof encaps corpus, and the clean-room §7.2/§7.3 checks accept
0 invalid keys of any kind. The historical finding (liboqs 0.12.0,
pqcrypto-mlkem ≤ 0.1.1) is not a finding about current versions. The
code-level mechanism — PQClean's `kem.c` performs no modulus, hash,
or length check; it computes H(ek) at keygen and inside enc/dec for
key derivation but never compares it against the stored value — is
documented in §6. RUSTSEC-2026-0586 is a different advisory (ML-DSA,
not ML-KEM) and is not cited for ML-KEM input checks.

### 5.4 Shao et al.: Huffman-optimal key-mismatch attacks (ESORICS 2026)

[FAKTA] Shao et al., "Closing the Gap: Huffman-Optimal and Stealthy
Key-Mismatch Attacks on ML-KEM", ESORICS 2026, LNCS vol. 16969, pp.
341–362, first online 27 Sep 2026, DOI chapter
10.1007/978-3-032-38695-3_17 (Springer chapter page read 8 Dec 2026;
full chapter text beyond the abstract not obtained — see §10). From
the abstract: "the omission of the ciphertext hash **H(c)** from the
shared-key derivation — a modification intended to streamline
performance and facilitate crypto-agility — unintentionally re-enables
a class of highly efficient key-mismatch attacks (KMAs) via our
proposed baseline-comparison technique. This approach yields the first
practical KMA on CPA-secure ML-KEM that achieves the information-theoretic
**Huffman bound** for query complexity, effectively closing the gap
between theoretical limits and prior practical instantiations. We
further demonstrate that the same principle can be extended to the
CCA-secure setting through a profiling-free plaintext-checking (PC)
oracle, achieving key recovery with trace complexity near the Huffman
bound." [FAKTA] The paper's baseline construction, as read in the
chapter text: for ML-KEM-768 and ML-KEM-512, baseline ciphertext C0
has u = [⌈q/16⌋, 0, …, 0] and c2 = [h0, …, h0] with h0 = 3; compared
ciphertext Ci sets c2[k] = h′. [FAKTA] Detectability analysis (from
the abstract): six metrics spanning distributional, correlation-based,
and learning-based detectors; prior masking-based KMA constructions
"remain detectable under at least one realistic monitoring model";
the authors "design a stealthy composite-ciphertext construction
supported by a computational indistinguishability argument under the
decision-(Module-)LWE assumption" whose "attack traffic evades all
considered detectors and remains practically indistinguishable from
legitimate ML-KEM traffic."

Measured in this build (§4.5): the CPA baseline-comparison probe
recovers 256/256 coefficients at 2.438 queries/coefficient against a
Huffman bound of 2.375 — the query-optimal claim holds in the lab.
The CCA probe shows the FO check blinds the equality comparison
entirely, and the ephemeral-key probe shows fresh keys per query make
recovery chance-level. [ANALISIS] The design cost is precise: in
round-3 Kyber the shared key was derived from (m, c), binding the
ciphertext; in final ML-KEM (FIPS 203 Alg. 17/18) the key derives from
(m, H(ek)) only, so the ciphertext is not bound into K. The
compensating deployment rules are in §8. Scope limit: KMAs need key
reuse. Ephemeral TLS keys are not exposed. The paper's CCA extension
assumes a PC oracle — a channel that reveals whether decryption
equals a chosen message; this build shows FO decapsulation output
alone does not provide it, so a deployment's exposure depends on what
else it leaks (protocol echo, key confirmation on attacker-chosen
valid ciphertexts — which requires honest encryption, see §8 — a
faulty or skipped-FO implementation, or a side channel).

### 5.5 The compiler as a failure source: Clang poly_frommsg (2024)

[FAKTA] Purnal (PQShield), "PQShield plugs timing leaks in Kyber /
ML-KEM" (June 2024); CVE-2024-37880 (published 10 Jun 2024): "The
Kyber reference implementation before 9b8d306, when compiled by LLVM
Clang through 18.x with some common optimization options, has a timing
side channel that allows attackers to recover an ML-KEM 512 secret key
in minutes. This occurs because poly_frommsg in poly.c does not
prevent Clang from emitting a vulnerable secret-dependent branch."
[FAKTA] Mechanism: `poly_frommsg` expands each message bit into a
mask (bit 0 → 0x0000, bit 1 → 0xFFFF) and selects with `mask &
((KYBER_Q+1)/2)` — branchless source. Clang "eagerly: (1) noticed
that the mask is either all-zero or all-one, (2) inferred that the
masked load is therefore either zero or CONSTANT, (3) emitted a
branch, because it is heuristically the fastest on x86." Affected:
Clang 15, 16, 17 and 18 with `-Os, -O1, -O2 -fno-vectorize, -O3
-fno-vectorize`. `poly_frommsg` "is needed in both key encapsulation
and decapsulation" (in decapsulation it is used once; "the whole
decapsulation takes more than 100K cycles"). Patch: commit 9b8d306 —
the conditional move was moved into a separate function in a different
file, "prevent[ing] the compiler from performing the cross-file
optimization that recognized the binary nature of the condition flag."
Demo: Purnal's "clangover" PoC on an Intel Core i7-13700H "takes
between 5–10 minutes to leak the entire ML-KEM 512 secret key using
end-to-end decapsulation timing measurements."

Measured in this build (§4.4): the mlkem-native `poly_frommsg`
compiled with GCC 13.3.0 `-O2` contains no secret-dependent branch —
the value barrier holds for this compiler and these flags. That is a
finding about this artefact, not a general clearance: the defect class
is compiler- and flag-specific, and the check must be re-run for every
compiler, flag set, and target. Mozilla's NSS bug 1900430 notes the
same pattern is generic to "constant time" C code and that the
pq-crystals patch "will [not] work in Firefox unified builds" — value
barriers are the systematic countermeasure.

### 5.6 Verifiable Decapsulation: the skipped check is invisible (2025)

[FAKTA] Glabush, Günther, Hövelmanns, Stebila, "Verifiable
Decapsulation: Recognizing Faulty Implementations of Post-Quantum
KEMs", IACR ePrint 2025/450 (11 Mar 2025); CRYPTO 2025, LNCS 16002,
pp. 543–574, DOI 10.1007/978-3-032-01881-6_17. Full version read in
this build. From the abstract: "decapsulation performs a re-encryption
check that is essential for security, but not for functionality. In
other words, it will go unnoticed if this essential step is omitted or
wrongly implemented, opening the door for key recovery attacks.
Notably, such an implementation flaw was present in **HQC's reference
implementation and was only noticed after 19 months**." [FAKTA] The
construction: "a modified FO transform that binds re-encryption to
functionality, ensuring that a faulty implementation which skips
re-encryption will be exposed through basic correctness tests", by
"exporting an unpredictable confirmation code from the public key
encryption and embedding it into the key derivation function" —
K_sym := Hash(m, code) — "by leveraging the entropy lost through
ciphertext compression or truncation" for ML-KEM and HQC, "with
negligible overhead". [FAKTA] From the full version (verified in this
build, §4.2.2 of the paper): "using short confirmation codes of only
12–20 bytes ensures that a single correctness test fails with
probability at least ∼ 1/3, which will be highly noticeable in
practice, and incurs at most 3.4% overhead in our experimental
implementation."

Measured in this build (§4.7): the detector separates a correct from
a neutered implementation on the first adversarial ciphertext (30/30),
while ordinary round-trip tests pass on both — the paper's point,
reproduced. [ANALISIS] The practical consequence is a testing rule:
a KEM test suite that only runs round-trip correctness tests cannot
see a skipped FO check. Every KEM acceptance suite needs adversarial
ciphertexts of the script (g) shape (decrypt-to-chosen-message,
fail-re-encryption) as a standing test, and the confirmation-code
construction is the structural fix that makes the flaw visible to
ordinary tests.

## 6. Code audit: how PQClean, liboqs, and mlkem-native decapsulate

### 6.1 PQClean (master snapshot, 8 Dec 2026)

Files read: `crypto_kem/ml-kem-{512,768,1024}/clean/kem.c` and
`crypto_kem/ml-kem-1024/clean/verify.c`, saved with SHA-256 hashes in
the build workspace (`sources/code-reads/`, SHA256SUMS.txt). The
PQClean repo was archived by its owner on 4 Aug 2026 (read-only); the
code is frozen. Line numbers below are master-branch readings as of
8 Dec 2026, pinned by file hash, not by commit — they are provisional
in the AGENTS.md sense and are stated as such.

[FAKTA] `crypto_kem_keypair_derand` (kem.c lines 25–34): copies pk
into sk, then `hash_h(sk + SECRETKEYBYTES - 2*SYMBYTES, pk,
PUBLICKEYBYTES)` — stores H(ek) in dk — and `memcpy(sk +
SECRETKEYBYTES - SYMBYTES, coins + SYMBYTES, SYMBYTES)` — stores z
("Value z for pseudo-random output on reject", line 31). This is the
FIPS 203 §6.1 dk layout (dkPKE‖ek‖H(ek)‖z).

[FAKTA] `crypto_kem_dec` (kem.c lines 136–165): line 145
`indcpa_dec(buf, ct, sk)` (decrypt to m′); line 148 appends H(ek)
("Multitarget countermeasure for coins + contributory KEM"); line 149
`hash_g(kr, buf, 2*SYMBYTES)` — (K′, r′) ← G(m′‖H(ek)); line 153
`indcpa_enc(cmp, buf, pk, kr + SYMBYTES)` (re-encrypt with r′); line
155 `fail = verify(ct, cmp, KYBER_CIPHERTEXTBYTES)` — **full-length**
constant-time comparison over all 1,568 bytes (ML-KEM-1024); line 158
`rkprf(ss, sk + SECRETKEYBYTES - SYMBYTES, ct)` — rejection key
K̄ = J(z‖c); line 161 `cmov(ss, kr, SYMBYTES, (uint8_t)(1 - fail))` —
copy the true key over the rejection key only if fail == 0, branchless
select. Returns 0 always; "On failure, ss will contain a
pseudo-random value."

[FAKTA] `verify` (verify.c): XOR-accumulates `r |= a[i] ^ b[i]` over
the full `len`, returns `(-(uint64_t)r) >> 63` — 0 if equal, 1
otherwise; constant-time, no early exit.

[FAKTA] **No input validation in PQClean's kem.c:** neither
`crypto_kem_enc` nor `crypto_kem_dec` performs a modulus check, a dk
hash check, or a length check — the API takes fixed-size pointers and
the caller's buffer sizes are assumed. The only hash computed is
H(ek) at keygen and inside enc/dec for key derivation, never compared
against the stored value. This is consistent with
RUSTSEC-2026-0585's statement that PQClean "does not perform the
input checks required by FIPS 203" (§5.3) — the advisory is the
primary citation for the consequence; this code read is the primary
evidence for the mechanism.

### 6.2 liboqs (main, 8 Dec 2026) and mlkem-native (commit 27601903)

[FAKTA] liboqs `src/kem/ml_kem/kem_ml_kem_1024.c` (master, 8 Dec
2026; SHA-256 recorded in the build workspace): `OQS_KEM_ml_kem_1024_
decaps` (lines 190–220) is a pure dispatcher with **no input
validation of its own**: it forwards (shared_secret, ciphertext,
secret_key) to a backend selected at compile time — `cupqc_ml_kem_1024_
dec` (CUDA, if enabled), `icicle_ml_kem_1024_dec` (CUDA, if enabled),
or the mlkem-native backends
`PQCP_MLKEM_NATIVE_MLKEM1024_X86_64_dec_oqs` (AVX2), `..._AARCH64_dec_
oqs` (NEON), or `..._C_dec_oqs` (portable). The same dispatch shape
holds for encaps and keypair. [FAKTA] **Current liboqs main uses
mlkem-native, not PQClean, for ML-KEM.** The `src/kem/ml_kem/` tree
contains mlkem-native backend directories plus CUDA directories; there
is no PQClean ML-KEM backend directory in current main. Consequence:
testing "liboqs" in this delta means testing mlkem-native through the
liboqs wrapper; the PQClean audit (§6.1) and the liboqs test are
different objects.

[FAKTA] mlkem-native at pinned commit
2760190397d9626ee2fc9e3c92d7015dc68712f4 (verified via GitHub API; all
blob SHA-1s recomputed from raw content matched the API tree SHAs):
`mlk_kem_dec` at `mlkem/src/kem.c:403` (no separate
`mlk_kem_dec_internal`; the logic is inlined). Line 429
`mlk_indcpa_dec(buf, ct, sk, …)`; line 439 `mlk_hash_g(kr, buf,
2*MLKEM_SYMBYTES)` (SHA3-512) → `kr = K‖r`; line 443 re-encryption
`mlk_indcpa_enc(tmp, buf, pk, kr+MLKEM_SYMBYTES, …)`. Ciphertext
comparison, line 449: `fail = mlk_ct_memcmp(ct, tmp,
MLKEM_INDCCA_CIPHERTEXTBYTES)` — full-length, constant-time
(`mlk_ct_memcmp`, `mlkem/src/verify.h` lines 338–371, loops all bytes
with a dummy accumulator to defeat early exit). Rejection key, lines
451–455: `tmp = z‖c`, then `mlk_hash_j(ss, tmp, MLKEM_SYMBYTES +
MLKEM_INDCCA_CIPHERTEXTBYTES)` — SHAKE-256, 32-byte output
(`symmetric.h` lines 35–36). Branchless select, line 458:
`mlk_ct_cmov_zero(ss, kr, MLKEM_SYMBYTES, fail)` (`verify.h` lines
388–419). `poly_frommsg` is in `mlkem/src/compress.c` lines 697–728,
called from `mlk_indcpa_enc` at `indcpa.c:566`; per-bit branchless
selection with a value barrier (lines 721–722). `mlk_indcpa_dec` at
`mlkem/src/indcpa.c:620–663`. SampleNTT has no such name in the core
files; the equivalent is `mlk_poly_rej_uniform` (`sampling.c` lines
219–258) via `mlk_gen_matrix` (`indcpa.c` lines 234–315). The inner
rejection sampler is bounded by buffer length (`buflen ≤ 4096`); the
only unbounded-in-form loop is the XOF refill `while (ctr <
MLKEM_N)`, which terminates with overwhelming probability but has no
hard iteration cap in code — a faithful implementation of FIPS 203
Appendix B's "implementations should not bound this loop, if at all
possible".

## 7. Hybrid TLS deployment context (RFC 9954 / RFC 10024)

[FAKTA] RFC 9954, "Hybrid Key Exchange in TLS 1.3", Informational,
July 2026: hybrid key exchange uses "multiple key exchange algorithms
simultaneously and combining the result with the goal of providing
security even if a way is found to defeat the encryption for all but
one of the component algorithms." The hybrid is one named group whose
key share is the concatenation of the component shares, with fixed
component lengths. [FAKTA] RFC 10024, "Post-Quantum Traditional (PQ/T)
Hybrid Key Agreement Mechanisms for TLS 1.3", Standards Track, August
2026, defines three hybrid groups (§7 IANA considerations):

| Group | Code point | Recommended | Components |
|---|---|---|---|
| X25519MLKEM768 | 4588 (0x11EC) | Y | ML-KEM-768 + X25519 |
| SecP256r1MLKEM768 | 4587 (0x11EB) | N | secp256r1 ECDH + ML-KEM-768 |
| SecP384r1MLKEM1024 | 4589 (0x11ED) | N | secp384r1 ECDH + ML-KEM-1024 |

[FAKTA] Wire sizes (RFC 10024 §§4.1–4.3, verified against the RFC
text in this build): X25519MLKEM768 client share 1,216 bytes (1,184
ML-KEM-768 ek + 32 X25519), server share 1,120 bytes (1,088 ML-KEM-768
ct + 32 X25519), shared secret 64 bytes (32 + 32). SecP256r1MLKEM768:
1,249 / 1,153 / 64. SecP384r1MLKEM1024: 1,665 / 1,665 / 80. ML-KEM
value comes first on the wire for X25519MLKEM768 ("reverses RFC
9954's naming convention due to historical reasons"). RFC 10024
obsoletes the pre-standard X25519Kyber768Draft00 (25497) and
SecP256r1Kyber768Draft00 (25498) code points. "These identifiers are
to be used with the final version of ML-KEM ratified by NIST, which is
specified in [NIST-FIPS-203]" (§7).

[ANALISIS] Deployment consequence: in hybrid TLS, ML-KEM
decapsulation failure never surfaces as a decapsulation error — it
surfaces as a key-confirmation / Finished-verification failure at the
handshake level, after both halves are combined. That is why caller
misuse (script (f)) matters: the TLS layer hides the FO outcome by
design, and any layer that re-exposes it (logging, metrics, retry)
re-opens the oracle. The hybrid construction also bounds the damage
of a single broken component: the classical half still has to fail
for the handshake to fail, but a broken ML-KEM half that silently
accepts a forged ciphertext (as in §5.1) yields a shared secret the
attacker can predict only if they also break the classical half —
the hybrid is defence in depth, not a cure for a broken FO check.

## 8. Integration guidance for a ledger adopting ML-KEM in hybrid peer TLS

[ANALISIS] The rules below follow directly from the measurements and
cases above. Each rule names the evidence it rests on.

1. **Ephemeral keys for peer TLS, always.** Use the RFC 10024 hybrid
   groups as specified: both halves are ephemeral per handshake. The
   KMA probe (§4.5) shows a static key is the precondition for every
   key-recovery attack in this assessment (wolfSSL §5.1, Shao §5.4):
   with a fresh key per handshake, the oracle answers refer to a
   different secret every time and recovery is chance-level. No
   long-lived ML-KEM keypair may be used for peer links. Static keys,
   if ever needed for another purpose, get their own policy below.
2. **Key confirmation is mandatory, not optional.** The handshake's
   Finished verification is the key confirmation; no application data
   flows before it succeeds (script (f), scenario 1). Any integration
   that uses ML-KEM outside TLS 1.3 must add its own confirmation
   (MAC the transcript under the derived key, compare before use).
   Never proceed on an unconfirmed key "and check later".
3. **Never expose the decapsulation outcome.** No logging of
   accept/reject, no accept/reject metric, no distinct error code or
   timing path for a failed decapsulation, no retry of a rejected
   ciphertext (script (f), scenarios 2–3). A rejected handshake fails
   exactly like any other handshake failure: same log line, same
   timing shape, same error. Monitor handshake *failure rates* in
   aggregate, never per-ciphertext outcomes.
4. **Rotation and revocation for any static key.** If a static ML-KEM
   key exists anywhere in the system (e.g. a long-lived identity key
   in a future design), rotate it on a fixed schedule and on any
   suspicion of oracle access; bound the number of decapsulations per
   key; monitor the *rate* of decapsulation queries per key (not their
   outcomes) and alert on volumes far above the legitimate rate —
   the KMA probe (§4.5) needs hundreds of queries per key, so a
   volume alert is a real tripwire. The stealthy-KMA finding (§5.4)
   means traffic-shape monitoring alone is not sufficient; the
   rotation bound is the backstop.
5. **Mismatch monitoring, done right.** Track aggregate handshake
   failure rates and decapsulation query volumes per key. Do not
   track per-ciphertext accept/reject (rule 3). An unexplained rise in
   handshake failures under a static key is a rotate-the-key event,
   not a debugging exercise that inspects individual ciphertexts.
6. **Pin the implementation and verify the artefact.** Pin the
   library version and commit; run the §7.2/§7.3 battery (script (c))
   and the FO detector (script (g)) against the exact build that
   ships; disassemble `poly_frommsg` and the comparison path in the
   shipped binary on every compiler/flag change (§4.4, §5.5). A
   library update that changes the ML-KEM backend (as liboqs did when
   it moved from PQClean to mlkem-native, §6.2) re-triggers the full
   battery — the wrapper's name staying the same proves nothing.
7. **Run the §7.2/§7.3 checks at the boundary.** Encapsulation keys
   received from peers get the modulus check; decapsulation keys get
   the hash check on load; ciphertext length is checked on every
   decapsulation (§1). The checks need not run on every execution
   (FIPS 203 §7.2/§7.3 allow assurance through other means), but the
   assurance must be real: a key that has never been checked must not
   be used.
8. **Adopt the Verifiable Decapsulation shape where possible.**
   Prefer implementations that bind a confirmation code into key
   derivation (ePrint 2025/450, §5.6), so a skipped FO check fails
   ordinary correctness tests instead of hiding for 19 months. Where
   the deployed library does not offer it, keep script (g)'s
   adversarial ciphertexts as a standing acceptance test for every
   release.
9. **Treat a hybrid as defence in depth, not as a cure.** A broken
   ML-KEM half (§5.1) still yields a predictable ML-KEM shared secret
   to an attacker with a static-key oracle; the classical half is what
   saves the handshake. Do not let the hybrid's existence justify
   running a known-broken ML-KEM build.

## 9. postfiatd integration section (forward-looking)

[FAKTA] Read-only inspection of the local postfiatd checkout
(commit 24c5487, "Update AmendmentTable boundary tests for the 67%
majority threshold", remote
https://github.com/postfiatorg/postfiatd.git), run 8 Dec 2026:
`grep -r -i "ml-kem|mlkem|kyber"` over `src/` returns **zero
matches**, and a word-boundary search for `kem` returns zero matches
(naive case-insensitive `KEM` hits are false positives — the substring
inside `makeMemberName` / `makeMptID`). **There is no ML-KEM, Kyber,
or KEM usage in the source tree.** [FAKTA] Ed25519 is present:
`src/libxrpl/protocol/PublicKey.cpp` (public-key parsing and
verification, `verifyDigest` line 239,
`secp256k1_ecdsa_verify` lines 275/281) and
`src/libxrpl/protocol/SecretKey.cpp` (secret-key generation and
derivation, `deriveDeterministicRootKey` line 86, `generateSecretKey`
line 309). OpenSSL/TLS is present: `src/libxrpl/basics/
make_SSLContext.cpp` (builds the OpenSSL `SSL_CTX`; regenerates a
fresh ephemeral 2048-bit RSA self-signed certificate and DH parameters
at each start) and `src/libxrpl/net/RegisterSSLCerts.cpp` (loads
OS-trusted roots, `SSL_CTX_set_cert_store` line 104).

[FAKTA] The Finished-fingerprint binding for peer links is traced,
not merely claimed: in `src/xrpld/overlay/detail/Handshake.cpp`,
`hashLastMessage()` (lines 113–142) SHA-512-hashes the latest TLS
Finished message via `SSL_get_finished` / `SSL_get_peer_finished`
(minimum length 12); `makeSharedValue()` (lines 144–179) XORs both
Finished hashes and SHA-512-halves the result (lines 148, 156, 163),
and rejects identical Finished messages (lines 169–171); line 203
signs the fingerprint with the node identity and line 318 verifies it,
throwing "Failed to verify session" on failure (line 319). Design
document: `src/xrpld/overlay/README.md`, lines 330–348. [FAKTA] Peer
node identity is **secp256k1**, not Ed25519 (README lines 324–327);
Ed25519 is for ledger and account keys.

[ANALISIS] This section is a forward-looking integration assessment
for that architecture, and it invents no existing ML-KEM usage. If
postfiatd adopts ML-KEM in hybrid peer TLS (RFC 10024 groups, §7),
the natural insertion point is the overlay handshake: the peer link
already binds the TLS Finished messages into a signed shared value,
which is exactly a key-confirmation step (§8 rule 2) — the hybrid
shared secret would feed the same confirmation, and the Finished
verification would catch an ML-KEM decapsulation failure exactly as
it catches a classical failure today. The changes the assessment
recommends for that future work, in order: (1) ephemeral hybrid
groups only, per §8 rule 1 — the current architecture already
regenerates its RSA certificate per start, so per-handshake
ephemerality is the established pattern, not a new one; (2) keep the
outcome-hiding discipline of §8 rule 3 — the overlay must not gain a
new log line or metric that distinguishes an ML-KEM rejection from
any other handshake failure; (3) run scripts (c) and (g) against the
exact TLS library build that ships, on every compiler or flag change
(§8 rules 6–8); (4) no static ML-KEM identity key for peers — the
node identity stays secp256k1, and any future static ML-KEM key would
need the rotation and volume-monitoring policy of §8 rules 4–5. The
absence of ML-KEM in the tree today means there is no migration debt
to unwind — but also no existing test surface to reuse; the acceptance
suite for the future integration should be scripts (a)–(g) of this
pack, run against the integrated build.

## 10. Not verified — not asserted

The following were not verified in this build and are not asserted
anywhere in this report. They are listed so a reader can see exactly
where the evidence stops.

1. **Das ePrint 2026/1682 exact figures.** The paper PDF could not be
   fetched (ePrint returns HTTP 403 from this environment). All
   recovery figures in §5.1 beyond the CVE records come from secondary
   summaries (postquantum.com; Debian CVE record), which disagree on
   the headline count (~350 vs 400 AVX2 / 600 NEON chosen ciphertexts
   for ~98% of 2,048 coefficients; ~1,300 for full recovery;
   10^5–10^6 total queries). The CVE-record facts (comparison length,
   affected versions, fix) are asserted; the paper's exact numbers are
   not.
2. **Hövelmanns & Kudinov ePrint 2025/062 full text.** Same 403
   block. The abstract and the PQCrypto 2025 record are verified; any
   claim about the proof details beyond the abstract is not made.
3. **CVE-2026-6330 (NEON) affected-version floor.** Sources differ:
   postquantum.com says the NEON path 5.7.4–5.9.1; one tracker table
   says ≥ 5.8.4. No floor is asserted.
4. **Shao et al. ePrint number / exact query-count tables.** No
   ePrint preprint number was found; the Springer chapter is paywalled
   beyond the abstract and the baseline construction quoted in §5.4.
   Query-count tables (Tables 7/8/9 in the chapter) were not read. Only
   abstract-level claims and the baseline construction are cited.
5. **FIPS 203 failure-rate re-derivations** (Stehlé, ePrint 2026/3104:
   2^-138.93 / 2^-164.86). The paper was not read. The FIPS 203 Table
   1 numbers (§1) are the normative ones used here.
6. **Chrome 131 / 0x11EC deployment claims** (browser and library
   defaults). Secondary write-ups only; not verified against Google's
   announcement or release notes. Not asserted.
7. **wolfSSL 5.8.0/5.8.2 `--enable-intelasm` missing-z rejection
   secret; npm `mlkem` ≤ 2.7.1 missing dk hash check.** RatioLabs part
   2 (Medium) only. Not asserted without confirmation against the
   wolfSSL commits / npm releases.
8. **PQClean code line numbers (§6.1).** Master-branch readings as of
   8 Dec 2026, pinned by file SHA-256 (recorded in the build
   workspace), not by commit. Re-pin to a commit before citing as
   pinned-commit references. The mlkem-native lines (§6.2) are
   pinned-commit references (commit 27601903, blob-verified) and are
   not in this list.
9. **OpenSSL 3.5+ / CIRCL / RustCrypto measurement.** Not measured in
   this build; the earlier pack's spec-derived rows are carried forward
   as spec-derived, not as measurements.
10. **SampleNTT loop bounds (earlier pack T9).** Analysis only: the
    mlkem-native equivalent (`mlk_poly_rej_uniform`) is bounded by
    buffer length with one unbounded-in-form XOF refill loop (§6.2).
    No execution test of loop bounds was run.

## Appendix A. Independently verified URLs (accessed 8 Dec 2026)

Every URL cited in this report was fetched live and its content
hashed; nothing is cited on a self-attested fetch.

| URL | HTTP | Size | SHA-256 (content) |
|---|---|---|---|
| https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf | 200 | 1,252,341 | fe1f12f32a7e44ec9fdebbf400cda843a40b506dee676725234dc6f7923b6cac (= local copy) |
| https://www.rfc-editor.org/rfc/rfc9954.txt | 200 | 44,581 | db5b9f76fa7182dd02e05e1e0640f095cb51ccc8dd035fca38d66f9189d55ad0 (= local copy) |
| https://www.rfc-editor.org/rfc/rfc10024.txt | 200 | 21,016 | 5efcfacef53549ec4ff57450dfec28085b34cf3f34d829c541c0ddbe19230dfe (= local copy) |
| https://rustsec.org/advisories/RUSTSEC-2026-0585.html | 200 | 10,773 | (page HTML; advisory text quoted in §5.3) |
| https://github.com/araupooo/pftl-mlkem-implicit-rejection-pack | 200 | 241,044 | (repo page) |
| https://araupooo.github.io/pftl-mlkem-implicit-rejection-pack/ | 200 | 6,633 | 6b34de39e97af37b898054e0a4c058fcdccffea8a7cc9eddfdaad7a72251ee50 |
| https://csrc.nist.gov/pubs/fips/203/final | 200 | 45,957 | (CSRC page; Planning Note + errata spreadsheet) |

The ePrint PDFs that could not be fetched from this environment
(eprint.iacr.org returns HTTP 403 to both curl and the text fetcher)
are: ePrint 2025/062 (abstract + PQCrypto record used instead) and
ePrint 2026/1682 (CVE records + secondary summaries used instead, see
§10). ePrint 2025/450 was obtained as a full PDF via a mirror and is
held locally (SHA-256
eff8b519e38418143fc1065d0fef77344af639a4a815f2b05990be785182fe9f).

## Appendix B. Reproduction

`fresh-clone-repro.md` gives the exact commands, expected outputs,
environment, and dependency versions to reproduce every result in §4
from a fresh clone. `claim-evidence-index.md` maps every substantive
claim in this report to its runnable script + unedited output, or to
its pinned primary source. `scripts/run_all.sh` runs scripts (a)–(g)
in order, then the PyCryptodome cross-check and the binary-checker
fixture test, and reports a pass/fail per section (9 sections total);
the GitHub Actions
workflow (`.github/workflows/ci.yml`) runs the same suite on a clean
runner and publishes this report and `index.html` to Pages.
