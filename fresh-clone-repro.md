# Fresh-Clone Reproduction

Exact steps to reproduce every result in `assessment-report.md` §4
from a fresh clone on a clean machine. No step needs an account,
a sign-in, or spending. All scripts use the Python standard library
only, except the optional PyCryptodome / liboqs cross-checks in script
(c) and the liboqs timing backend in script (d), which are exercised
when the libraries are importable and skipped with a printed note
when they are not.

## Environment

- OS: Ubuntu 24.04 (the build host; any Linux with Python 3.11+ and
  gcc works for the core suite).
- Python: 3.12.3 (build host). `python3 --version` to confirm.
- gcc 13.3.0 (only needed for the `--check-binary` step of script (d);
  see below).
- No network access is needed after cloning: all test vectors are
  vendored in `vectors/` (ACVP, Wycheproof, KAT `.rsp`), with hashes
  in `vectors/SHA256SUMS.txt`.

## 1. Clone and verify the vendored vectors

```sh
git clone <repo-url> pftl-mlkem-implicit-rejection-delta
cd pftl-mlkem-implicit-rejection-delta
cd vectors && sha256sum -c SHA256SUMS.txt && cd ..
```

(The manifest lists bare filenames, so the check must run from
inside `vectors/`; from the repo root every file reports "No such
file or directory".)

Expected: every file reports `OK`. The vector files and their
SHA-256 values (all 64 hex chars) are:

| File | SHA-256 |
|---|---|
| ACVP-ML-KEM-keyGen-FIPS203-prompt.json | 41fba17a98bd1f1964b0aadc5ea0c719a25c2a147a953a8671e55a5008363fec |
| ACVP-ML-KEM-keyGen-FIPS203-expectedResults.json | f88e02c023e01202529f4701fcfd81426ba6a074c0d2a64df044fbadf01e170f |
| ACVP-ML-KEM-encapDecap-FIPS203-prompt.json | ace9bd00814c71c9b1043438533c28c81f57b880d795ff1ab0d0b5a5edc2f29d |
| ACVP-ML-KEM-encapDecap-FIPS203-expectedResults.json | 47709884b4d8b462f5fa7de8b5f88a06b9a774e223c55f32c004351c65fcf122 |
| wycheproof-mlkem_512_keygen_seed_test.json | 877ae6f5550d0e802086e5812bdbd23c16afa31cd3bff9669cd9661d3fbf2d85 |
| wycheproof-mlkem_768_keygen_seed_test.json | fde5abe284396f4cb3c4610b90d680f0b57782e94c3365c97aee59e24881ebe4 |
| wycheproof-mlkem_1024_keygen_seed_test.json | cd9241bf5d65a78e005866ea2c660615c17f50caa9afc2b96fd1573cc65617b5 |
| wycheproof-mlkem_512_test.json | 18bc5455d5bf8226b3ab1d1deb51f3ed7c44b3d90039eb25416d40fa77e76f20 |
| wycheproof-mlkem_768_test.json | c59c067ae794c343df575dd90f6f7458f51881b11a22d6e9d8677c8d9ee21e90 |
| wycheproof-mlkem_1024_test.json | 17c5b764d78c05522f1980fcb41d82add573f11de5d13004ae0b83bf46d9c43a |
| wycheproof-mlkem_512_encaps_test.json | 85a69664f2e8243f5085f01fb22f9635b100b16a8935cf2b2ac94c127511a20c |
| wycheproof-mlkem_768_encaps_test.json | 9d4381f94c40853bba430245b94968b7390d9175aacd9f1ae4e250a71c78b713 |
| wycheproof-mlkem_1024_encaps_test.json | da41e8daf57e40a6b334a722e3f56067817352f5583fdb2434da1a2cd611358e |
| wycheproof-mlkem_512_semi_expanded_decaps_test.json | bb90c7997dc3695e52882608b7c79675a012c031dd50dc08e76c4775a762ad14 |
| wycheproof-mlkem_768_semi_expanded_decaps_test.json | e4438ab7d4dd7b6ace7165e45aeed4403082f981f86300c8369f69d3d071060a |
| wycheproof-mlkem_1024_semi_expanded_decaps_test.json | a4a7c88152df3d8d4b3f33aad584167dfaff67195cfde08aac4b981030b4d05c |
| KAT-kat_MLKEM_512.rsp | 783106e35afb1ab9aba557630f5380f3ffa40b83abfbe75a03059b5986702017 |
| KAT-kat_MLKEM_768.rsp | 6ecab47c229a80b85afd8e9b1b76e604317b2505ac35382b0e288116e1ba860a |
| KAT-kat_MLKEM_1024.rsp | ed23c551c53761649a2dd9573eda2f49f58285675d639fe8c0d585e21f37896c |

(Vector sources: ACVP — https://github.com/usnistgov/ACVP-Server,
`gen-val/json-files`, vsId 42, FIPS203; Wycheproof —
https://github.com/google/wycheproof, `testvectors_v1/`; KAT —
https://github.com/post-quantum-cryptography/KAT, `MLKEM/`. Counts
were verified from the downloaded files in this build: ACVP 240
unique cases, Wycheproof 1,725, KAT 3,000 entries.)

## 2. Run the full suite

```sh
cd scripts
set -o pipefail
sh run_all.sh 2>&1 | tee outputs/run_all.log
```

(`set -o pipefail` matters: without it, `tee`'s exit status masks a
suite failure. The same applies to the CI step, which sets it
explicitly.)

`run_all.sh` runs scripts (a)–(g) in order, then the PyCryptodome
cross-check and the binary-checker fixture test, and prints a
per-section PASS/FAIL line (9 sections total). Expected results on
the build host (8 Dec 2026,
AMD EPYC 9D25, Python 3.12.3):

| Script | Expected headline | Approx. runtime |
|---|---|---|
| (a) `python3 a_kat_verify.py` | `checks passed: 9720`, `checks failed: 0`, `RESULT: PASS` | ~2m10s |
| (b) `python3 b_tail_mutation_sweep.py` | `ML-KEM-512: ... rejected=768 accepted=0 wrong=0`, `ML-KEM-768: ... rejected=1088`, `ML-KEM-1024: ... rejected=1568`, `RESULT: PASS` | ~2m40s |
| (c) `python3 c_input_check_battery.py` | `cleanroom_accepted=0` on every row; `liboqs valid-key control: 133/133` per set; `RESULT: PASS` | ~5s (stdlib only); with PyCryptodome + liboqs installed, the same rows also report `pycryptodome_accepted=0 liboqs_accepted=0` |
| (d) `python3 d_timing.py` | `NO MEASURABLE DIFFERENCE` on all six backend/set rows; `RESULT: PASS` | ~15s |
| (e) `python3 e_kma_probe.py` | `recovered 256/256`, `recovery queries=624, total oracle queries=625`, `RESULT: PASS` | ~5s |
| (f) `python3 f_caller_misuse.py` | `RESULT: transcripts complete` | ~3s |
| (g) `python3 g_fo_detector.py` | `neutered impl returned K_true (DETECTED)=10` per set; `RESULT: PASS` | ~5s |
| PyCryptodome cross-check `python3 pycryptodome_crosscheck.py` | `checks passed: 12`, `checks failed: 0`, `RESULT: PASS` | ~5s |
| Binary-checker fixtures `sh binary-check/fixtures/test_checker.sh` | `20 passed, 0 failed` | ~2s |
| `run_all.sh` total | `9 passed, 0 failed` | ~7m |

Timing numbers (means, confidence intervals) will differ on other
hosts — that is expected; the assertions are about the intervals
including zero, not about exact nanosecond values. The Python-backend
rows in script (d) have wide intervals by design (N=100, pure Python);
the liboqs rows are the tight ones (N=10,000, 95% CI half-width
158–310 ns on the build host). The 1.96×SE figure is the 95% CI
half-width — the measured uncertainty of the mean difference — not a
minimum reliably detectable effect at specified power.

## 3. Optional: PyCryptodome + liboqs cross-checks

Script (c) exercises PyCryptodome and liboqs only when importable.
To reproduce those rows exactly:

```sh
python3 -m venv /tmp/mlkem-venv
/tmp/mlkem-venv/bin/pip install pycryptodome==4.3.0 liboqs-python==0.16.0.2
/tmp/mlkem-venv/bin/python c_input_check_battery.py
```

Expected: the same `RESULT: PASS`, with
`pycryptodome_accepted=0 liboqs_accepted=0` on every row.
Script (d) likewise uses liboqs when importable; without it, the
liboqs rows print `liboqs timing skipped` and the Python rows still
run. The clean-room harness cross-check against PyCryptodome is an
executable script, not a one-off run:

```sh
/tmp/mlkem-venv/bin/python pycryptodome_crosscheck.py
```

Expected: `checks passed: 12, checks failed: 0, RESULT: PASS`
(ek/dk byte-exact for the same seeds on all three parameter sets;
cross-encapsulation both directions returns the same shared secret).
Without PyCryptodome it prints `RESULT: SKIP` and exits 0. The
non-interleaved timing demonstration is also a script flag:

```sh
/tmp/mlkem-venv/bin/python d_timing.py --no-interleave
```

Expected: the liboqs rows show spurious "measured differences" (phase
ordering, not the FO check) — see `assessment-report.md` §4.4 and the
shipped `scripts/outputs/d_timing_noninterleaved.log`. The run is a
method demonstration and is not gated on its intervals.

## 4. Optional: binary check (script (d), --check-binary)

The `--check-binary` step disassembles `poly_frommsg` in a compiled
mlkem-native binary and verifies each conditional branch's condition
and bound. It enumerates every conditional branch, including jrcxz /
jcxz and the loop family. A backward compare/test branch is cleared
only if it is a verified fixed-trip loop: exactly one compared
register is a counter advanced ONLY by constant-stride instructions
in the loop body, and the bound minus the counter's value at loop
entry is a compile-time constant (the bound is an immediate, or a
register whose pre-loop definition is a constant or an incoming
pointer plus a constant offset -- never a value loaded from memory).
Anything the checker cannot model exactly is a FINDING: a forward
branch, a bound loaded from memory before the loop, a
message-dependent jrcxz, a counter overwritten in the body, a
partial-register write treated as a full-register constant, an
unmodelled call in the loop body, a notrack-prefixed indirect call
overwriting the counter, a rep-prefixed string operation
clobbering the counter, a rep-prefixed string comparison clobbering
the counter, an instruction whose prefix-stripped opcode
the checker does not model, a duplicate same-named function
hiding an unsafe body, an ambiguous same-address/same-name pair
(two extents or two headers at one address), a one-operand imul resetting the loop
counter, or a
condition reading a memory operand. Instruction prefixes are
stripped before opcode classification (notrack, lock, rep,
data16, rex.W, segment overrides), so a prefixed call or string
operation is a FINDING exactly like the unprefixed form; function
bodies are bounded by the symbol table (nm -S), so a local label
inside a function cannot truncate the body the checker analyses,
and same-named symbols are matched to their bodies by address plus
name, with a unique address required per extent and a unique
disassembly header per address: an ambiguous address/name pair
(two extents sharing one address, or two headers matching one
address) is a FINDING, not a silent reuse of the first header.
It is NOT part of `run_all.sh`
or CI: it needs a binary built from mlkem-native at pinned commit
2760190397d9626ee2fc9e3c92d7015dc68712f4. The driver is in-repo
(`scripts/binary-check/run_mlkem_native.c`); the mlkem-native source
is fetched as a release tarball at the pinned commit (no clone
needed). The build host's binary was produced with exactly these
commands (verified 8 Dec 2026 — the rebuilt binary is byte-identical
to the earlier pack's build, SHA-256
59a802da7276783692261652cf5d5b0174d66d996df6601e3926177530c633cd):

```sh
mkdir -p /tmp/mlkem-native-build && cd /tmp/mlkem-native-build
curl -L -o mlkem-native.tar.gz https://codeload.github.com/pq-code-package/mlkem-native/tar.gz/2760190397d9626ee2fc9e3c92d7015dc68712f4
tar xzf mlkem-native.tar.gz
M=mlkem-native-2760190397d9626ee2fc9e3c92d7015dc68712f4
(cd $M && make lib)   # builds $M/test/build/libmlkem1024.a
cp <repo>/scripts/binary-check/run_mlkem_native.c .
gcc -O2 -std=c99 -DMLK_CONFIG_PARAMETER_SET=1024 -I$M/mlkem \
    -I$M/test run_mlkem_native.c \
    $M/test/notrandombytes/notrandombytes.c \
    $M/test/build/libmlkem1024.a -o run_mlkem_native_1024
cp run_mlkem_native_1024 <repo>/scripts/binary-check/
cd <repo>/scripts
```

(The built binary is a local artefact, not shipped: it is listed in
`.gitignore`.) Then, from `scripts/`:

```sh
python3 d_timing.py --check-binary binary-check/run_mlkem_native_1024
```

Expected: `poly_frommsg functions found:
['PQCP_MLKEM_NATIVE_MLKEM1024_poly_frommsg']`,
`PQCP_MLKEM_NATIVE_MLKEM1024_poly_frommsg @ 0x6d10: 81 instructions, 1
conditional/unconditional branches, 0 cmov`, the single branch
`6e06: jne 6d58` classified `BACKWARD` with its condition
`cmp %rdx,%r12` and `VERIFIED fixed-trip loop: %rdx advances by
+$0x10 per iteration (no other write to it in the body); bound %r12
= %rdi+512 (incoming + constant); counter starts at %rdi (incoming);
bound - start = +512 (constant); 32 trips`, and
`OK: no secret-dependent branch`. The checker is proved against twenty
fixtures in `scripts/binary-check/fixtures/` — run them with:

```sh
cd scripts/binary-check/fixtures
./test_checker.sh
```

Expected: `20 passed, 0 failed`. Five fixed-trip loops verify
(`fixed_immediate_bound`: inc %eax / cmp $0x20,%eax / jne, 32 trips;
`fixed_register_bound`: mov $0x100,%r12 bound, 16 trips;
`prefixed_nop_fixed_loop`: a multi-prefix nop (`data16 cs nopw`)
in the body, 32 trips; `imul_two_operand_fixed`: a two-operand imul
in the body writes only its explicit destination, 32 trips;
`imul_three_operand_fixed`: a three-operand imul in the body writes
only its explicit destination, 32 trips); fifteen
adversarial fixtures are flagged (`bound_from_memory`: bound loaded
from memory before the loop; `jrcxz_message`: message-dependent
jrcxz; `counter_overwrite`: counter overwritten in the body;
`condition_memory_operand`: condition reads a memory operand;
`partial_register_jrcxz`: message-loaded %rcx with only its low byte
zeroed (`mov $0,%cl`) before a jrcxz; `call_clobbers_counter`: a call
in the loop body overwrites the counter with a message-loaded
value; `notrack_indirect_call`: a notrack-prefixed indirect call in
the loop body overwrites the counter with a message-loaded value;
`rep_movsb_clobbers_rcx`: a rep-prefixed string operation in the loop
body clobbers the %rcx counter; `rep_cmpsb_clobbers_rcx`: a
rep-prefixed string comparison in the loop body clobbers the %rcx
counter; `duplicate_unsafe_first`: two same-named local functions,
the first message-dependent (jrcxz), the second benign -- the
unsafe body must be flagged; `duplicate_benign_first`: the same
pair in reverse order -- the unsafe body must still be flagged;
`same_address_ambiguous`: two same-named local functions at address
0 in separate sections of one relocatable object (benign body in
`.text.good`, message-dependent jrcxz body in `.text.bad`) -- the
address/name pair is ambiguous, so the checker must fail closed
instead of checking the benign body twice;
`imul_one_operand_message`: a one-operand imul with a
message-derived multiplier resets the counter every iteration;
`imul_one_operand_memory`: the same with a memory-operand multiplier
(`imulq (%rsi)`); `imul_one_operand_register`: the same with an
incoming-register multiplier). The
fixtures are static disassembly inputs (hand-written assembly, not
executed); the built .so files are test artefacts, not shipped.

## 5. Compare against the shipped logs

The unedited logs shipped in `scripts/outputs/` are the reference
outputs from the build host. Your run's headline counts must match
exactly (9,720 checks; 3,424 sweep positions; 0 invalid accepted;
256/256 recovered; 30/30 detected). Timing means and intervals will
differ by host; the PASS/FAIL verdicts must match.
