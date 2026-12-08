# Claim–Evidence Index

Every substantive claim in `assessment-report.md` maps here to its
evidence: a runnable script and its unedited output log, or a pinned
primary source (document + section, or file + line at a pinned commit,
or URL + access date + content hash). Claims that could not be
verified are not in the report; they are listed in §10 of the report.

## Scripts and logs

| Script | Log (unedited) | What it proves |
|---|---|---|
| `scripts/a_kat_verify.py` | `scripts/outputs/a_kat_verify.log` | §4.1: 9,720 checks, 0 failed; ACVP 75/75/30/60; reject path 150/150 exact J(z‖c); Wycheproof keygen-seed 300/300; KAT 3,000 entries × 3 |
| `scripts/b_tail_mutation_sweep.py` | `scripts/outputs/b_tail_mutation_sweep.log` | §4.2: 3,424/3,424 positions rejected; AVX2 control 24/32 tail accepted; NEON controls 333/461/571 |
| `scripts/c_input_check_battery.py` | `scripts/outputs/c_input_check_battery.log` | §4.3: 0 invalid keys accepted (clean-room, PyCryptodome 4.3.0, liboqs 0.16.0 via `encap_secret`); 0 false rejections; liboqs valid-key control 133/133 per set |
| `scripts/d_timing.py` | `scripts/outputs/d_timing.log` | §4.4: no statistically detected accept/reject difference (liboqs + Python); binary check, 1 backward branch verified as a fixed-trip loop bound; §4.4 also discloses three failed runs — the failed first (d) run of an earlier revision (liboqs ML-KEM-1024 −411 ns, 95% CI [−772, −51] ns), the failed first combined run of the previous revision (Python ML-KEM-1024 −1,808,233 ns, 95% CI [−3,187,091, −429,374] ns; repeat passed 9/9 and was the shipped run_all.log of that revision), and the failed first (d) run of this revision (Python ML-KEM-768 +1,200,807 ns, 95% CI [+51,209, +2,350,406] ns; the repeat passed all six rows and is the shipped d_timing.log) — and states the nominal 1 − 0.95^6 = 26.49% family-wise figure as nominal, not a measured false-failure rate; the gate was not changed after observing any of the three results |
| `scripts/d_timing.py --no-interleave` | `scripts/outputs/d_timing_noninterleaved.log` | §4.4 method note: non-interleaved run shows spurious phase-order differences that vanish under interleaving |
| `scripts/binary-check/fixtures/test_checker.sh` | `scripts/outputs/binary_check_fixtures.log` | §4.4: checker proved against 20 fixtures — 5 fixed-trip loops verify (immediate + register bound + multi-prefix nop in the body + two/three-operand imul in the body), 15 adversarial fixtures flagged (bound from memory, message-dependent jrcxz, counter overwrite, memory-operand condition, partial-register write before jrcxz, call overwriting the counter in the loop, notrack-prefixed indirect call overwriting the counter, rep-prefixed string operation clobbering the counter, rep-prefixed string comparison clobbering the counter, duplicate same-named functions in both orders hiding an unsafe body, two same-named functions at one shared address in separate sections of a relocatable object — ambiguous input that must fail closed, one-operand imul resetting the counter with a message-derived / memory / incoming-register multiplier) |
| `scripts/e_kma_probe.py` | `scripts/outputs/e_kma_probe.log` | §4.5: 256/256 recovered, 625 oracle queries (624 recovery + 1 baseline), 2.438 recovery queries/coeff vs Huffman 2.375; CCA blind 5/5; ephemeral 6/32 vs chance expectation 7.5 |
| `scripts/f_caller_misuse.py` | `scripts/outputs/f_caller_misuse.log` | §4.6: three transcripts; 5 identical retry outputs |
| `scripts/g_fo_detector.py` | `scripts/outputs/g_fo_detector.log` | §4.7: 30/30 adversarial detected; round-trip passes on both; partial-compare 23/32 |
| `scripts/pycryptodome_crosscheck.py` | `scripts/outputs/pycryptodome_crosscheck.log` | §4 preamble: harness byte-exact vs PyCryptodome 4.3.0 (ek/dk, cross-encapsulation both directions), 12/12 checks |
| `scripts/run_all.sh` (with the venv on PATH) | `scripts/outputs/run_all.log` | Clean-copy re-run of the full suite: scripts (a)–(g) + PyCryptodome cross-check + binary-checker fixture test, 9 passed, 0 failed; the combined log is the durable record of the clean-copy re-run |

The harness itself (`scripts/mlkem.py`) is verified byte-exact
against PyCryptodome 4.3.0 (ek/dk identical for the same seeds;
cross-encapsulation both directions) — see the report §4 preamble and
the cross-check script + log above; it is a numbered script in this
pack (`pycryptodome_crosscheck.py`), run with the venv from
`fresh-clone-repro.md` §3.

## Report claims → evidence

### §1 The mechanism (FIPS 203)
| Claim | Evidence |
|---|---|
| Aux functions PRF/H/J/G, eq. 4.3–4.5 | FIPS 203 §4.1; local copy SHA-256 fe1f12f32a7e44ec9fdebbf400cda843a40b506dee676725234dc6f7923b6cac; live fetch 8 Dec 2026, HTTP 200, same hash |
| Keygen dk layout, Alg. 16; encaps Alg. 17; decaps Alg. 18 steps 1–6 | FIPS 203 §6.1–§6.3, pp. 32–34 |
| Reject flag secret, must be destroyed, must not be returned | FIPS 203 §6.3 text and §3.3 |
| Failure rates 2^-138.8 / 2^-164.8 / 2^-174.8 | FIPS 203 §3.2, Table 1 |
| Conformance ≠ security; K-PKE not stand-alone; internal functions test-only; combined KEMs may fail IND-CCA2 | FIPS 203 §3.3 |
| Input checks §7.2 (type + modulus) and §7.3 (ct type, dk type, hash; ct check every execution) | FIPS 203 §7.2–§7.3 |
| Errata: exactly two items, both editorial, neither touches decapsulation | CSRC FIPS 203 page, Planning Note 17 Nov 2025 + errata spreadsheet (read in full 8 Dec 2026; local copy SHA-256 edf899c89762449f43d7713883caeefc2e4ae9ae98d5a76b339547db22cb3ac7) |

### §2 Implicit vs explicit rejection
| Claim | Evidence |
|---|---|
| Implicit rejection chosen for quantum-resistant proofs; can deteriorate into explicit rejection in practice | Hövelmanns & Kudinov, ePrint 2025/062, abstract (verified); full text not obtained — see report §10.2 |
| Explicit rejection proven not less secure than implicit, up to a rare edge case (classical ROM; eQROM lift) | Same abstract + PQCrypto 2025 record, DOI 10.1007/978-3-031-86602-9_12 |
| Comparison table rows | FIPS 203 §6.3 + the above abstract; [ANALISIS] rows are labelled as such |

### §3 Earlier pack
| Claim | Evidence |
|---|---|
| 102 PASS / 0 fail / 18 N/A; findings F-1, F-2, F-7 | Earlier pack repo https://github.com/araupooo/pftl-mlkem-implicit-rejection-pack (comparison.md, findings.md); live fetch 8 Dec 2026, HTTP 200 |
| "KAT 240/240, rejection 9/9, scan 8/8" appears nowhere in the earlier pack's files | Searched comparison.md, findings.md, index.md, outputs/, walkthrough.log in the earlier pack's workspace, 8 Dec 2026 |
| ACVP corpus counts 240 unique cases | Script (a) + `vectors/` files; counted from the downloaded JSON in this build |
| Earlier pack Pages URL independently verified | Live fetch 8 Dec 2026: https://araupooo.github.io/pftl-mlkem-implicit-rejection-pack/ HTTP 200, 6,633 bytes, SHA-256 6b34de39e97af37b898054e0a4c058fcdccffea8a7cc9eddfdaad7a72251ee50 |

### §4 Measurements
All rows map to the scripts/logs table at the top of this file. In
addition:
| Claim | Evidence |
|---|---|
| SampleNTT hashlib bug found and fixed via PyCryptodome cross-check | `scripts/pycryptodome_crosscheck.py` + `scripts/outputs/pycryptodome_crosscheck.log` (12/12 checks); the fixed code is `scripts/mlkem.py` (`sample_ntt`, single `digest()` call) |
| Non-interleaved timing run showed spurious differences that vanished under interleaving | `scripts/d_timing.py --no-interleave` + `scripts/outputs/d_timing_noninterleaved.log` (spurious differences on all three sets: −1,485 ns ML-KEM-512, +3,386 ns ML-KEM-768, +9,186 ns ML-KEM-1024; the artefact is load-dependent — 8 of 9 non-interleaved runs from the neutral copy showed one) |
| Wycheproof malleable-test K field is the rejection value J(z‖c) | Verified in this build: file K == J(z‖c) for tc194 in all three sets (see script (c) source comment) |
| ACVP 15/30 VAL decap cases are reject cases | Script (a) log: 15 "REJECT case (expected k == J(z||c))" lines |

### §5 Failure-mode cases
| Claim | Evidence |
|---|---|
| §5.1 CVE-2026-10097 (AVX2, 1536/1568 bytes, 5.7.0–5.9.1, fixed 5.9.2 PR 10430, CVSS 4.0 8.3) | NVD / Debian security tracker records, crawled 8 Dec 2026; wolfSSL ChangeLog (5.9.2, 23 Jun 2026) |
| §5.1 CVE-2026-6330 (NEON, half compared, fixed 5.9.2 PR 10192, CVSS 6.5) | Same CVE records; version-floor dispute listed in report §10.3 |
| §5.1 Das mechanism (unchecked tail = linear function of secret; static key + PC oracle required) | ePrint 2026/1682 via postquantum.com summary, 15 Aug 2026 item; exact recovery figures NOT asserted — report §10.1 |
| §5.2 KyberSlash (divisions by 3329; Slash1 poly_tomsg, Slash2 poly_compress/polyvec_compress; minutes/hours recovery) | TCHES 2025, Vol. 2025 No. 2, pp. 209–234 (abstract + disclosure, pqc-forum 30 Dec 2023) |
| §5.3 RUSTSEC-2026-0585 (108/112/116 + 2 accepted; unmaintained; migrate to ml-kem) | https://rustsec.org/advisories/RUSTSEC-2026-0585.html, live fetch 8 Dec 2026, HTTP 200 |
| §5.3 liboqs 0.12.0 also performed neither check; current liboqs passes everything | RatioLabs field notes part 1 (Medium, Nov 2026) + script (c) measurement of liboqs 0.16.0 |
| §5.4 Shao et al. (H(c) omission re-enables Huffman-bound KMA; baseline construction u=[⌈q/16⌋,0…], c2=[h0…], h0=3; stealthy variant) | Springer chapter page, DOI 10.1007/978-3-032-38695-3_17 (abstract + baseline construction as read); query tables NOT read — report §10.4 |
| §5.5 Clang poly_frommsg (Clang 15–18, -Os/-O1/-O2/-O3 -fno-vectorize; 5–10 min key leak on i7-13700H; patch 9b8d306) | PQShield post, June 2024; CVE-2024-37880 (NVD); Mozilla Bugzilla 1900430 |
| §5.6 Verifiable Decapsulation (HQC flaw unnoticed 19 months; confirmation-code construction; 12–20 bytes, ~1/3 per test, ≤3.4% overhead) | ePrint 2025/450 full version, local PDF SHA-256 eff8b519e38418143fc1065d0fef77344af639a4a815f2b05990be785182fe9f; the 12–20 byte / 1/3 / 3.4% figures verified in the full text in this build |

### §6 Code audit
| Claim | Evidence |
|---|---|
| PQClean kem.c / verify.c behaviour (dk layout, full-length verify, cmov, no input checks) | Master snapshot 8 Dec 2026, files pinned by SHA-256 recorded here: kem.c 512 `b13ab4f5185b97af5c38c740947431ca4b48ccd3f55de13c6091cca499f7df5e`, 768 `f5f3f5c8c7646479923b7a978fa963d894e020917fbe9135812691b15f21f010`, 1024 `f31b36f85e5d94c07eebccc88166e24d142b496986e5a651b63ed5ea5c97771c`; verify.c `fc0932ba7c8c8746b627f1266411cf4a9f12fa2968905458e24a5be84bcf6436`; line numbers provisional — report §10.8 |
| liboqs dispatch, no validation of its own; current main uses mlkem-native, not PQClean | liboqs `src/kem/ml_kem/kem_ml_kem_1024.c`, master 8 Dec 2026, SHA-256 87524e3176c49adc90a00f0b43e7d7796bc6c121c98aea46161cb85c9ee5b80a |
| mlkem-native decap (kem.c:403, ct_memcmp L449, J(z‖c) L451–455, cmov L458, poly_frommsg compress.c:697–728, SampleNTT equivalent sampling.c:219–258) | Commit 2760190397d9626ee2fc9e3c92d7015dc68712f4; blob SHA-1s recomputed from raw content matched GitHub API tree SHAs, 8 Dec 2026 |

### §7 Hybrid TLS
| Claim | Evidence |
|---|---|
| RFC 9954 hybrid construction (concatenated shares, fixed lengths) | RFC 9954, July 2026; local copy SHA-256 db5b9f76fa7182dd02e05e1e0640f095cb51ccc8dd035fca38d66f9189d55ad0; live fetch 8 Dec 2026, HTTP 200, same hash |
| RFC 10024 groups, code points 4588/4587/4589, wire sizes 1216/1120/64, 1249/1153/64, 1665/1665/80 | RFC 10024 §§4.1–4.3, §7; local copy SHA-256 5efcfacef53549ec4ff57450dfec28085b34cf3f34d829c541c0ddbe19230dfe; live fetch 8 Dec 2026, HTTP 200, same hash; wire sizes verified against the RFC text in this build |

### §8 Integration guidance (rule → evidence)
| Rule | Evidence |
|---|---|
| 1. Ephemeral keys for peer TLS, always | Script (e) Part 3 + log: fresh keys per query make recovery chance-level (6/32 vs expectation 7.5); RFC 10024 hybrid groups are ephemeral per handshake (§7 row above) |
| 2. Key confirmation is mandatory | Script (f) scenario 1 + log: swapped ciphertext gives different keys; transcript MAC catches it before application data flows |
| 3. Never expose the decapsulation outcome | Script (f) scenarios 2–3 + log: the log exposes one validity bit per query; retry of a rejected ciphertext returns byte-identical K̄ 5 times |
| 4. Rotation and revocation for any static key | Script (e) Parts 1–2 + log: static-key recovery needs hundreds of queries (625 oracle queries for 256 coefficients); §5.1/§5.4 cases (static-key precondition) |
| 5. Mismatch monitoring, done right | Script (e) + log (query volume is the tripwire); script (f) scenario 2 + log (never track per-ciphertext outcomes) |
| 6. Pin the implementation and verify the artefact | Script (c) + log (§7.2/§7.3 battery); script (g) + log (FO detector); script (d) binary check + log (`poly_frommsg` disassembly, verified fixed-trip loop branch) |
| 7. Run the §7.2/§7.3 checks at the boundary | Script (c) + log: 0 invalid keys accepted by clean-room, PyCryptodome 4.3.0, liboqs 0.16.0; FIPS 203 §7.2–§7.3 (§1 row above) |
| 8. Adopt the Verifiable Decapsulation shape where possible | Script (g) + log: 30/30 adversarial ciphertexts detected, round-trip passes on both implementations; ePrint 2025/450 (§5.6 row above) |
| 9. Treat a hybrid as defence in depth, not as a cure | §5.1 (wolfSSL: broken ML-KEM half yields a predictable shared secret under a static-key oracle) + RFC 10024 hybrid construction (§7 row above) |

### §9 postfiatd
| Claim | Evidence |
|---|---|
| Zero ML-KEM/Kyber/KEM in src/; Ed25519 files and lines; OpenSSL/TLS files and lines | Read-only grep of local checkout at commit 24c5487, 8 Dec 2026 |
| Finished-fingerprint binding traced (Handshake.cpp L113–142, L144–179, L203, L318; README L330–348; node identity secp256k1) | Same checkout, same date |

## Not verified (report §10)

Items 1–10 in report §10 are claims this index deliberately does not
map to evidence, because no evidence was obtained. They are not
asserted in the report.
