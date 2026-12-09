# ML-KEM Implicit-Rejection Assessment Delta

Decapsulation failure modes, input validation, timing, and
key-mismatch analysis for ML-KEM (FIPS 203), with runnable scripts.

## What this is

A design assessment with runnable analysis of ML-KEM implicit
rejection — the mechanism by which a failed decapsulation returns a
pseudorandom key instead of an error. It covers what implicit
rejection guarantees, where exactly it has failed in shipping
implementations in 2023–2026, what callers and integrators must do to
keep it working, and what it means for a distributed ledger adopting
ML-KEM in hybrid peer TLS (RFC 9954 / RFC 10024).

It is a delta on an earlier test pack
([pftl-mlkem-implicit-rejection-pack](https://github.com/araupooo/pftl-mlkem-implicit-rejection-pack),
102 PASS / 18 N/A, 4 Dec 2026): it proves the things that pack left
open (byte-exact reject-path values, every-byte mutation sweep,
timing, key-mismatch cost, caller misuse, a missing-FO-check
detector) and cites that pack's results by reference instead of
re-proving them.

## Headline results (measured 8 Dec 2026)

| Check | Result |
|---|---|
| Byte-exact KAT verification, accept + reject paths | 9,720 checks, 0 failed |
| Tail-mutation sweep, every byte position | 3,424 / 3,424 rejected; 0 accepted |
| §7.2/§7.3 input-check battery | 0 invalid keys accepted (clean-room, PyCryptodome 4.3.0, liboqs 0.16.0) |
| Accept-vs-reject timing | No measurable difference (liboqs medians identical; 95% CIs include zero) |
| Key-mismatch probe (CPA) | 256/256 secret coefficients recovered, 625 oracle queries total (624 recovery + 1 baseline), 2.438 recovery queries/coefficient vs Huffman bound 2.375 |
| Key-mismatch probe (CCA / ephemeral) | Oracle blind under FO; chance-level (6/32, expected 7.5) with fresh keys per query |
| Missing-FO-check detector | 30/30 adversarial ciphertexts detected; round-trip tests pass on both correct and neutered implementations |

## Contents

- `assessment-report.md` — the full assessment: FIPS 203 mechanism
  restated with exact algorithm steps and section citations,
  implicit-vs-explicit rejection comparison, one worked failure-mode
  section per case (wolfSSL FO comparison, KyberSlash, RUSTSEC-2026-0585,
  Shao et al. key-mismatch attacks, Clang poly_frommsg,
  Verifiable Decapsulation), liboqs/PQClean/mlkem-native code audit,
  hybrid-TLS context, integration guidance for a ledger adopting
  ML-KEM in hybrid peer TLS, and a postfiatd integration section
  grounded in a read-only inspection of the postfiatd checkout.
- `scripts/` — runnable analysis scripts (a)–(g) with unedited output
  logs in `scripts/outputs/`:
  - (a) `a_kat_verify.py` — clean-room ML-KEM harness (FIPS 203
    Alg. 18) verified byte-exact against ACVP, Wycheproof, and KAT
    vectors on accept AND reject paths (exact K̄ = J(z‖c)).
  - (b) `b_tail_mutation_sweep.py` — every-byte-position mutation
    sweep + neutered-comparator controls.
  - (c) `c_input_check_battery.py` — §7.2/§7.3 input-check battery.
  - (d) `d_timing.py` — accept-vs-reject timing + compiled-artefact
    check of `poly_frommsg`.
  - (e) `e_kma_probe.py` — lab key-mismatch probe (Huffman-bound
    baseline comparison).
  - (f) `f_caller_misuse.py` — three caller-misuse transcripts.
  - (g) `g_fo_detector.py` — missing-FO-check detector.
  - `mlkem.py` — the clean-room implementation (stdlib only).
  - `run_all.sh` — runs (a)–(g) in order, then the PyCryptodome
    cross-check and the binary-checker fixture test (9 sections
    total; see `fresh-clone-repro.md` §2).
  - `pycryptodome_crosscheck.py` — byte-exact cross-check of the
    harness against PyCryptodome 4.3.0 (runs as a section of
    `run_all.sh`; needs PyCryptodome installed, see
    `fresh-clone-repro.md` §3).
  - `binary-check/run_mlkem_native.c` — driver for the optional
    binary check in script (d); the binary itself is built from the
    pinned mlkem-native commit (see `fresh-clone-repro.md` §4).
- `claim-evidence-index.md` — every substantive claim mapped to its
  runnable script + unedited output, or to its pinned primary source.
- `fresh-clone-repro.md` — exact reproduction steps from a fresh
  clone, with expected outputs and dependency versions.
- `vectors/` — the vendored test vectors (ACVP, Wycheproof, KAT)
  with `SHA256SUMS.txt`.
- `index.html` — headline results page.

## Reproduce

```sh
cd scripts
set -o pipefail
sh run_all.sh 2>&1 | tee outputs/run_all.log
```

(`set -o pipefail` matters: without it, `tee`'s exit status masks a
suite failure.)

See `fresh-clone-repro.md` for the exact expected outputs,
environment, and the optional PyCryptodome / liboqs installs.
Python 3.11+ standard library only for the core suite; no network
access needed after cloning.

## Evidence standard

Every claim is backed by a runnable script and its unedited output,
or by a cited primary source. Anything that could not be verified is
listed in §10 of the report and is not asserted. Claims carry
[FAKTA] / [ESTIMASI] / [ANALISIS] labels throughout.
