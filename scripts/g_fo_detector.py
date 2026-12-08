#!/usr/bin/env python3
"""(g) Missing-FO-check detector (Verifiable Decapsulation, ePrint 2025/450).

The re-encryption check in FIPS 203 Algorithm 18 step 9 is essential
for security but not for functionality: an implementation that skips it
(or compares only part of the ciphertext) still passes every ordinary
correctness test -- honest encapsulation followed by decapsulation
returns the right key. The flaw is therefore invisible to the test
matrix of the earlier pack (T1-T8) and to any round-trip suite. (The
paper's example: such a flaw in HQC's reference implementation went
unnoticed for 19 months.)

Detector: construct adversarial ciphertexts that DECRYPT to a chosen
message but FAIL re-encryption, and feed them to two implementations:
  (i)  the correct clean-room decapsulation (full FO check), and
  (ii) a deliberately neutered decapsulation with the FO check skipped
       (it returns G(m'||H(ek)) unconditionally), implemented here in
       this file as a test control.
Construction of an adversarial ciphertext: K-PKE-encrypt the chosen
message m with randomness r that is NOT the G-derived randomness
(K-PKE.Encrypt is called directly with a random r). Decryption recovers
m exactly; re-encryption derives r' = G(m||H(ek))[32:] != r, so the
re-encrypted ciphertext differs and a correct implementation rejects
with K-bar = J(z||c). The neutered implementation returns the true
shared secret K = G(m||H(ek)) -- the secret it must never release for
this input.

A second control covers the wolfSSL defect class (CVE-2026-10097):
a comparator that checks only the first 1536 bytes of an ML-KEM-1024
ciphertext. Adversarial ciphertexts differing from a valid encryption
only in bytes 1536-1567 are accepted by that comparator and rejected
by the correct one.

Detection claim: one adversarial ciphertext is enough to separate the
correct implementation from the neutered one (the neutered one returns
K_true, the correct one K-bar); the script uses 10 per parameter set
to show it is systematic, not a fluke. The paper's proposed fix --
binding a confirmation code into key derivation (K_sym := Hash(m,
code)) -- is described in the report; the code values quoted there are
slide-reported and flagged as such.

Usage: python3 g_fo_detector.py
Exit 0 iff the correct implementation rejects every adversarial
ciphertext (returning exact K-bar) AND the neutered implementation is
detected (returns K_true) on every one. Output is printed unedited.
"""
import os
import secrets
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mlkem import MLKEM, G  # noqa: E402


def decaps_neutered(M, dk, c):
    """Deliberately neutered decapsulation: the FO re-encryption check
    (FIPS 203 Alg. 18 steps 8-10) is SKIPPED. Returns G(m'||H(ek))
    unconditionally. Test control only -- never ship this."""
    k = M.k
    dk_pke = dk[:384 * k]
    h = dk[768 * k + 32:768 * k + 64]
    m_prime = M._kpke_decrypt(dk_pke, c)
    return G(m_prime + h)[:32]


def decaps_partial_compare(M, dk, c, compare_len):
    """Decapsulation with a truncated ciphertext comparison (wolfSSL
    defect class). Test control only."""
    k = M.k
    dk_pke = dk[:384 * k]
    ek_pke = dk[384 * k:768 * k + 32]
    h = dk[768 * k + 32:768 * k + 64]
    from mlkem import J
    z = dk[768 * k + 64:768 * k + 96]
    m_prime = M._kpke_decrypt(dk_pke, c)
    g = G(m_prime + h)
    K_prime, r_prime = g[:32], g[32:]
    c_prime = M._kpke_encrypt(ek_pke, m_prime, r_prime)
    if c[:compare_len] != c_prime[:compare_len]:
        K_prime = J(z + c)
    return K_prime


def main(argv):
    print("Missing-FO-check detector (adversarial ciphertexts that decrypt "
          "to a chosen message but fail re-encryption)")
    all_ok = True
    for param in (512, 768, 1024):
        M = MLKEM(param)
        ek, dk = M.keygen_internal(bytes(range(32)), bytes([0xA5] * 32))
        h = dk[768 * M.k + 32:768 * M.k + 64]
        correct_ok = neutered_detected = 0
        n = 10
        for i in range(n):
            m = bytes([i + 1]) * 32
            r_wrong = secrets.token_bytes(32)
            c_adv = M._kpke_encrypt(ek, m, r_wrong)
            # sanity: the adversarial ct really does decrypt to m
            m_dec = M._kpke_decrypt(dk[:384 * M.k], c_adv)
            assert m_dec == m, "adversarial ct does not decrypt to m"
            K_true = G(m + h)[:32]
            K_correct = M.decaps_internal(dk, c_adv)
            K_bar = M.rejection_key(dk, c_adv)
            K_neut = decaps_neutered(M, dk, c_adv)
            if K_correct == K_bar and K_correct != K_true:
                correct_ok += 1
            else:
                print("  ML-KEM-%d adv %d: CORRECT impl failed to reject" % (param, i))
                all_ok = False
            if K_neut == K_true:
                neutered_detected += 1
            else:
                print("  ML-KEM-%d adv %d: neutered impl did NOT return K_true" % (param, i))
                all_ok = False
        print("ML-KEM-%d: adversarial cts=%d, correct impl rejected with "
              "exact K-bar=%d, neutered impl returned K_true (DETECTED)=%d"
              % (param, n, correct_ok, neutered_detected))
        # ordinary round-trip still passes on BOTH (why the flaw is invisible)
        K, c = M.encaps_internal(ek, bytes([0x77] * 32))
        rt_correct = M.decaps_internal(dk, c) == K
        rt_neut = decaps_neutered(M, dk, c) == K
        print("  round-trip control: correct impl=%s, neutered impl=%s "
              "(both pass -- the skipped check is invisible to "
              "correctness tests)" % (rt_correct, rt_neut))
        if not (rt_correct and rt_neut):
            all_ok = False

    # wolfSSL partial-comparison control (ML-KEM-1024, bytes 1536-1567)
    M = MLKEM(1024)
    ek, dk = M.keygen_internal(bytes(range(32)), bytes([0xA5] * 32))
    K, c = M.encaps_internal(ek, bytes([0x33] * 32))
    tail_hits = 0
    for pos in range(1536, 1568):
        c_mod = bytearray(c)
        c_mod[pos] ^= 0x01
        c_mod = bytes(c_mod)
        if decaps_partial_compare(M, dk, c_mod, 1536) == K:
            tail_hits += 1
    print("ML-KEM-1024 partial-compare (first 1536 bytes) control: "
          "tail mutations accepted=%d/32 (correct full-length "
          "comparator accepts 0/32 -- see script (b))" % tail_hits)
    if tail_hits == 0:
        print("  DETECTOR FAILURE: partial comparator accepted no tail mutation")
        all_ok = False
    print("RESULT: %s" % ("PASS" if all_ok else "FAIL"))
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
