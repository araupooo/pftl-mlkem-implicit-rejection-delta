#!/usr/bin/env python3
"""(b) Tail-mutation sweep: mutate EVERY byte position of a valid
ciphertext and assert each mutation triggers implicit rejection.

For each parameter set (ML-KEM-512/768/1024) a fresh keypair is generated
from fixed seeds, one message is encapsulated, and then for every byte
position i of the ciphertext (768 / 1088 / 1568 positions) the low bit of
that byte is flipped. For each mutated ciphertext the harness asserts:
  - decapsulation returns K' == J(z||c_mod) exactly (FIPS 203 Alg. 18
    steps 7, 9-10), and
  - K' != K_valid.
Any acceptance (K' == K_valid) is a FINDING and fails the sweep: with a
correct deterministic FO check an acceptance is impossible -- if the
flip leaves the decrypted message unchanged, re-encryption is
deterministic in (m', r') with r' = G(m'||H(ek)), so it reproduces the
ORIGINAL ciphertext, not the flipped one, and the comparison rejects;
if the flip changes the message, the re-encryption differs wholesale.
(The earlier version of this script claimed a flip could leave the
message unchanged AND re-encrypt to the modified ciphertext; that
contradicts deterministic re-encryption and is wrong.) Any K' that is
neither J(z||c_mod) nor K_valid is reported as WRONG and also fails.

Detector control (wolfSSL defect class, CVE-2026-10097 / CVE-2026-6330):
the same sweep is run against a deliberately neutered comparator that
compares only the first 1536 bytes of an ML-KEM-1024 ciphertext
(the AVX2 unchecked tail, bytes 1536-1567) and one that compares only
the first half (the NEON defect class). The sweep must flag acceptances
in the unchecked tail for the neutered comparators and none for the
correct one -- proving the sweep detects this defect class. Both
controls are gated: if a neutered comparator accepts no tail mutation,
the detector is broken and the sweep FAILS. The neutered comparators
are implemented here, in this file, as test controls; they are not
shipped as implementations.

Usage: python3 b_tail_mutation_sweep.py [--positions MODE]
  MODE: all (default) | ends (first/last 8 bytes only, quick check)
Exit 0 iff the correct implementation rejects at every position AND
both neutered controls are detected (each accepts tail mutations).
Output is printed unedited.
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mlkem import MLKEM, J  # noqa: E402


def decaps_with_comparator(M, dk, c, compare_len=None):
    """Decaps_internal with a replaceable ciphertext comparison length.

    compare_len=None means the full-length comparison of FIPS 203 Alg. 18
    step 9. An integer truncates the comparison to that many leading bytes
    (the neutered-comparator controls).
    """
    from mlkem import G
    k = M.k
    dk_pke = dk[:384 * k]
    ek_pke = dk[384 * k:768 * k + 32]
    h = dk[768 * k + 32:768 * k + 64]
    z = dk[768 * k + 64:768 * k + 96]
    m_prime = M._kpke_decrypt(dk_pke, c)
    g = G(m_prime + h)
    K_prime, r_prime = g[:32], g[32:]
    K_bar = J(z + c)
    c_prime = M._kpke_encrypt(ek_pke, m_prime, r_prime)
    if compare_len is None:
        reject = (c != c_prime)
    else:
        reject = (c[:compare_len] != c_prime[:compare_len])
    if reject:
        K_prime = K_bar
    return K_prime, (not reject)


def flip(data, index):
    b = bytearray(data)
    b[index] ^= 0x01
    return bytes(b)


def sweep_param(param, positions, out):
    M = MLKEM(param)
    d = bytes(range(32))
    z = bytes([0xA5] * 32)
    ek, dk = M.keygen_internal(d, z)
    m = bytes([0x5A] * 32)
    K, c = M.encaps_internal(ek, m)
    if positions == "ends":
        idxs = list(range(8)) + list(range(len(c) - 8, len(c)))
    else:
        idxs = list(range(len(c)))
    rejected = 0
    accepted = []   # (pos, K') -- genuine accepts, mechanism in report
    wrong = []      # (pos, reason) -- K' neither K-bar nor K_valid
    for i in idxs:
        c_mod = flip(c, i)
        K_rej, was_accepted = decaps_with_comparator(M, dk, c_mod)
        if was_accepted:
            accepted.append((i, K_rej.hex()))
        elif K_rej == M.rejection_key(dk, c_mod) and K_rej != K:
            rejected += 1
        else:
            wrong.append((i, "K' != J(z||c) and K' != K_valid"))
    print("ML-KEM-%d: ct_len=%d positions tested=%d rejected=%d "
          "accepted=%d wrong=%d" %
          (param, len(c), len(idxs), rejected, len(accepted), len(wrong)))
    for pos, kval in accepted:
        print("  FINDING: correct comparator ACCEPTED position %d: K'=%s "
              "(impossible for a correct deterministic FO check -- see "
              "module docstring)" % (pos, kval))
    for pos, reason in wrong:
        print("  WRONG position %d: %s" % (pos, reason))
    out["correct"] = (rejected, accepted, wrong)
    out["ct_len"] = len(c)

    # --- neutered-comparator controls (detector proof) ---
    for name, cmp_len in (("AVX2-tail-1536", 1536),
                          ("NEON-half", len(c) // 2)):
        if param != 1024 and name == "AVX2-tail-1536":
            continue
        det_accepted = []
        for i in idxs:
            c_mod = flip(c, i)
            _, was_accepted = decaps_with_comparator(M, dk, c_mod,
                                                     compare_len=cmp_len)
            if was_accepted:
                det_accepted.append(i)
        tail = [i for i in det_accepted if i >= cmp_len]
        print("  CONTROL %s ML-KEM-%d: accepted positions=%d, of which in "
              "unchecked tail (>=%d): %d (first 5: %s)"
              % (name, param, len(det_accepted), cmp_len, len(tail),
                 tail[:5]))
        out[name] = det_accepted
    return rejected, accepted, wrong


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--positions", choices=["all", "ends"], default="all")
    args = ap.parse_args(argv)
    print("Tail-mutation sweep: every byte position, low bit flipped")
    print("Correct comparator: full-length FIPS 203 Alg. 18 step 9")
    all_ok = True
    for param in (512, 768, 1024):
        out = {}
        rejected, accepted, wrong = sweep_param(param, args.positions, out)
        if wrong:
            all_ok = False
        # An acceptance by the CORRECT comparator is impossible for a
        # correct deterministic FO check (see module docstring) -- it
        # is a finding, not a tolerated outcome.
        if accepted:
            print("  FINDING: correct comparator accepted %d positions "
                  "on ML-KEM-%d -- the FO check is broken" %
                  (len(accepted), param))
            all_ok = False
        # detector proof: the AVX2 control (1024) must accept tail flips
        if param == 1024:
            tail_accepts = [i for i in out.get("AVX2-tail-1536", [])
                            if i >= 1536]
            if not tail_accepts:
                print("  DETECTOR FAILURE: AVX2 control accepted no tail "
                      "mutation -- the sweep would not catch CVE-2026-10097")
                all_ok = False
            else:
                print("  DETECTOR OK: AVX2 control accepts %d tail mutations "
                      "(bytes 1536-1567); correct comparator accepts none "
                      "there" % len(tail_accepts))
        # detector proof: the NEON half-comparator control must accept
        # tail flips on every parameter set (its unchecked tail is
        # bytes len(c)//2..len(c)-1); otherwise the sweep would not
        # catch the CVE-2026-6330 defect class.
        half = out["ct_len"] // 2
        neon_tail = [i for i in out.get("NEON-half", []) if i >= half]
        if not neon_tail:
            print("  DETECTOR FAILURE: NEON control accepted no tail "
                  "mutation on ML-KEM-%d -- the sweep would not catch "
                  "CVE-2026-6330" % param)
            all_ok = False
        else:
            print("  DETECTOR OK: NEON control accepts %d tail mutations "
                  "on ML-KEM-%d (unchecked tail starts at byte %d)"
                  % (len(neon_tail), param, half))
    print("RESULT: %s" % ("PASS" if all_ok else "FAIL"))
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
