#!/usr/bin/env python3
"""PyCryptodome cross-check for the clean-room ML-KEM harness.

The harness in mlkem.py was written directly from FIPS 203 Algorithms
5-18. This script verifies it byte-exact against PyCryptodome 4.3.0 on
all three parameter sets, so the harness's measurements do not rest on
a single implementation:

  1. Key generation from fixed seeds (d = 00..1f, z = a5*32): the
     clean-room ek/dk must equal PyCryptodome's ek / expanded_dk for
     the same seed (PyCryptodome takes seed = d||z).
  2. Cross-encapsulation, clean-room -> PyCryptodome: the clean-room
     encapsulates with PyCryptodome's ek; PyCryptodome decapsulates
     the ciphertext and must return the same shared secret.
  3. Cross-encapsulation, PyCryptodome -> clean-room: PyCryptodome
     encapsulates; the clean-room decapsulates and must return the
     same shared secret.

One real bug was found and fixed by this cross-check during the build:
the first SampleNTT squeezed hashlib.shake_128().digest(3) repeatedly,
which returns the same first 3 bytes on every call; only the
independent implementation caught it (the harness still round-tripped
with the bug). That is why the cross-check is a script with its own
unedited log, not a one-off run.

Usage: python3 pycryptodome_crosscheck.py
Requires PyCryptodome >= 4.3.0; when it is not importable the script
prints SKIP and exits 0 (the cross-check is optional -- the core
suite in run_all.sh does not need it). Output is printed unedited.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mlkem import MLKEM  # noqa: E402


def main(argv):
    print("PyCryptodome cross-check for the clean-room ML-KEM harness")
    try:
        from Crypto.PublicKey import MLKEM as PCMLKEM
    except Exception as e:  # noqa: BLE001
        print("PyCryptodome not importable: %s" % e)
        print("RESULT: SKIP (PyCryptodome not importable)")
        return 0
    try:
        import Crypto
        print("PyCryptodome version: %s" % Crypto.__version__)
    except Exception:  # noqa: BLE001
        pass
    passed = failed = 0

    def check(label, cond):
        nonlocal passed, failed
        print("  [%s] %s" % ("PASS" if cond else "FAIL", label))
        if cond:
            passed += 1
        else:
            failed += 1

    for param in (512, 768, 1024):
        M = MLKEM(param)
        d = bytes(range(32))
        z = bytes([0xA5] * 32)
        ek, dk = M.keygen_internal(d, z)
        ps = getattr(PCMLKEM.ParamSet, "ML_KEM_%d" % param)
        pc = PCMLKEM.construct(param_set=ps, seed=d + z)
        check("ML-KEM-%d keygen ek byte-exact (seed d=00..1f, z=a5*32)"
              % param, pc.ek == ek)
        check("ML-KEM-%d keygen dk byte-exact" % param,
              bytes(pc.expanded_dk) == dk)
        # Cross-encapsulation, clean-room -> PyCryptodome.
        m = bytes([0x5A] * 32)
        K1, c1 = M.encaps_internal(ek, m)
        check("ML-KEM-%d clean-room encaps -> PyCryptodome decaps, same K"
              % param, pc._decaps(c1) == K1)
        # Cross-encapsulation, PyCryptodome -> clean-room.
        K2, c2 = pc.public_key()._encaps()
        check("ML-KEM-%d PyCryptodome encaps -> clean-room decaps, same K"
              % param, M.decaps_internal(dk, c2) == K2)
    print("checks passed: %d" % passed)
    print("checks failed: %d" % failed)
    print("RESULT: %s" % ("PASS" if failed == 0 else "FAIL"))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
