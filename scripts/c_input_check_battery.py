#!/usr/bin/env python3
"""(c) FIPS 203 section 7.2 / 7.3 input-check battery.

Corpus: Wycheproof ML-KEM vectors (c2sp/wycheproof, testvectors_v1/):
  - mlkem_{512,768,1024}_encaps_test.json: encapsulation tests. The
    ModulusOverflow groups hold encapsulation keys with coefficients
    not reduced modulo q; the main groups hold further invalid keys
    ("Public key not reduced" and similar comments).
  - mlkem_{512,768,1024}_semi_expanded_decaps_test.json: decapsulation
    validation tests (wrong-length ciphertexts, tampered decapsulation
    keys, and the "last byte of c1 zeroed" strcmp/FO cases).
  - mlkem_{512,768,1024}_test.json: full decapsulation tests, including
    the MalleableCiphertext group (modified ciphertexts; implicit
    rejection must fire) and invalid cases such as "Private key too
    short".

Implementations under test:
  1. clean-room model in this pack (mlkem.py): check_encaps_key (7.2:
     type + modulus) and check_decaps_inputs / check_decaps_key (7.3:
     type + hash).
  2. PyCryptodome (if importable): construct(ek=...) + _encaps(); a
     "reject" is an exception; anything else counts as acceptance.
  3. liboqs via liboqs-python (if importable): KeyEncapsulation
     .encap_secret(ek) with the candidate ek; an exception counts as
     rejection. (encap_secret returns (ct, ss) on accept and raises on
     reject. The earlier version of this battery called a nonexistent
     .encaps method, so every call raised AttributeError and the
     liboqs "0 accepted" column was vacuous; this version uses the
     real API and gates on a valid-key control -- every valid ek must
     be accepted by liboqs, or the liboqs column is not trusted.)

For every invalid vector the battery records, per implementation and
per parameter set, whether the key was accepted or rejected, in the
RUSTSEC-2026-0585 reporting format (invalid encapsulation keys
accepted, invalid decapsulation keys accepted). A conforming
implementation must accept 0 invalid keys. The battery also verifies
that every VALID vector still passes (no false rejections).

Usage: python3 c_input_check_battery.py [--vectors DIR]
Exit 0 iff the clean-room checks accept 0 invalid keys and reject 0
valid keys AND the liboqs valid-key control passes (every valid ek
accepted by liboqs when liboqs is importable). PyCryptodome / liboqs
invalid-key acceptances are reported, not gated: their acceptance of
an invalid key is a finding about that library, not a failure of this
script. Output is printed unedited.
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mlkem import MLKEM  # noqa: E402

VENV_HINT = ("PyCryptodome / liboqs are optional here; they are exercised "
             "when importable (e.g. under the earlier pack's venv).")


def load(vdir, name):
    with open(os.path.join(vdir, name)) as f:
        return json.load(f)


def try_imports():
    mods = {}
    try:
        from Crypto.PublicKey import MLKEM as PCMLKEM
        mods["pycryptodome"] = PCMLKEM
    except Exception as e:  # noqa: BLE001
        print("PyCryptodome not importable: %s" % e)
    try:
        import oqs
        mods["liboqs"] = oqs
    except Exception as e:  # noqa: BLE001
        print("liboqs-python not importable: %s" % e)
    return mods


def pycryptodome_encaps_accepts(PCMLKEM, param, ek):
    ps = {"ML_KEM_512": PCMLKEM.ParamSet.ML_KEM_512,
          "ML_KEM_768": PCMLKEM.ParamSet.ML_KEM_768,
          "ML_KEM_1024": PCMLKEM.ParamSet.ML_KEM_1024}["ML_KEM_%d" % param]
    try:
        pub = PCMLKEM.construct(param_set=ps, ek=ek)
        pub._encaps()
        return True
    except Exception:
        return False


def liboqs_encaps_accepts(kem, ek):
    """True iff liboqs accepts the candidate ek: encap_secret(ek)
    returns (ct, ss) on accept and raises on reject."""
    try:
        kem.encap_secret(ek)
        return True
    except Exception:
        return False


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--vectors", default=None)
    args = ap.parse_args(argv)
    here = os.path.dirname(os.path.abspath(__file__))
    vdir = args.vectors
    if vdir is None:
        for cand in (os.path.join(here, "..", "vectors"),
                     os.path.join(here, "..", "..", "sources", "vectors")):
            if os.path.isdir(cand):
                vdir = cand
                break
    print("FIPS 203 section 7.2 / 7.3 input-check battery")
    # Never print an absolute workspace path: show the vectors dir
    # relative to this script (default: ../vectors), or just its
    # basename when it lives outside the pack tree.
    _abs = os.path.abspath(vdir)
    _root = os.path.dirname(os.path.abspath(here))
    shown = (os.path.relpath(_abs, os.path.abspath(here))
             if _abs == _root or _abs.startswith(_root + os.sep)
             else os.path.basename(_abs))
    print("vectors dir: %s" % shown)
    mods = try_imports()
    print(VENV_HINT)

    summary = {}
    liboqs_control_ok = True
    for param in (512, 768, 1024):
        M = MLKEM(param)
        row = {"invalid_ek": 0, "cleanroom_accept_invalid_ek": 0,
               "pycrypto_accept_invalid_ek": 0, "liboqs_accept_invalid_ek": 0,
               "valid_ek": 0, "cleanroom_reject_valid_ek": 0,
               "liboqs_accept_valid_ek": 0,
               "invalid_dk": 0, "cleanroom_accept_invalid_dk": 0,
               "valid_decaps": 0, "cleanroom_wrong_decaps": 0,
               "malleable_rejected": 0, "malleable_not_rejected": 0}
        # One liboqs KEM object per parameter set, reused for every
        # candidate ek (creating it per call would dominate runtime).
        liboqs_kem = None
        if "liboqs" in mods:
            try:
                liboqs_kem = mods["liboqs"].KeyEncapsulation("ML-KEM-%d" % param)
            except Exception as e:  # noqa: BLE001
                print("liboqs ML-KEM-%d unavailable: %s" % (param, e))
        # ---- encapsulation-key checks (7.2) ----
        enc = load(vdir, "wycheproof-mlkem_%d_encaps_test.json" % param)
        for g in enc["testGroups"]:
            for t in g["tests"]:
                ek = bytes.fromhex(t["ek"])
                ok, _ = M.check_encaps_key(ek)
                if t.get("result") == "invalid":
                    row["invalid_ek"] += 1
                    if ok:
                        row["cleanroom_accept_invalid_ek"] += 1
                        print("  CLEANROOM ACCEPTED invalid ek %d tc%d "
                              "flags=%s comment=%s" %
                              (param, t["tcId"], t.get("flags"),
                               t.get("comment", "")[:80]))
                    if "pycryptodome" in mods and \
                            pycryptodome_encaps_accepts(mods["pycryptodome"], param, ek):
                        row["pycrypto_accept_invalid_ek"] += 1
                    if liboqs_kem is not None and \
                            liboqs_encaps_accepts(liboqs_kem, ek):
                        row["liboqs_accept_invalid_ek"] += 1
                else:
                    row["valid_ek"] += 1
                    if not ok:
                        row["cleanroom_reject_valid_ek"] += 1
                    # Valid-key control: liboqs MUST accept every valid
                    # ek. If it rejects valid keys, the "0 invalid
                    # accepted" column is vacuous (a broken wrapper
                    # rejects everything) and the liboqs measurement
                    # is not trusted.
                    if liboqs_kem is not None and \
                            liboqs_encaps_accepts(liboqs_kem, ek):
                        row["liboqs_accept_valid_ek"] += 1
        if liboqs_kem is not None:
            liboqs_kem.free()
            if row["liboqs_accept_valid_ek"] != row["valid_ek"]:
                liboqs_control_ok = False
                print("  LIBOQS CONTROL FAILURE ML-KEM-%d: valid eks "
                      "accepted %d/%d (must be all)"
                      % (param, row["liboqs_accept_valid_ek"],
                         row["valid_ek"]))
            else:
                print("  liboqs valid-key control ML-KEM-%d: %d/%d valid "
                      "eks accepted" % (param,
                                        row["liboqs_accept_valid_ek"],
                                        row["valid_ek"]))
        # ---- decapsulation-key / ciphertext checks (7.3) ----
        semi = load(vdir, "wycheproof-mlkem_%d_semi_expanded_decaps_test.json" % param)
        for g in semi["testGroups"]:
            for t in g["tests"]:
                dk = bytes.fromhex(t["dk"])
                c = bytes.fromhex(t["c"])
                ok, reason = M.check_decaps_inputs(dk, c)
                if t.get("result") == "invalid":
                    row["invalid_dk"] += 1
                    if ok:
                        row["cleanroom_accept_invalid_dk"] += 1
                        print("  CLEANROOM ACCEPTED invalid dk/ct %d tc%d "
                              "comment=%s" % (param, t["tcId"],
                                              t.get("comment", "")[:80]))
                else:
                    K = M.decaps_internal(dk, c)
                    row["valid_decaps"] += 1
                    if K.hex() != t["K"].lower():
                        row["cleanroom_wrong_decaps"] += 1
        # ---- full decapsulation tests: valid + malleable ct ----
        full = load(vdir, "wycheproof-mlkem_%d_test.json" % param)
        for g in full["testGroups"]:
            for t in g["tests"]:
                if "MalleableCiphertext" in (t.get("flags") or []):
                    seed = bytes.fromhex(t["seed"])
                    _, dk = M.keygen_internal(seed[:32], seed[32:64])
                    c = bytes.fromhex(t["c"])
                    K = M.decaps_internal(dk, c)
                    # The file's K for a malleable test is the REJECTION
                    # value J(z||c) (verified: file K == J(z||c) for
                    # tc194 in all three sets). Rejection fired iff
                    # K == J(z||c) == file K.
                    if K == M.rejection_key(dk, c) and K.hex() == t["K"].lower():
                        row["malleable_rejected"] += 1
                    else:
                        row["malleable_not_rejected"] += 1
                        print("  MALLEABLE ct NOT rejected %d tc%d" %
                              (param, t["tcId"]))
        summary[param] = row
        print("ML-KEM-%d: invalid_ek=%d cleanroom_accepted=%d "
              "pycryptodome_accepted=%d liboqs_accepted=%d | valid_ek=%d "
              "cleanroom_false_reject=%d liboqs_accept_valid=%d | "
              "invalid_dk/ct=%d "
              "cleanroom_accepted=%d valid_decaps=%d wrong=%d | "
              "malleable rejected=%d not_rejected=%d"
              % (param, row["invalid_ek"], row["cleanroom_accept_invalid_ek"],
                 row["pycrypto_accept_invalid_ek"], row["liboqs_accept_invalid_ek"],
                 row["valid_ek"], row["cleanroom_reject_valid_ek"],
                 row["liboqs_accept_valid_ek"],
                 row["invalid_dk"], row["cleanroom_accept_invalid_dk"],
                 row["valid_decaps"], row["cleanroom_wrong_decaps"],
                 row["malleable_rejected"], row["malleable_not_rejected"]))
    cleanroom_ok = all(
        r["cleanroom_accept_invalid_ek"] == 0 and
        r["cleanroom_accept_invalid_dk"] == 0 and
        r["cleanroom_reject_valid_ek"] == 0 and
        r["cleanroom_wrong_decaps"] == 0 and
        r["malleable_not_rejected"] == 0
        for r in summary.values())
    ok = cleanroom_ok and liboqs_control_ok
    print("RESULT: %s (clean-room checks%s)"
          % ("PASS" if ok else "FAIL",
             "" if liboqs_control_ok else "; liboqs valid-key control FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
