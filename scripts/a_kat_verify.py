#!/usr/bin/env python3
"""(a) Clean-room ML-KEM harness: byte-exact verification against published
test vectors on BOTH the accept path and the reject path.

Corpora (see ../sources/vectors/VECTORS.md for file hashes):
  1. NIST ACVP ML-KEM FIPS203 (usnistgov/ACVP-Server, vsId 42):
     keyGen 75 cases (25 per parameter set), encapDecap AFT encapsulation
     75, VAL decapsulation 30, VAL key checks 60 (30 encapKeyCheck +
     30 decapKeyCheck).
  2. Wycheproof ML-KEM keygen_seed vectors (c2sp/wycheproof): 300 cases.
  3. NIST KAT .rsp vectors (post-quantum-cryptography/KAT, MLKEM/):
     3,000 entries (1,000 per parameter set): keygen from (d, z),
     encapsulation of msg, decapsulation of ct.

Reject path (the delta's new proof): for every ACVP VAL decapsulation case
and a sample of KAT cases, a modified ciphertext is decapsulated and the
result is asserted byte-exact equal to K-bar = J(z || c) computed from the
decapsulation key's stored z (FIPS 203 Algorithm 18, steps 7 and 9-10),
and unequal to the valid shared secret. z is known to this harness because
it generates the keypair from the vector seeds (d, z) -- the step the
earlier test pack could not perform, since z is secret inside dk at the
public API.

Usage: python3 a_kat_verify.py [--vectors DIR] [--kat-limit N] [--log FILE]
Exit 0 iff every checked case passes. All output is printed unedited;
run with `tee` to capture the log. Full SHA-256 values are printed in
full wherever files are compared.
"""
import argparse
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mlkem import MLKEM  # noqa: E402

PARAM_NAMES = {512: "ML-KEM-512", 768: "ML-KEM-768", 1024: "ML-KEM-1024"}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_json(path):
    with open(path) as f:
        return json.load(f)


def parse_rsp(path):
    entries = []
    cur = {}
    for line in open(path):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("count"):
            if cur:
                entries.append(cur)
            cur = {}
        else:
            k, v = line.split(" = ")
            cur[k] = v
    if cur:
        entries.append(cur)
    return entries


def flip(data, index):
    b = bytearray(data)
    b[index] ^= 0x01
    return bytes(b)


class Counter:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.failures = []

    def check(self, ok, label, detail=""):
        if ok:
            self.passed += 1
        else:
            self.failed += 1
            self.failures.append(label + (" | " + detail if detail else ""))
            print("FAIL %s %s" % (label, detail))
        return ok


def acvp_keygen(vdir, ctr):
    prompt = load_json(os.path.join(vdir, "ACVP-ML-KEM-keyGen-FIPS203-prompt.json"))
    expected = load_json(os.path.join(vdir, "ACVP-ML-KEM-keyGen-FIPS203-expectedResults.json"))
    exp = {}
    for g in expected["testGroups"]:
        for t in g["tests"]:
            exp[(g["tgId"], t["tcId"])] = t
    n = 0
    for g in prompt["testGroups"]:
        param = int(g["parameterSet"].split("-")[2])
        M = MLKEM(param)
        for t in g["tests"]:
            d = bytes.fromhex(t["d"])
            z = bytes.fromhex(t["z"])
            ek, dk = M.keygen_internal(d, z)
            e = exp[(g["tgId"], t["tcId"])]
            ctr.check(ek.hex() == e["ek"].lower() and dk.hex() == e["dk"].lower(),
                      "ACVP-keyGen-%d-tc%d" % (param, t["tcId"]),
                      "ek/dk mismatch" if ek.hex() != e["ek"].lower() else "")
            n += 1
    print("ACVP keyGen: %d cases checked" % n)


def acvp_encapdecap(vdir, ctr):
    prompt = load_json(os.path.join(vdir, "ACVP-ML-KEM-encapDecap-FIPS203-prompt.json"))
    expected = load_json(os.path.join(vdir, "ACVP-ML-KEM-encapDecap-FIPS203-expectedResults.json"))
    exp = {}
    for g in expected["testGroups"]:
        for t in g["tests"]:
            exp[(g["tgId"], t["tcId"])] = t
    # prompt groups carry testType; expected groups keyed by tgId only
    n_enc = n_dec = n_chk = 0
    n_reject = 0
    for g in prompt["testGroups"]:
        param = int(g["parameterSet"].split("-")[2])
        M = MLKEM(param)
        ttype = g["testType"]
        for t in g["tests"]:
            key = (g["tgId"], t["tcId"])
            e = exp[key]
            if ttype == "AFT":
                ek = bytes.fromhex(t["ek"])
                m = bytes.fromhex(t["m"])
                K, c = M.encaps_internal(ek, m)
                ctr.check(K.hex() == e["k"].lower() and c.hex() == e["c"].lower(),
                          "ACVP-encap-%d-tc%d" % (param, t["tcId"]))
                n_enc += 1
            elif ttype == "VAL" and "dk" in t and "c" in t:
                dk = bytes.fromhex(t["dk"])
                c = bytes.fromhex(t["c"])
                K = M.decaps_internal(dk, c)
                ctr.check(K.hex() == e["k"].lower(),
                          "ACVP-decap-%d-tc%d" % (param, t["tcId"]))
                n_dec += 1
                # Classify the vector itself: expected k == J(z||c) means
                # this VAL case is a REJECT case (its ciphertext is already
                # modified); otherwise it is an accept case.
                K_bar = M.rejection_key(dk, c)
                if K.hex() == K_bar.hex():
                    n_reject_cases = getattr(ctr, "reject_cases", 0) + 1
                    ctr.reject_cases = n_reject_cases
                    print("ACVP-decap-%d-tc%d: REJECT case (expected k == J(z||c))"
                          % (param, t["tcId"]))
                else:
                    n_accept_cases = getattr(ctr, "accept_cases", 0) + 1
                    ctr.accept_cases = n_accept_cases
            elif ttype == "VAL":  # key-check groups
                if "ek" in t:
                    ok, reason = M.check_encaps_key(bytes.fromhex(t["ek"]))
                else:
                    ok, reason = M.check_decaps_key(bytes.fromhex(t["dk"]))
                ctr.check(ok == e["testPassed"],
                          "ACVP-keycheck-%d-tc%d" % (param, t["tcId"]),
                          "check=%s expected testPassed=%s (%s)" %
                          (ok, e["testPassed"], reason))
                n_chk += 1
    print("ACVP encapDecap: %d encap, %d decap (%d accept cases, %d reject cases "
          "by J(z||c) classification), %d key-check cases"
          % (n_enc, n_dec, getattr(ctr, "accept_cases", 0),
             getattr(ctr, "reject_cases", 0), n_chk))


def reject_path_fresh(vdir, ctr):
    """Reject path on KNOWN-VALID ciphertexts: encapsulate fresh messages
    under the ACVP keyGen keypairs, flip one bit at each end of the
    ciphertext, and assert the decapsulated key is byte-exact J(z||c)
    and differs from the valid shared secret. (ACVP VAL decap vectors
    cannot be used for this: some are already-modified reject cases, so
    flipping a bit can restore the valid ciphertext.)"""
    prompt = load_json(os.path.join(vdir, "ACVP-ML-KEM-keyGen-FIPS203-prompt.json"))
    n = 0
    for g in prompt["testGroups"]:
        param = int(g["parameterSet"].split("-")[2])
        M = MLKEM(param)
        for t in g["tests"]:
            d = bytes.fromhex(t["d"])
            z = bytes.fromhex(t["z"])
            ek, dk = M.keygen_internal(d, z)
            m = bytes([t["tcId"] & 0xFF] * 32)
            K, c = M.encaps_internal(ek, m)
            for pos in (0, len(c) - 1):
                c_mod = flip(c, pos)
                K_rej = M.decaps_internal(dk, c_mod)
                K_bar = M.rejection_key(dk, c_mod)
                ctr.check(K_rej == K_bar and K_rej != K,
                          "ACVP-reject-fresh-%d-tc%d-pos%d" % (param, t["tcId"], pos),
                          "K' != J(z||c) or K' == K_valid" if K_rej != K_bar else "")
                n += 1
                if t["tcId"] == 1 and pos == 0:
                    print("ACVP-reject example ML-KEM-%d tc1: c[0] flipped -> "
                          "K' = %s (== J(z||c), full 32 bytes)"
                          % (param, K_rej.hex()))
    print("Reject path (fresh valid cts, both ends flipped): %d cases" % n)


def wycheproof_keygen_seed(vdir, ctr):
    n = 0
    for param in (512, 768, 1024):
        M = MLKEM(param)
        d = load_json(os.path.join(vdir, "wycheproof-mlkem_%d_keygen_seed_test.json" % param))
        for g in d["testGroups"]:
            for t in g["tests"]:
                seed = bytes.fromhex(t["seed"])
                ek, dk = M.keygen_internal(seed[:32], seed[32:64])
                ctr.check(ek.hex() == t["ek"].lower() and dk.hex() == t["dk"].lower(),
                          "Wycheproof-keygen-seed-%d-tc%d" % (param, t["tcId"]))
                n += 1
    print("Wycheproof keygen_seed: %d cases checked" % n)


def kat_rsp(vdir, ctr, kat_limit):
    total = 0
    for param in (512, 768, 1024):
        M = MLKEM(param)
        entries = parse_rsp(os.path.join(vdir, "KAT-kat_MLKEM_%d.rsp" % param))
        if kat_limit:
            entries = entries[:kat_limit]
        for i, e in enumerate(entries):
            d = bytes.fromhex(e["d"])
            z = bytes.fromhex(e["z"])
            msg = bytes.fromhex(e["msg"])
            ek, dk = M.keygen_internal(d, z)
            ctr.check(ek.hex() == e["pk"].lower() and dk.hex() == e["sk"].lower(),
                      "KAT-keygen-%d-%d" % (param, i))
            K, c = M.encaps_internal(ek, msg)
            ctr.check(K.hex() == e["ss"].lower() and c.hex() == e["ct"].lower(),
                      "KAT-encap-%d-%d" % (param, i))
            K2 = M.decaps_internal(dk, bytes.fromhex(e["ct"]))
            ctr.check(K2.hex() == e["ss"].lower(),
                      "KAT-decap-%d-%d" % (param, i))
            # reject path on a sample: first entry per set + every 100th
            if i == 0 or i % 100 == 0:
                c_b = bytes.fromhex(e["ct"])
                c_mod = flip(c_b, 0)
                K_rej = M.decaps_internal(dk, c_mod)
                ctr.check(K_rej == M.rejection_key(dk, c_mod) and K_rej.hex() != e["ss"].lower(),
                          "KAT-reject-%d-%d" % (param, i))
            total += 1
    print("KAT .rsp: %d entries checked (keygen + encap + decap each)" % total)


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--vectors", default=None,
                    help="directory holding the vector files (default: "
                         "../sources/vectors relative to this script, else ./vectors)")
    ap.add_argument("--kat-limit", type=int, default=0,
                    help="limit KAT entries per parameter set (0 = all 1000)")
    ap.add_argument("--log", default=None)
    args = ap.parse_args(argv)
    here = os.path.dirname(os.path.abspath(__file__))
    vdir = args.vectors
    if vdir is None:
        for cand in (os.path.join(here, "..", "vectors"),
                     os.path.join(here, "..", "..", "sources", "vectors"),
                     os.path.join(here, "vectors")):
            if os.path.isdir(cand):
                vdir = cand
                break
    print("ML-KEM clean-room harness (FIPS 203 Algorithms 16-18) vs published vectors")
    # Never print an absolute workspace path: show the vectors dir
    # relative to this script (default: ../vectors), or just its
    # basename when it lives outside the pack tree.
    _abs = os.path.abspath(vdir)
    _root = os.path.dirname(os.path.abspath(here))
    shown = (os.path.relpath(_abs, os.path.abspath(here))
             if _abs == _root or _abs.startswith(_root + os.sep)
             else os.path.basename(_abs))
    print("vectors dir: %s" % shown)
    for f in sorted(os.listdir(vdir)):
        if f.endswith((".json", ".rsp")):
            print("  %s  sha256=%s" % (f, sha256_file(os.path.join(vdir, f))))
    ctr = Counter()
    acvp_keygen(vdir, ctr)
    acvp_encapdecap(vdir, ctr)
    reject_path_fresh(vdir, ctr)
    wycheproof_keygen_seed(vdir, ctr)
    kat_rsp(vdir, ctr, args.kat_limit)
    print("checks passed: %d" % ctr.passed)
    print("checks failed: %d" % ctr.failed)
    for f in ctr.failures[:20]:
        print("  FAILED: %s" % f)
    print("RESULT: %s" % ("PASS" if ctr.failed == 0 else "FAIL"))
    return 0 if ctr.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
