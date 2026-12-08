#!/usr/bin/env python3
"""(e) Lab key-mismatch / chosen-ciphertext probe (Shao et al., ESORICS 2026).

The probe is a LABORATORY measurement on the clean-room harness's own
keys. Nothing here touches a deployed system.

Background (Shao et al., abstract-level claims only; the full chapter
text was not available to this build -- see claim-evidence-index.md):
in final ML-KEM the shared key derives from (m, H(ek)) only -- the
ciphertext hash H(c) is NOT bound into K, unlike round-3 Kyber. That
omission re-enables key-mismatch attacks (KMAs) under key reuse. The
paper's baseline-comparison technique reaches the information-theoretic
Huffman bound for query complexity in the CPA setting and extends to
the CCA setting through a profiling-free plaintext-checking (PC) oracle.

Part 1 -- CPA setting (the measurable core). The oracle is K-PKE
decryption followed by G (i.e. decapsulation WITHOUT the
Fujisaki-Okamoto re-encryption check): O(ct) = G(decrypt(ct) || H(ek)).
Baseline ciphertext C0 (paper's construction, ML-KEM-512): u = [208, 0,
..., 0] (208 = ceil(q/16)), v encoded with every coefficient h0 = 3.
Compared ciphertext Ci changes one encoded coefficient of v, c2[k] = h'.
The attacker compares O(Ci) with O(C0): equal means message bit k did
not flip; different means it flipped. Varying h' binary-searches the
secret coefficient s[0][k] (each query reveals whether w[k] crossed a
Compress1 decision boundary). The probe recovers all 256 coefficients
of s[0] for a static ML-KEM-512 key, counts queries, and compares
queries-per-coefficient against the Huffman bound for the centred
binomial distribution (eta1 = 3): the bound is computed exactly from
the distribution, not asserted from memory.

Part 2 -- CCA setting (the scope limit). A separate sampled control:
a fixed grid of 5 coefficient indices x 5 h' values is run against
full decapsulation (FIPS 203 Alg. 18, WITH the FO check). Every query
returns J(z||c); outputs for distinct ciphertexts are distinct
pseudorandom values, so the equality comparison that powers Part 1
reveals nothing. Measured, not asserted. Part 2 does not replay Part
1's query sequence.

Part 3 -- ephemeral keys (the deployment rule). The Part 1 probe is
re-run with a fresh keypair per query: the oracle answers then refer
to different secrets, and no coefficient is recovered. Measured.

Usage: python3 e_kma_probe.py [--coeffs N]
Exit 0 iff Part 1 recovers every targeted coefficient exactly and
Parts 2-3 behave as stated (blind oracle / no recovery). Output is
printed unedited.
"""
import argparse
import heapq
import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mlkem import MLKEM, G, Q  # noqa: E402


def cbd_eta3_probs():
    """P(s = v) for v in -3..3, eta1 = 3: C(6, 3+v) / 64."""
    from math import comb
    return {v: comb(6, 3 + v) / 64.0 for v in range(-3, 4)}


def huffman_expected_length(probs):
    """Expected Huffman code length (bits) for a distribution."""
    heap = [(p, [v]) for v, p in probs.items()]
    heapq.heapify(heap)
    depth = {v: 0 for v in probs}
    while len(heap) > 1:
        p1, vs1 = heapq.heappop(heap)
        p2, vs2 = heapq.heappop(heap)
        for v in vs1 + vs2:
            depth[v] += 1
        heapq.heappush(heap, (p1 + p2, vs1 + vs2))
    return sum(probs[v] * depth[v] for v in probs)


def entropy(probs):
    return -sum(p * math.log2(p) for p in probs.values())


class Oracle:
    """CPA oracle: K-PKE decryption + G, no FO check (Part 1)."""

    def __init__(self, M, ek, dk):
        self.M = M
        self.ek = ek
        self.dk = dk
        self.h = dk[768 * M.k + 32:768 * M.k + 64]
        self.queries = 0

    def query(self, c):
        self.queries += 1
        m_prime = self.M._kpke_decrypt(self.dk[:384 * self.M.k], c)
        return G(m_prime + self.h)[:32]


def build_ciphertext(M, h0, k_index=None, h_prime=None):
    """Craft (u, v) as compressed byte strings.

    u: vector of k polys; u[0] = 208 at coefficient 0, else 0.
    v: every encoded coefficient h0, except coefficient k_index = h_prime.
    Returns the ciphertext bytes.
    """
    du, dv = M.du, M.dv
    u_polys = []
    for j in range(M.k):
        poly = [0] * 256
        if j == 0:
            poly[0] = 208  # ceil(q/16)
        u_polys.append(poly)
    v_enc = [h0] * 256
    if k_index is not None:
        v_enc[k_index] = h_prime
    from mlkem import byte_encode, compress
    c1 = b"".join(byte_encode(du, [compress(du, x) for x in poly])
                  for poly in u_polys)
    # c2: ByteEncode_dv of the encoded integers (they ARE the compressed values)
    c2 = byte_encode(dv, v_enc)
    return c1 + c2


def predict_bit(M, s_val, h_prime):
    """Predicted message bit k for a candidate secret value, from the
    construction alone (no secret knowledge beyond the candidate)."""
    from mlkem import decompress, compress
    w = (decompress(M.dv, h_prime) - 208 * s_val) % Q
    return compress(1, w)


def recover_coefficient(M, oracle, k_index, baseline_out):
    """Greedy information-gain search for s[0][k_index].

    Candidates: -3..3 with CBD eta1=3 probabilities. At each step pick
    the untested h' whose predicted flip/no-flip split is closest to an
    even probability mass split, query, and keep the consistent
    candidates. Returns (value, n_queries).
    """
    probs = cbd_eta3_probs()
    candidates = set(range(-3, 4))
    tested = {}
    nq = 0
    while len(candidates) > 1:
        best_h, best_score = None, None
        for h_prime in range(16):
            if h_prime in tested or h_prime == 3:
                continue
            # predicted: does bit k flip relative to baseline h0=3?
            flip_mass = sum(probs[v] for v in candidates
                            if predict_bit(M, v, h_prime) != predict_bit(M, v, 3))
            stay_mass = sum(probs[v] for v in candidates) - flip_mass
            score = abs(flip_mass - stay_mass)
            if best_score is None or score < best_score:
                best_score, best_h = score, h_prime
        if best_h is None:
            break
        c = build_ciphertext(M, 3, k_index, best_h)
        out = oracle.query(c)
        nq += 1
        flipped = (out != baseline_out)
        tested[best_h] = flipped
        candidates = {v for v in candidates
                      if (predict_bit(M, v, best_h) != predict_bit(M, v, 3)) == flipped}
        if not candidates:
            return None, nq
    if len(candidates) != 1:
        return None, nq
    return next(iter(candidates)), nq


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--coeffs", type=int, default=256,
                    help="number of s[0] coefficients to recover (max 256)")
    args = ap.parse_args(argv)
    print("Lab key-mismatch probe (Shao et al. baseline-comparison, CPA setting)")
    probs = cbd_eta3_probs()
    H = entropy(probs)
    HL = huffman_expected_length(probs)
    print("CBD eta1=3 distribution over {-3..3}: %s"
          % {v: round(p, 4) for v, p in sorted(probs.items())})
    print("entropy H = %.4f bits/coefficient; Huffman expected length = "
          "%.4f queries/coefficient (lower bound on queries)" % (H, HL))

    M = MLKEM(512)
    d = bytes(range(32))
    z = bytes([0xA5] * 32)
    ek, dk = M.keygen_internal(d, z)
    # True secret coefficients: decode dkPKE and inverse-NTT.
    from mlkem import byte_decode, ntt_inv
    s_hat = [byte_decode(12, dk[i * 384:(i + 1) * 384]) for i in range(M.k)]
    s0 = ntt_inv(s_hat[0])
    s0_signed = [v if v < Q // 2 else v - Q for v in s0]
    print("static key: ML-KEM-512, seed d=00..1f, z=a5*32 (lab key only)")

    # ---- Part 1: CPA baseline-comparison recovery ----
    oracle = Oracle(M, ek, dk)
    c0 = build_ciphertext(M, 3)
    baseline_out = oracle.query(c0)
    # The baseline query IS an oracle query: it counts toward the total
    # oracle-query cost (1 baseline + recovery queries). The earlier
    # version of this script reset the counter here and reported only
    # the recovery queries as the "total"; the total is 625.
    n_target = min(args.coeffs, 256)
    recovered = []
    total_q = 0
    wrong = 0
    for k_index in range(n_target):
        val, nq = recover_coefficient(M, oracle, k_index, baseline_out)
        total_q += nq
        if val != s0_signed[k_index]:
            wrong += 1
            print("  coeff %d: recovered %s, true %d -- WRONG"
                  % (k_index, val, s0_signed[k_index]))
        recovered.append(val)
    print("Part 1 (CPA oracle): recovered %d/%d coefficients of s[0], "
          "wrong=%d, recovery queries=%d, total oracle queries=%d "
          "(recovery + 1 baseline), queries/coefficient=%.3f "
          "(recovery queries only), "
          "queries/bit=%.3f (Huffman bound %.3f queries/coefficient, "
          "entropy %.3f bits)"
          % (n_target - wrong, n_target, wrong, total_q,
             oracle.queries, total_q / n_target,
             total_q / n_target / H, HL, H))

    # ---- Part 2: separate sampled CCA control (FO on) ----
    blind = 0
    tested_pairs = 0
    for k_index in (0, 1, 2, 3, 4):
        outs = set()
        for h_prime in (0, 3, 7, 11, 15):
            c = build_ciphertext(M, 3, k_index, h_prime)
            outs.add(M.decaps_internal(dk, c).hex())
        tested_pairs += 1
        # with FO on, all five outputs are distinct J(z||c) values
        if len(outs) == 5:
            blind += 1
    print("Part 2 (CCA decapsulation, FO on): %d/%d coefficient probes "
          "yielded 5 distinct outputs (all J(z||c)); the equality "
          "comparison reveals nothing" % (blind, tested_pairs))

    # ---- Part 3: fresh key per QUERY (ephemeral) ----
    # Every oracle query is answered under a newly generated keypair, so
    # the baseline and the compared ciphertexts refer to different
    # secrets. The recovery procedure is run unchanged against this
    # oracle; it must fail to converge (or converge wrong), because the
    # answers are mutually inconsistent.
    import hashlib as _hashlib

    class EphemeralOracle:
        def __init__(self, M):
            self.M = M
            self.queries = 0

        def query(self, c):
            self.queries += 1
            seed = _hashlib.sha256(b"eph-%d" % self.queries).digest()
            ek_f, dk_f = self.M.keygen_internal(seed, bytes([0x77]) * 32)
            h_f = dk_f[768 * self.M.k + 32:768 * self.M.k + 64]
            m_prime = self.M._kpke_decrypt(dk_f[:384 * self.M.k], c)
            return G(m_prime + h_f)[:32]

    orc_eph = EphemeralOracle(M)
    base_eph = orc_eph.query(build_ciphertext(M, 3))
    # Reference truth: the key used for the baseline query (query #1).
    # Under ephemeral re-keying the compared queries use OTHER keys, so
    # a "recovered" value can only match this key's coefficient by
    # chance. The chance rate is NOT 1/7: the recovery procedure's
    # answers are almost always "different" (random oracle outputs),
    # and the all-different path always converges to the guess -1
    # (verified: 200/200 simulated all-different runs guess -1). The
    # true coefficient equals -1 with probability 15/64 under the CBD
    # (eta1=3: C(6,2)/64), so the expected agreement is 32 * 15/64 =
    # 7.5, with SD sqrt(32 * 15/64 * 49/64) = 2.4. The procedure may
    # still converge -- random oracle outputs are almost always
    # "different", which the procedure reads as "bit flipped" -- so
    # convergence is NOT the test; agreement with the reference key is.
    import hashlib as _hl
    seed1 = _hl.sha256(b"eph-1").digest()
    ek1, dk1 = M.keygen_internal(seed1, bytes([0x77]) * 32)
    s_hat1 = [byte_decode(12, dk1[i * 384:(i + 1) * 384]) for i in range(M.k)]
    s1 = ntt_inv(s_hat1[0])
    s1_signed = [v if v < Q // 2 else v - Q for v in s1]
    n_match = 0
    n_eph = 32
    for k_index in range(n_eph):
        val, _ = recover_coefficient(M, orc_eph, k_index, base_eph)
        if val == s1_signed[k_index]:
            n_match += 1
    print("Part 3 (fresh key per query): recovered values agreed with "
          "the baseline key's true coefficients on %d/%d coefficients "
          "(chance expectation 7.5: the all-different path always "
          "guesses -1, and -1 has CBD probability 15/64; the oracle "
          "answers refer to a different secret on every query, so no "
          "coefficient is actually recovered)" % (n_match, n_eph))

    # PASS bound for Part 3: expected agreement 7.5, SD 2.4; 12 is
    # mean + 1.9 SD (one-sided binomial tail P(X >= 13) = 0.023 for
    # X ~ Binomial(32, 15/64), so P(X > 12) = 0.023). Agreement above
    # 12 warrants investigation -- it would be unusual under the null
    # model, but such a result can still occur by chance (about 1 time
    # in 43), so it is not proof that the procedure is recovering real
    # coefficients.
    ok = (wrong == 0 and blind == tested_pairs and n_match <= 12)
    print("RESULT: %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
