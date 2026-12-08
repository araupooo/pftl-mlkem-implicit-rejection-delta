#!/usr/bin/env python3
"""(f) Caller-misuse scenarios -- three runnable transcripts.

Each scenario shows, with real runs of the clean-room harness, what
breaks when the caller around ML-KEM decapsulation does the wrong
thing. The ML-KEM layer itself behaves correctly in every scenario;
the failure is in how the caller uses its output.

Scenario 1 -- no key confirmation. Two parties derive a shared key
from a KEM exchange and proceed to use it without confirming they
agree. The transcript swaps the ciphertext in transit (an attacker,
or a misdirected message); both sides derive a key, both keys differ,
and the mismatch is only discovered when application data fails to
authenticate -- a wasted round trip, and in a protocol without any
application authentication the parties would silently proceed on
different keys. With key confirmation (both sides MAC the transcript
under the derived key and compare), the mismatch is caught before any
application data flows.

Scenario 2 -- logging decapsulation outcomes. A service logs the
accept/reject outcome of every decapsulation (a plausible metrics or
debugging choice). The transcript shows an attacker submitting crafted
ciphertexts and reading the accept/reject bit back out of the log: the
log exposes one ciphertext-validity bit per query -- whether the
crafted ciphertext is a valid encryption of its decrypted message.
That is all this transcript demonstrates: one validity bit per query,
and nothing about what further attacks this bit could or could not
power.

Scenario 3 -- retrying a rejected ciphertext. A caller that treats
decapsulation failure as transient retries the same ciphertext. The
transcript decapsulates one rejected ciphertext five times: the output
is byte-identical every time (deterministic rejection, FIPS 203
section 6.3: decapsulation uses no randomness). Retry can never turn
a rejected ciphertext into the valid key; the correct recovery is a
fresh encapsulation. Retrying also hands an attacker repeatable oracle
answers for free.

Usage: python3 f_caller_misuse.py
Exit 0 always (these are demonstrations, not pass/fail tests); the
transcripts themselves are the evidence. Output is printed unedited.
"""
import hashlib
import hmac as hmac_mod
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mlkem import MLKEM  # noqa: E402


def mac(key, msg):
    return hmac_mod.new(key, msg, hashlib.sha256).hexdigest()


def scenario_1_no_key_confirmation():
    print("=== Scenario 1: no key confirmation ===")
    M = MLKEM(768)
    ek, dk = M.keygen_internal(bytes(range(32)), bytes([0xA5] * 32))
    K_a, c = M.encaps_internal(ek, bytes([0x42] * 32))
    print("Alice encapsulates: K_alice = %s" % K_a.hex())
    # ciphertext swapped in transit (attacker or misdelivery)
    c_swapped = bytearray(c)
    c_swapped[10] ^= 0x01
    K_b = M.decaps_internal(dk, bytes(c_swapped))
    print("Bob decapsulates swapped ct: K_bob = %s" % K_b.hex())
    print("keys agree: %s" % (K_a == K_b))
    transcript = b"handshake-transcript"
    print("WITHOUT key confirmation: both sides proceed; Alice's MAC "
          "over the transcript: %s" % mac(K_a, transcript)[:32])
    print("                          Bob's MAC over the transcript: %s"
          % mac(K_b, transcript)[:32])
    print("  -> application data encrypted under different keys; the "
          "mismatch surfaces only when the peer's data fails to "
          "authenticate (or never, if nothing is authenticated).")
    print("WITH key confirmation: Alice sends MAC(K_alice, transcript); "
          "Bob checks it against MAC(K_bob, transcript) BEFORE sending "
          "application data.")
    print("  -> confirmation %s; mismatch caught immediately, no "
          "application data flows." %
          ("PASSES" if mac(K_a, transcript) == mac(K_b, transcript)
           else "FAILS (expected: keys differ)"))


def scenario_2_logging_outcomes():
    print("=== Scenario 2: logging decapsulation outcomes ===")
    M = MLKEM(512)
    ek, dk = M.keygen_internal(bytes(range(32)), bytes([0xA5] * 32))
    # The service logs one line per decapsulation. The attacker submits
    # ciphertexts crafted to decrypt to a chosen message (here: honest
    # encryptions of m0) and watches the log.
    log = []

    def decaps_logged(c):
        K = M.decaps_internal(dk, c)
        # The service's mistake: it records whether the FO check passed.
        # It infers this by re-deriving the expected key for a known
        # test message -- in practice the bit leaks through any
        # accept/reject observable (log line, metric, error code, timing).
        m_prime = M._kpke_decrypt(dk[:384 * M.k], c)
        from mlkem import G
        h = dk[768 * M.k + 32:768 * M.k + 64]
        accepted = (K == G(m_prime + h)[:32] and
                    M._kpke_encrypt(ek, m_prime, G(m_prime + h)[32:]) == c)
        log.append("decaps ct=%s... outcome=%s" %
                   (c[:8].hex(), "ACCEPT" if accepted else "REJECT"))
        return K

    K0, c0 = M.encaps_internal(ek, bytes([0x00] * 32))
    decaps_logged(c0)
    # attacker flips one bit: a rejected ciphertext
    c_bad = bytearray(c0)
    c_bad[0] ^= 0x01
    decaps_logged(bytes(c_bad))
    # attacker replays the valid ciphertext: accepted again
    decaps_logged(c0)
    for line in log:
        print("  LOG: %s" % line)
    print("  -> the attacker learns, per query, whether their crafted "
          "ciphertext was a valid encryption of its decrypted message. "
          "That accept/reject bit is one ciphertext-validity bit per "
          "query. That is the whole of what this transcript shows: it "
          "does not show what further attacks this bit could or could "
          "not power.")


def scenario_3_retry_rejected():
    print("=== Scenario 3: retrying a rejected ciphertext ===")
    M = MLKEM(768)
    ek, dk = M.keygen_internal(bytes(range(32)), bytes([0xA5] * 32))
    K, c = M.encaps_internal(ek, bytes([0x11] * 32))
    c_bad = bytearray(c)
    c_bad[100] ^= 0x01
    c_bad = bytes(c_bad)
    outs = [M.decaps_internal(dk, c_bad).hex() for _ in range(5)]
    for i, o in enumerate(outs):
        print("  retry %d: K' = %s" % (i + 1, o))
    print("  all five identical: %s (deterministic rejection: FIPS 203 "
          "section 6.3, decapsulation uses no randomness)" %
          (len(set(outs)) == 1))
    print("  retry yields the valid key K=%s: %s" %
          (K.hex(), any(o == K.hex() for o in outs)))
    K2, c2 = M.encaps_internal(ek, bytes([0x22] * 32))
    print("  correct recovery: fresh encapsulation -> decaps = %s, "
          "matches K2: %s" % (M.decaps_internal(dk, c2).hex(),
                              M.decaps_internal(dk, c2) == K2))


def main(argv):
    print("Caller-misuse scenarios (ML-KEM-768/512, clean-room harness)")
    scenario_1_no_key_confirmation()
    scenario_2_logging_outcomes()
    scenario_3_retry_rejected()
    print("RESULT: transcripts complete")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
