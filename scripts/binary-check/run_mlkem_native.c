/*
 * run_mlkem_native.c — ML-KEM implicit-rejection property tests (T1-T8)
 * against the mlkem-native C reference implementation.
 *
 * Compile per parameter set, e.g.:
 *   gcc -O2 -std=c99 -DMLK_CONFIG_PARAMETER_SET=512 -Imlkem-native/mlkem \
 *       -Imlkem-native/test run_mlkem_native.c \
 *       mlkem-native/test/notrandombytes/notrandombytes.c \
 *       mlkem-native/test/build/libmlkem512.a -o run_mlkem_native_512
 *
 * randombytes() comes from the repo's own test-only deterministic RNG
 * (test/notrandombytes) — keys are reproducible across runs, which is
 * what we want for a property test. T8 draws a random ciphertext from
 * /dev/urandom.
 *
 * T5/T6/T7 (wrong-length ciphertext / encapsulation key) are NOT
 * expressible at this API level: mlkem_enc/mlkem_dec take fixed-size
 * arrays, so length is enforced by the type system, not a runtime check.
 * The harness prints N/A for those with that explanation.
 *
 * Exit 0 = all applicable cases pass; 1 = a case failed.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <mlkem_native.h>

/*
 * mlkem_native.h #undefs MLK_API_NAMESPACE_PREFIX at its end (line 401),
 * so MLK_API_NAMESPACE() used after the include would expand to a literal
 * "MLK_API_NAMESPACE_PREFIX_..." name. Re-establish the prefix here from
 * MLK_CONFIG_NAMESPACE_PREFIX, which survives the include; the lib symbols
 * are PQCP_MLKEM_NATIVE_MLKEM{512,768,1024}_keypair/enc/dec.
 */
#define MLK_API_NAMESPACE_PREFIX MLK_CONFIG_NAMESPACE_PREFIX

#define PK_BYTES MLKEM_PUBLICKEYBYTES(MLK_CONFIG_PARAMETER_SET)
#define SK_BYTES MLKEM_SECRETKEYBYTES(MLK_CONFIG_PARAMETER_SET)
#define CT_BYTES MLKEM_CIPHERTEXTBYTES(MLK_CONFIG_PARAMETER_SET)
#define SS_BYTES MLKEM_SYMBYTES

static int failures = 0;
static int na_cases = 0;

static void hexprint(const char *label, const uint8_t *buf, size_t n)
{
    size_t i;
    printf("%s=", label);
    for (i = 0; i < n; i++)
    {
        printf("%02x", buf[i]);
    }
    printf("\n");
}

static void verdict(const char *cid, int ok, const char *detail)
{
    printf("[%s] ML-KEM-%d %s: %s\n", ok ? "PASS" : "FAIL",
           MLK_CONFIG_PARAMETER_SET, cid, detail);
    if (!ok)
    {
        failures++;
    }
}

static void verdict_na(const char *cid, const char *detail)
{
    printf("[N/A ] ML-KEM-%d %s: %s\n", MLK_CONFIG_PARAMETER_SET, cid, detail);
    na_cases++;
}

static void flip(uint8_t *buf, size_t idx)
{
    buf[idx] ^= 0x01;
}

int main(void)
{
    uint8_t pk[PK_BYTES];
    uint8_t sk[SK_BYTES];
    uint8_t ct[CT_BYTES];
    uint8_t ct2[CT_BYTES];
    uint8_t ss[SS_BYTES];
    uint8_t ss2[SS_BYTES];
    uint8_t ss_b[SS_BYTES];
    uint8_t ss_flip[SS_BYTES];
    uint8_t ss_flip2[SS_BYTES];
    uint8_t ss_rand[SS_BYTES];
    uint8_t m[MLKEM_SYMBYTES];
    FILE *ur;
    char detail[512];

    printf("mlkem-native harness — parameter set ML-KEM-%d\n",
           MLK_CONFIG_PARAMETER_SET);
    printf("sizes: pk=%d sk=%d ct=%d ss=%d (FIPS 203 Table 3)\n",
           PK_BYTES, SK_BYTES, CT_BYTES, SS_BYTES);

    memset(m, 0x42, sizeof(m));

    if (MLK_API_NAMESPACE(keypair)(pk, sk) != 0)
    {
        printf("FATAL: mlkem_keypair failed\n");
        return 1;
    }

    /* T1: valid baseline + determinism of encapsulation with fixed coins */
    if (MLK_API_NAMESPACE(enc_derand)(ct, ss, pk, m) != 0)
    {
        printf("FATAL: mlkem_enc_derand failed\n");
        return 1;
    }
    if (MLK_API_NAMESPACE(enc_derand)(ct2, ss_b, pk, m) != 0)
    {
        printf("FATAL: mlkem_enc_derand (2nd) failed\n");
        return 1;
    }
    if (MLK_API_NAMESPACE(dec)(ss2, ct, sk) != 0)
    {
        printf("FATAL: mlkem_dec failed\n");
        return 1;
    }
    snprintf(detail, sizeof(detail),
             "K_enc==K_dec, ct_len=%d, fixed-coins encaps reproducible",
             CT_BYTES);
    verdict("T1",
            memcmp(ss, ss2, SS_BYTES) == 0 &&
                memcmp(ct, ct2, CT_BYTES) == 0 &&
                memcmp(ss, ss_b, SS_BYTES) == 0,
            detail);
    hexprint("K_valid", ss, SS_BYTES);

    /* T2: bit-flip ct byte 0 */
    memcpy(ct2, ct, CT_BYTES);
    flip(ct2, 0);
    if (MLK_API_NAMESPACE(dec)(ss_flip, ct2, sk) != 0)
    {
        printf("FATAL: mlkem_dec (T2) failed\n");
        return 1;
    }
    verdict("T2", memcmp(ss_flip, ss, SS_BYTES) != 0,
            "flipped ct[0]: K' differs from K_valid (implicit rejection)");
    hexprint("K'_T2", ss_flip, SS_BYTES);

    /* T3: bit-flip ct last byte */
    memcpy(ct2, ct, CT_BYTES);
    flip(ct2, CT_BYTES - 1);
    if (MLK_API_NAMESPACE(dec)(ss_b, ct2, sk) != 0)
    {
        printf("FATAL: mlkem_dec (T3) failed\n");
        return 1;
    }
    verdict("T3", memcmp(ss_b, ss, SS_BYTES) != 0,
            "flipped ct[-1]: K' differs from K_valid (implicit rejection)");
    hexprint("K'_T3", ss_b, SS_BYTES);

    /* T4: decaps(flipped ct) twice -> identical K' */
    memcpy(ct2, ct, CT_BYTES);
    flip(ct2, 0);
    if (MLK_API_NAMESPACE(dec)(ss_flip2, ct2, sk) != 0)
    {
        printf("FATAL: mlkem_dec (T4) failed\n");
        return 1;
    }
    verdict("T4", memcmp(ss_flip2, ss_flip, SS_BYTES) == 0,
            "decaps(flipped ct) twice -> identical K' (deterministic rejection)");
    hexprint("K'_T4", ss_flip2, SS_BYTES);

    /* T5/T6/T7: not expressible at this API level */
    verdict_na("T5",
               "truncated ct: fixed-size array API — length enforced by type, "
               "cannot pass a short buffer to mlkem_dec");
    verdict_na("T6",
               "extended ct: fixed-size array API — length enforced by type, "
               "cannot pass a long buffer to mlkem_dec");
    verdict_na("T7",
               "truncated ek: fixed-size array API — length enforced by type, "
               "cannot pass a short key to mlkem_enc");

    /* T8: random ciphertext of correct length */
    ur = fopen("/dev/urandom", "rb");
    if (ur == NULL)
    {
        printf("FATAL: cannot open /dev/urandom\n");
        return 1;
    }
    if (fread(ct2, 1, CT_BYTES, ur) != CT_BYTES)
    {
        printf("FATAL: short read from /dev/urandom\n");
        fclose(ur);
        return 1;
    }
    fclose(ur);
    if (MLK_API_NAMESPACE(dec)(ss_rand, ct2, sk) != 0)
    {
        printf("FATAL: mlkem_dec (T8) failed\n");
        return 1;
    }
    verdict("T8", memcmp(ss_rand, ss, SS_BYTES) != 0,
            "random ct: K' differs from K_valid (implicit rejection)");
    hexprint("K'_T8", ss_rand, SS_BYTES);

    printf("cases: 8, failed: %d, not-applicable: %d\n", failures, na_cases);
    printf("RESULT: %s\n", failures == 0 ? "PASS" : "FAIL");
    return failures == 0 ? 0 : 1;
}
