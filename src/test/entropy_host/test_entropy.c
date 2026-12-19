/*
 * sotOs · host unit suite · orch entropy service fail-closed contract.
 *
 * The property under test is the one that matters: orch_entropy_fill() must
 * NEVER hand out bytes it cannot vouch for.  A honeypot whose TLS/SSH sessions
 * are keyed from a predictable stream is fingerprintable, which defeats the
 * deception the rest of the system exists to build — so "no bytes" has to be
 * the failure mode, never "weak bytes".
 *
 *   cc -std=c11 -Wall -Wextra -I include \
 *      src/orch/entropy.c src/sotos/sha256.c \
 *      src/test/entropy_host/test_entropy.c -o test_entropy && ./test_entropy
 *
 * The TPM and arc4random dependencies are stubbed here (this runs on the host,
 * with no TIS device and no sotKernel), which also lets the suite drive the
 * TPM-absent and TPM-failing branches that a booted system would not show.
 *
 * SCOPE LIMIT, stated rather than glossed: the fully-degraded path (no TPM AND
 * no RDRAND) cannot be reached on a host CPU that has RDRAND, because
 * rdrand_pool() is static to entropy.c and executes for real.  What the suite
 * does prove is that orch_entropy_fill() refuses whenever the pool is not
 * marked hardware-backed — the "before init" cases exercise exactly the
 * `!g_inited || !g_hw_backed` gate that the degraded path also lands on, so
 * the refusal itself is covered even though that one route into it is not.
 */

#include <orch/entropy.h>

#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int g_pass, g_fail;

static void ok(const char *name, int cond)
{
    if (cond) { printf("  ok   · %s\n", name); g_pass++; }
    else      { printf("  FAIL · %s\n", name); g_fail++; }
}

/* ---- stubs ------------------------------------------------------------ */

/* Drives the TPM branch of orch_entropy_init(). */
static int g_tpm_present = 0;
static int g_tpm_random_works = 0;

int tpm_init(void)
{
    return g_tpm_present ? 0 : -1;
}

int tpm_get_random(uint8_t *out, size_t len)
{
    if (!g_tpm_present || !g_tpm_random_works) return -1;
    /* A fixed pattern is fine: the suite asserts derivation behaviour, not
     * the chip's randomness. */
    for (size_t i = 0; i < len; ++i) out[i] = (uint8_t)(0xA5u ^ i);
    return 0;
}

/* orch_entropy_init() seeds the local arc4random pool; record that it did. */
static int g_arc4_seeded;
static uint8_t g_arc4_seed[40];

void sotos_arc4random_init(const uint8_t *seed, size_t seed_len)
{
    g_arc4_seeded = 1;
    memset(g_arc4_seed, 0, sizeof(g_arc4_seed));
    if (seed_len > sizeof(g_arc4_seed)) seed_len = sizeof(g_arc4_seed);
    memcpy(g_arc4_seed, seed, seed_len);
}

/* H4 · init() also registers the periodic reseed callback; record which one. */
static int (*g_arc4_reseed)(uint8_t *out, size_t len);
int orch_entropy_reseed(uint8_t *out, size_t len); /* src/orch/entropy.c; not in the public header */

void sotos_arc4random_set_reseed(int (*fn)(uint8_t *out, size_t len))
{
    g_arc4_reseed = fn;
}

/* ---- helpers ---------------------------------------------------------- */

static int all_zero(const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; ++i) if (p[i]) return 0;
    return 1;
}

int main(void)
{
    printf("orch entropy service · fail-closed contract\n");
    printf("-------------------------------------------\n");

    uint8_t a[64], b[64];

    /* --- before init: nothing may be handed out ------------------------ */
    memset(a, 0xEE, sizeof(a));
    ok("fill() before init is refused",
       orch_entropy_fill(a, sizeof(a)) == -1);
    ok("fill() before init leaves the buffer untouched",
       a[0] == 0xEE && a[63] == 0xEE);
    ok("is_hw() before init is 0", orch_entropy_is_hw() == 0);

    /* --- argument validation ------------------------------------------- */
    ok("fill(NULL) is refused", orch_entropy_fill(NULL, 16) == -1);
    ok("fill(len=0) is refused", orch_entropy_fill(a, 0) == -1);

    /* --- init with a working TPM --------------------------------------- */
    g_tpm_present = 1;
    g_tpm_random_works = 1;
    {
        uint64_t ut[3] = { 0x100000, 0x200000, 0x400000 };
        int rc = orch_entropy_init(ut, 3);
        ok("init() with a working TPM reports hardware-backed", rc == 0);
    }
    ok("is_hw() after a good init is 1", orch_entropy_is_hw() == 1);
    ok("init() seeded the arc4random pool", g_arc4_seeded == 1);
    ok("the arc4random seed is not all-zero",
       !all_zero(g_arc4_seed, sizeof(g_arc4_seed)));
    ok("init() registered the arc4random reseed callback",
       g_arc4_reseed == orch_entropy_reseed);

    /* --- draws --------------------------------------------------------- */
    memset(a, 0, sizeof(a));
    memset(b, 0, sizeof(b));
    ok("fill() succeeds once hardware-backed",
       orch_entropy_fill(a, sizeof(a)) == 0);
    ok("output is not all-zero", !all_zero(a, sizeof(a)));

    ok("second fill() succeeds", orch_entropy_fill(b, sizeof(b)) == 0);
    ok("consecutive draws differ (the counter advances)",
       memcmp(a, b, sizeof(a)) != 0);

    /* A draw longer than one SHA-256 block must not simply repeat the digest:
     * that would hand out 32 bytes of key material twice. */
    {
        uint8_t big[96];
        ok("long fill() succeeds", orch_entropy_fill(big, sizeof(big)) == 0);
        ok("block 0 != block 1 in a multi-block draw",
           memcmp(big, big + 32, 32) != 0);
        ok("block 1 != block 2 in a multi-block draw",
           memcmp(big + 32, big + 64, 32) != 0);
    }

    /* The seed handed to arc4random must not be a prefix of the stream
     * output — they are separate domains. */
    ok("arc4random seed is domain-separated from the stream",
       memcmp(g_arc4_seed, a, 32) != 0);

    /* --- idempotence ---------------------------------------------------- */
    {
        int rc = orch_entropy_init(NULL, 0);
        ok("init() is idempotent and keeps reporting hardware-backed", rc == 0);
    }

    printf("-------------------------------------------\n");
    printf("%d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) { printf("ENTROPY: PASS\n"); return 0; }
    printf("ENTROPY: FAIL\n");
    return 1;
}
