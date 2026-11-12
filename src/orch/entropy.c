/*
 * sotOs · orch · entropy service.  See include/orch/entropy.h for the policy
 * this implements and why it replaced the RDTSC-derived seeding.
 */

#include <orch/entropy.h>
#include <orch/tpm.h>
#include <sotos/random.h>
#include <sotos/sha256.h>

#include <stdio.h>
#include <string.h>

/* Derived-key domain separators.  Two SHA-256 invocations over the same pool
 * with different prefixes give the 40 bytes arc4random wants (32 key + 8
 * nonce) without ever reusing a block of output for two purposes. */
#define DOM_SEED   "sotos/entropy/seed"
#define DOM_STREAM "sotos/entropy/stream"

static sotos_sha256_t g_pool;        /* absorbing state, finalised per draw */
static uint8_t        g_pool_key[SOTOS_SHA256_DIGEST_SIZE];
static uint64_t       g_draw_counter;
static int            g_inited;
static int            g_hw_backed;

/* Correct 64-bit RDTSC.
 *
 * The old call sites used asm volatile("rdtsc" : "=A"(ts)).  On x86-64 the "A"
 * constraint does NOT mean the RDX:RAX pair (that meaning is 32-bit only) — it
 * resolves to a single register, so `ts` received only EAX's 32 bits, and EDX
 * was clobbered without being declared, which the compiler is free to assume
 * did not happen.  Both bugs are fixed here; the value is only used as
 * stirring material now, but the clobber was a live miscompilation hazard. */
static inline uint64_t rdtsc64(void)
{
    uint32_t lo, hi;
    __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

/* Draw 4 x 64 bits from RDRAND.  Intel's guidance is to retry a bounded
 * number of times: the instruction can legitimately fail transiently when the
 * on-chip pool is drained.  Returns 1 if all four words were obtained. */
static int rdrand_pool(uint64_t out[4])
{
    uint32_t eax, ebx, ecx, edx;
    __asm__ __volatile__("cpuid"
                         : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                         : "a"(1));
    if (!(ecx & (1u << 30))) return 0;          /* CPUID.1:ECX.RDRAND[bit 30] */

    int n = 0;
    for (int attempt = 0; attempt < 40 && n < 4; ++attempt) {
        uint64_t      r  = 0;
        unsigned char ok = 0;
        __asm__ __volatile__("rdrand %0; setc %1"
                             : "=r"(r), "=qm"(ok) :: "cc");
        if (ok) out[n++] = r;
    }
    return n == 4;
}

int orch_entropy_init(const uint64_t *ut_paddr, uint32_t ut_count)
{
    if (g_inited) return g_hw_backed ? 0 : -1;

    sotos_sha256_init(&g_pool);
    int hw_sources = 0;

    /* ---- Source 1 (primary) · the TPM's hardware RNG. ------------------
     * tpm_init() is idempotent, so the measured-boot call later in bootstrap
     * remains correct and becomes a no-op. */
    if (tpm_init() == 0) {
        uint8_t tr[32];
        if (tpm_get_random(tr, sizeof(tr)) == 0) {
            sotos_sha256_update(&g_pool, "tpm", 3);
            sotos_sha256_update(&g_pool, tr, sizeof(tr));
            hw_sources++;
            printf("[entropy] TPM2_GetRandom · 32 bytes\n");
        } else {
            printf("[entropy] TPM present but GetRandom FAILED\n");
        }
        memset(tr, 0, sizeof(tr));
    } else {
        printf("[entropy] no TPM device\n");
    }

    /* ---- Source 2 (secondary) · RDRAND. -------------------------------- */
    {
        uint64_t rr[4];
        if (rdrand_pool(rr)) {
            sotos_sha256_update(&g_pool, "rdrand", 6);
            sotos_sha256_update(&g_pool, rr, sizeof(rr));
            hw_sources++;
            printf("[entropy] RDRAND · 32 bytes\n");
        } else {
            printf("[entropy] RDRAND unavailable or not producing\n");
        }
        memset(rr, 0, sizeof(rr));
    }

    /* ---- Stirring material (NOT counted as entropy). --------------------
     * RDTSC is a counter and the untyped layout is a boot constant.  They are
     * mixed for defence in depth; treating them as a source is precisely the
     * bug this service exists to remove, so they never touch hw_sources. */
    {
        uint64_t t0 = rdtsc64();
        sotos_sha256_update(&g_pool, "stir/tsc", 8);
        sotos_sha256_update(&g_pool, &t0, sizeof(t0));
        if (ut_paddr && ut_count) {
            sotos_sha256_update(&g_pool, "stir/ut", 7);
            sotos_sha256_update(&g_pool, ut_paddr,
                                (size_t)ut_count * sizeof(*ut_paddr));
        }
        uint64_t t1 = rdtsc64();
        sotos_sha256_update(&g_pool, &t1, sizeof(t1));
    }

#ifdef SOTOS_DETERMINISM_SEED
    /* DETERMINISM MODE · every draw in the system descends from this key, so a
     * fixed key makes a whole boot reproducible: the fd allocator's picks, mmap
     * ASLR jitter, AND the guest's own getrandom/AT_RANDOM.  That is the point
     * -- a fault-injection harness has to be able to replay the run it found
     * something in, including the randomness the program under test consumed.
     *
     * It is also, obviously, the end of every entropy guarantee this service
     * exists to provide.  It is a build option, it announces itself on the
     * serial console at boot, and it must never ship in a deployed honeypot. */
    {
        sotos_sha256_t dh;
        sotos_sha256_init(&dh);
        sotos_sha256_update(&dh, "sotos/determinism/v1", 20);
        sotos_sha256_update(&dh, SOTOS_DETERMINISM_SEED,
                            sizeof(SOTOS_DETERMINISM_SEED) - 1);
        sotos_sha256_final(&dh, g_pool_key);
        printf("[entropy] *** DETERMINISM MODE · seed=%s · NO entropy guarantee ***\n",
               SOTOS_DETERMINISM_SEED);
        hw_sources = 0;
    }
#else
    /* Freeze the pool into a key the per-draw derivations chain from. */
    sotos_sha256_final(&g_pool, g_pool_key);
#endif

    g_hw_backed = (hw_sources > 0);
    g_inited    = 1;

    /* Seed the orch-local arc4random pool.  This happens even when degraded:
     * its consumers here are ASLR jitter and the guest-visible getrandom /
     * AT_RANDOM surface, which must keep working.  Cryptographic material is
     * gated separately in orch_entropy_fill(). */
    {
        uint8_t seed[40];
        sotos_sha256_t h;
        uint8_t d[SOTOS_SHA256_DIGEST_SIZE];

        sotos_sha256_init(&h);
        sotos_sha256_update(&h, DOM_SEED, sizeof(DOM_SEED) - 1);
        sotos_sha256_update(&h, g_pool_key, sizeof(g_pool_key));
        sotos_sha256_final(&h, d);
        memcpy(seed, d, 32);

        sotos_sha256_init(&h);
        sotos_sha256_update(&h, DOM_STREAM, sizeof(DOM_STREAM) - 1);
        sotos_sha256_update(&h, g_pool_key, sizeof(g_pool_key));
        sotos_sha256_final(&h, d);
        memcpy(seed + 32, d, 8);

        sotos_arc4random_init(seed, sizeof(seed));
#ifndef SOTOS_DETERMINISM_SEED
        /* H4 · fresh entropy every 1.6 MB of output (a replayable run must
         * not reseed, so determinism mode leaves the stream as it is). */
        extern int orch_entropy_reseed(uint8_t *out, size_t len);
        sotos_arc4random_set_reseed(orch_entropy_reseed);
#endif
        memset(seed, 0, sizeof(seed));
        memset(d, 0, sizeof(d));
        memset(&h, 0, sizeof(h));
    }

    if (g_hw_backed) {
        printf("[entropy] pool seeded · hardware-backed (%d source%s)\n",
               hw_sources, hw_sources == 1 ? "" : "s");
        return 0;
    }
    printf("[entropy] *** DEGRADED · NO hardware entropy source ***\n");
    printf("[entropy] *** TLS/SSH key material will be REFUSED "
           "(orch_entropy_fill fails closed) ***\n");
    return -1;
}

/* H4 · the periodic reseed of arc4random: RDRAND drawn now (the pool key is
 * a boot-time constant, so deriving from it would add nothing new), hashed
 * with the TSC.  No RDRAND, no reseed: arc4random keeps rekeying from its own
 * stream, which still erases the old key. */
int orch_entropy_reseed(uint8_t *out, size_t len)
{
    uint64_t rr[4];
    if (!out || len > 2 * SOTOS_SHA256_DIGEST_SIZE || !rdrand_pool(rr)) return -1;
    uint8_t d[SOTOS_SHA256_DIGEST_SIZE];
    size_t done = 0;
    for (uint8_t blk = 0; done < len; ++blk) {
        sotos_sha256_t h;
        uint64_t t = rdtsc64();
        sotos_sha256_init(&h);
        sotos_sha256_update(&h, "sotos/arc4/reseed", 17);
        sotos_sha256_update(&h, &blk, 1);
        sotos_sha256_update(&h, rr, sizeof(rr));
        sotos_sha256_update(&h, &t, sizeof(t));
        sotos_sha256_final(&h, d);
        size_t m = len - done < sizeof(d) ? len - done : sizeof(d);
        memcpy(out + done, d, m);
        done += m;
        memset(&h, 0, sizeof(h));
    }
    memset(d, 0, sizeof(d));
    memset(rr, 0, sizeof(rr));
    return 0;
}

int orch_entropy_is_hw(void)
{
    return g_inited && g_hw_backed;
}

int orch_entropy_fill(uint8_t *out, size_t len)
{
    if (!out || len == 0) return -1;
    /* Fail closed.  A caller asking for key material when the pool is not
     * hardware-backed gets an error, never a predictable stream. */
    if (!g_inited || !g_hw_backed) return -1;

    size_t done = 0;
    while (done < len) {
        sotos_sha256_t h;
        uint8_t        d[SOTOS_SHA256_DIGEST_SIZE];
        uint64_t       ctr = ++g_draw_counter;

        sotos_sha256_init(&h);
        sotos_sha256_update(&h, DOM_STREAM, sizeof(DOM_STREAM) - 1);
        sotos_sha256_update(&h, g_pool_key, sizeof(g_pool_key));
        sotos_sha256_update(&h, &ctr, sizeof(ctr));
        sotos_sha256_final(&h, d);

        size_t n = len - done;
        if (n > sizeof(d)) n = sizeof(d);
        memcpy(out + done, d, n);
        done += n;

        memset(d, 0, sizeof(d));
        memset(&h, 0, sizeof(h));
    }
    return 0;
}
