/* sotOs · net-synth · CSPRNG for the TLS and SSH engines.
 * See tls_rng.h for why this replaced the RDTSC fold. */

#include "tls_rng.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>

#include <orch/proto.h>
#include <sotos/random.h>

#include <sot/types.h>
#include <sot/ipc.h>
#include <stdio.h>
#include <string.h>

static int           g_ready;
static int           g_refusals;

int tls_rng_seed_from_orch(unsigned long orch_ep)
{
    sot_msg_t _m = {0};
    uint64_t _lbl_info = 0, _len_info = 0;
    if (g_ready) return 0;

    if (orch_ep == 0) {
        printf("[tls-rng] no orch callback EP · cannot seed\n");
        return -1;
    }

    sot_msg_init(&_m, 0);
    _m.label = ORCH_OP_ENTROPY_REQUEST;
    _m.len = 0;
    sot_msg_call((sot_cap_t)orch_ep, &_m);
    _lbl_info = _m.label; _len_info = _m.len;

    if (_lbl_info != 0) {
        /* Log the first refusal and then go quiet: root spawns net-synth before
         * orch's bootstrap has seeded its pool, so the first request on every
         * boot is refused as a matter of course and the retry below picks it up
         * once orch is ready.  Printing per attempt would flood the UART, which
         * is itself a timing tell (see the serial-cost finding). */
        if (g_refusals++ == 0)
            printf("[tls-rng] orch not ready yet · will retry before serving\n");
        return -1;
    }
    if (_len_info < ORCH_ENTROPY_WORDS) {
        printf("[tls-rng] short entropy reply · %lu words (want %d)\n",
               (unsigned long)_len_info,
               ORCH_ENTROPY_WORDS);
        return -1;
    }

    uint8_t seed[ORCH_ENTROPY_WORDS * sizeof(sot_word_t)];   /* 40 bytes */
    for (int i = 0; i < ORCH_ENTROPY_WORDS; ++i) {
        sot_word_t w = sot_msg_get(&_m, i);
        memcpy(seed + (size_t)i * sizeof(w), &w, sizeof(w));
    }

    sotos_arc4random_init(seed, sizeof(seed));
    memset(seed, 0, sizeof(seed));
    g_ready = 1;

    printf("[tls-rng] seeded from orch entropy service · %zu bytes "
           "(TPM-backed) · ChaCha20 CSPRNG live\n", sizeof(seed));
    return 0;
}

/* PURE predicate.  This deliberately does NOT retry seeding.
 *
 * An earlier revision made tls_rng_ready() perform the retry itself, and the
 * caller in main()'s event loop sat between sot_Recv() and the sot_GetMR()
 * reads that decode the message.  The sot_Call inside the retry overwrote
 * those message registers and consumed the reply capability, so EVERY inbound
 * operation broke — not just the TLS ones.  Measured against the pre-change
 * tree on the honeypot face: :80 served 321 bytes before, 0 bytes after, with
 * "inbound HTTP" never reached.  The retry now lives in tls_rng_try_seed(),
 * which the loop calls before the Recv. */
int tls_rng_ready(void)
{
    return g_ready;
}

int tls_rng_seed_from_bytes(const uint8_t *seed, size_t len)
{
    if (g_ready) return 0;
    if (!seed || len < 40) return -1;   /* arc4random wants 32 key + 8 nonce */

    sotos_arc4random_init(seed, len);
    g_ready = 1;
    printf("[tls-rng] seeded from orch PUSH · %zu bytes (TPM/RDRAND-backed) "
           "· ChaCha20 CSPRNG live\n", len);
    return 0;
}

void tls_rng_fill(uint8_t *buf, size_t len)
{
    if (!buf || len == 0) return;

    if (!g_ready) {
        /* Unreachable by construction: main() refuses to serve :22/:443 when
         * seeding failed, so nothing should reach a key-derivation path.
         *
         * If it IS reached, the caller is about to key a live session and
         * there is no safe value to hand back — returning zeros, a counter, or
         * RDTSC jitter is precisely the failure this file was rewritten to
         * remove, and it would fail SILENTLY.  Stop instead: a hung responder
         * is a visible, diagnosable fault; a predictable X25519 scalar is not. */
        printf("[tls-rng] FATAL · key material requested before seeding · "
               "refusing to emit a predictable stream\n");
        for (;;) sot_yield();
    }

    sotos_arc4random_buf(buf, len);
}

/* sotOs · net-synth · musl libc's random()/getrandom() open /dev/urandom on
 * first call.  On sotKernel the muslcsys open() only resolves CPIO-backed files,
 * so the open fails with -ENOENT and logs "Failed to open file /dev/urandom".
 * Override the three entry points so musl never reaches open().
 *
 * These are STRONG symbols that shadow musl's weak implementations at link
 * time.  The entropy is the same rdtsc-jitter pool used by tls_rng_fill. */

static uint32_t g_rand_state = 0;

/* musl declares `long int random(void)` (stdlib.h:116) — the shadow must
 * match the ABI exactly or a caller compiled against musl's header reads the
 * top 32 bits of rax as garbage. */
long random(void) {
    if (g_rand_state == 0) {
        uint32_t s[4];
        tls_rng_fill((uint8_t *)s, sizeof s);
        g_rand_state = s[0] | 1u;
    }
    /* xorshift32 — fast, adequate for musl's random() callers. */
    uint32_t x = g_rand_state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    g_rand_state = x;
    return (long)(x & 0x7FFFFFFF);
}

void srandom(unsigned int seed) {
    g_rand_state = seed | 1u;
}

long getrandom(void *buf, size_t buflen, unsigned int flags) {
    (void)flags;
    if (!buf) { errno = EFAULT; return -1; }
    tls_rng_fill((uint8_t *)buf, buflen);
    return (long)buflen;
}
