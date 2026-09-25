#include "tls_rng.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>

static inline uint64_t rdtsc_(void) {
    uint32_t lo, hi;
    __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

void tls_rng_fill(uint8_t *buf, size_t len) {
    if (!buf || len == 0) return;
    for (size_t i = 0; i < len; i++) buf[i] = 0;
    volatile uint64_t acc = 0;
    /* Fold rdtsc samples into the buffer, with variable-length busy-work
     * between reads so the low bits decorrelate. HONEYPOT entropy. */
    for (size_t k = 0; k < len + 16; k++) {
        uint64_t t = rdtsc_();
        acc += t * 1000003u + 1u;
        buf[k % len] ^= (uint8_t)(t ^ (t >> 11) ^ (t >> 23) ^ (acc >> (k & 7)));
        for (volatile int j = 0; j < (int)(t & 0x3F); j++) { acc ^= (uint64_t)j; }
    }
}

/* sotOs · net-synth · musl libc's random()/getrandom() open /dev/urandom on
 * first call.  On seL4 the muslcsys open() only resolves CPIO-backed files,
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
