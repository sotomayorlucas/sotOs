/* sotOs · host stub for net-synth/tls_rng.c.
 *
 * The TLS 1.3 driver (tls13.c) takes its randomness through tls_rng_fill, so
 * the host unit tests have to link something that provides it.  Linking the
 * real tls_rng.c does not work and never did: it reaches orch's entropy
 * service over IPC and therefore includes <sotapi/sotapi.h>, which does not exist
 * on the host.  `just test-tls13-unit` has been failing on
 *
 *     tls_rng.c:9:10: fatal error: sotapi/sotapi.h: No such file or directory
 *
 * for long enough that the v1.0 certification simply carried it as a FAIL.
 *
 * A unit test does not want the real entropy path anyway.  It wants bytes that
 * are the same on every run, so a handshake that fails does so for a reason in
 * the code under test rather than a reason in the key material.  This is a
 * counter, deliberately: NOT a CSPRNG, NOT usable outside these tests, and it
 * lives in the test directory rather than net-synth so it can never be linked
 * into a build that serves anything.
 *
 * The real file stays as it is.  Splitting it the way pledge_classify.c was
 * split would mean carving the sotKernel IPC out of a file whose whole job is that
 * IPC; there is no pure half to keep.
 */
#include "tls_rng.h"

static uint8_t  s_state = 0x5A;
static int      s_ready = 1;

int tls_rng_seed_from_orch(unsigned long orch_ep)
{
    (void)orch_ep;
    return 0;                       /* no orch here; the stub is always seeded */
}

int tls_rng_ready(void)
{
    return s_ready;
}

int tls_rng_seed_from_bytes(const uint8_t *seed, size_t len)
{
    /* Fold the seed in so a test that seeds differently gets different bytes,
     * while a test that does not seed still gets the same stream every run. */
    for (size_t i = 0; i < len; ++i)
        s_state = (uint8_t)(s_state * 31u + seed[i]);
    s_ready = 1;
    return 0;
}

void tls_rng_fill(uint8_t *buf, size_t len)
{
    for (size_t i = 0; i < len; ++i) {
        s_state = (uint8_t)(s_state * 61u + 0x2Fu);   /* full-period over 8 bits */
        buf[i]  = s_state;
    }
}
