/* sotOs · net-synth · CSPRNG for the TLS and SSH engines.
 * See tls_rng.h for why this replaced the RDTSC fold. */

#include "tls_rng.h"

#include <orch/proto.h>
#include <sotos/random.h>

#include <sel4/sel4.h>
#include <stdio.h>
#include <string.h>

static int           g_ready;
static unsigned long g_orch_ep;      /* remembered for the lazy retry below */
static int           g_refusals;

int tls_rng_seed_from_orch(unsigned long orch_ep)
{
    if (g_ready) return 0;

    if (orch_ep == 0) {
        printf("[tls-rng] no orch callback EP · cannot seed\n");
        return -1;
    }
    g_orch_ep = orch_ep;

    seL4_MessageInfo_t info =
        seL4_Call((seL4_CPtr)orch_ep,
                  seL4_MessageInfo_new(ORCH_OP_ENTROPY_REQUEST, 0, 0, 0));

    if (seL4_MessageInfo_get_label(info) != 0) {
        /* Log the first refusal and then go quiet: root spawns net-synth before
         * orch's bootstrap has seeded its pool, so the first request on every
         * boot is refused as a matter of course and the retry below picks it up
         * once orch is ready.  Printing per attempt would flood the UART, which
         * is itself a timing tell (see the serial-cost finding). */
        if (g_refusals++ == 0)
            printf("[tls-rng] orch not ready yet · will retry before serving\n");
        return -1;
    }
    if (seL4_MessageInfo_get_length(info) < ORCH_ENTROPY_WORDS) {
        printf("[tls-rng] short entropy reply · %lu words (want %d)\n",
               (unsigned long)seL4_MessageInfo_get_length(info),
               ORCH_ENTROPY_WORDS);
        return -1;
    }

    uint8_t seed[ORCH_ENTROPY_WORDS * sizeof(seL4_Word)];   /* 40 bytes */
    for (int i = 0; i < ORCH_ENTROPY_WORDS; ++i) {
        seL4_Word w = seL4_GetMR(i);
        memcpy(seed + (size_t)i * sizeof(w), &w, sizeof(w));
    }

    sotos_arc4random_init(seed, sizeof(seed));
    memset(seed, 0, sizeof(seed));
    g_ready = 1;

    printf("[tls-rng] seeded from orch entropy service · %zu bytes "
           "(TPM-backed) · ChaCha20 CSPRNG live\n", sizeof(seed));
    return 0;
}

int tls_rng_ready(void)
{
    if (g_ready) return 1;
    /* Lazy retry.  net-synth is spawned by root and reaches its first entropy
     * request BEFORE orch's bootstrap runs orch_entropy_init() — measured on a
     * real boot: the request was refused at serial line 225 and orch seeded its
     * pool at line 322.  A one-shot seed at startup therefore left TLS/SSH
     * disabled for the whole uptime even though RDRAND was available, which is
     * fail-closed behaving correctly on a false negative.
     *
     * Retrying here costs one IPC per call while unseeded and exactly zero
     * afterwards, and it keeps the refusal meaningful: the ports stay closed
     * until real entropy actually arrives. */
    if (g_orch_ep != 0 && tls_rng_seed_from_orch(g_orch_ep) == 0) return 1;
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
        for (;;) seL4_Yield();
    }

    sotos_arc4random_buf(buf, len);
}
