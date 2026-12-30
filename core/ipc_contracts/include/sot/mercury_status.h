/* SPDX-License-Identifier: MIT
 * sot/mercury_status.h · página de estado de Mercury (mercury_gate la escribe,
 * el compositor y mercury-ui la leen en solo lectura).
 *
 * Es un seqlock de un solo escritor: `seq` impar = escritura en curso. El
 * lector copia, relee `seq` y reintenta si cambió o es impar.
 */
#pragma once
#include <stdint.h>

#define SOT_MERC_STATUS_MAGIC 0x5354434Du /* "MCTS" */

enum { SOT_PROFILE_HARDENING = 0, SOT_PROFILE_DECEPTION = 1 };

typedef struct sot_merc_status {
    uint32_t magic;
    volatile uint32_t seq;
    uint32_t profile;          /* SOT_PROFILE_* */
    uint32_t attenuation;      /* máscara de atenuación vigente del slot 0 */
    uint64_t accepted;
    uint64_t rejected;
    uint64_t attenuated;
    uint64_t decoyed;
    uint64_t shadow_alerts;    /* lo incrementa gate al recibir alerta de shadow */
    uint64_t conns;
} sot_merc_status_t;

static inline int sot_merc_status_read(const sot_merc_status_t *src, sot_merc_status_t *out)
{
    for (int tries = 0; tries < 8; tries++) {
        uint32_t s0 = __atomic_load_n(&src->seq, __ATOMIC_ACQUIRE);
        if (s0 & 1) continue;
        *out = *src;
        if (__atomic_load_n(&src->seq, __ATOMIC_ACQUIRE) == s0) return out->magic == SOT_MERC_STATUS_MAGIC;
    }
    return 0;
}
