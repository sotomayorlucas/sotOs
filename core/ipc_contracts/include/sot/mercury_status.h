/* SPDX-License-Identifier: MIT
 * sot/mercury_status.h · página de estado de Mercury (mercury_gate la escribe,
 * el compositor y mercury-ui la leen en solo lectura).
 *
 * Es un seqlock de un solo escritor: `seq` impar = escritura en curso. El
 * lector copia, relee `seq` y reintenta si cambió o es impar.
 */
#pragma once
#include <stddef.h>
#include <stdint.h>

#define SOT_MERC_STATUS_MAGIC 0x5354434Du /* "MCTS" */

enum { SOT_PROFILE_HARDENING = 0, SOT_PROFILE_DECEPTION = 1 };

#define SOT_MERC_STATUS_SLOTS 4u           /* lugar en los dos arreglos de v0.2 y v0.3 */
#define SOT_MERC_STATUS_MORE 12u           /* lugar en los de v0.9: los slots 4 en adelante */
#define SOT_MERC_STATUS_SLOTS_MAX (SOT_MERC_STATUS_SLOTS + SOT_MERC_STATUS_MORE)
#define SOT_MERC_SLOT_ABSENT 0xffffffffu   /* el slot no existe en este sistema */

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
    /* Agregado en v0.2 (al final: los campos anteriores no se movieron). */
    uint32_t nslots;           /* cuántas entradas de slot_attenuation valen */
    uint32_t slot_attenuation[SOT_MERC_STATUS_SLOTS];  /* máscara por slot, o SOT_MERC_SLOT_ABSENT */
    /* Agregado en v0.3 (al final: los campos anteriores no se movieron). Los señuelos del
     * perfil deception, por clase. `decoyed`, de más arriba, es la suma de las tres. */
    uint32_t _pad_v03;
    uint64_t decoy_exceptions; /* fuera de contrato: contestados con una excepción de la tabla del slot */
    uint64_t decoy_reads;      /* lecturas no permitidas por la atenuación: contestadas con valores de la tabla */
    uint64_t decoy_writes;     /* escrituras no permitidas: contestadas como si se hubieran hecho */
    uint64_t slot_decoyed[SOT_MERC_STATUS_SLOTS];      /* señuelos de cualquier clase, por slot */
    /* Agregado en v0.9 (al final): lo mismo para los slots que no entran en los arreglos de
     * arriba. Se leen y se escriben con las funciones de abajo, que eligen el arreglo. */
    uint32_t more_attenuation[SOT_MERC_STATUS_MORE];
    uint64_t more_decoyed[SOT_MERC_STATUS_MORE];
} sot_merc_status_t;
_Static_assert(sizeof(sot_merc_status_t) <= 0x1000, "la pagina de estado es una pagina");

static inline uint32_t sot_merc_slot_attenuation(const sot_merc_status_t *s, uint32_t slot)
{
    return slot < SOT_MERC_STATUS_SLOTS ? s->slot_attenuation[slot] : s->more_attenuation[slot - SOT_MERC_STATUS_SLOTS];
}
static inline uint64_t sot_merc_slot_decoyed(const sot_merc_status_t *s, uint32_t slot)
{
    return slot < SOT_MERC_STATUS_SLOTS ? s->slot_decoyed[slot] : s->more_decoyed[slot - SOT_MERC_STATUS_SLOTS];
}
static inline void sot_merc_slot_set(sot_merc_status_t *s, uint32_t slot, uint32_t attenuation, uint64_t decoyed)
{
    if (slot < SOT_MERC_STATUS_SLOTS) {
        s->slot_attenuation[slot] = attenuation;
        s->slot_decoyed[slot] = decoyed;
    } else {
        s->more_attenuation[slot - SOT_MERC_STATUS_SLOTS] = attenuation;
        s->more_decoyed[slot - SOT_MERC_STATUS_SLOTS] = decoyed;
    }
}

/* El tamaño de la página en v0.2: un lector compilado entonces copia este prefijo y lo
 * que lee sigue valiendo. */
#define SOT_MERC_STATUS_V02_BYTES 88u
_Static_assert(offsetof(sot_merc_status_t, _pad_v03) + 4 == SOT_MERC_STATUS_V02_BYTES,
               "los campos de v0.2 no se movieron");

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
