/* SPDX-License-Identifier: MIT
 * sot/verdict.h · veredictos de Shadow Twin: mercury_shadow -> mercury_gate.
 *
 * Un anillo simple (sot/ring.h): lo escribe solo mercury_shadow y lo lee solo
 * mercury_gate. Cada registro es un sot_verdict_t seguido de `reply_len` bytes
 * (lo que contestó el gemelo). Shadow manda uno por cada hallazgo sobre una
 * muestra del tap: un diferencial (Tipo I a IV) o un gemelo que no terminó a
 * tiempo.
 *
 * Para qué: el artefacto `.mrepro` (sot/evidence.h) lo arma y lo persiste el
 * gate, que es quien tiene la entrada cruda y el veredicto del contrato. De
 * shadow toma solo lo que shadow sabe: la clase de hallazgo, el veredicto del
 * gemelo y su respuesta. Así mercury_shadow, que procesa lo que contesta
 * código legado, no necesita un camino propio hacia el almacenamiento.
 *
 * El gate valida las longitudes contra el registro, acota `reply_len` y busca
 * `tap_seq` entre las muestras que él mismo mandó; si no la encuentra descarta
 * el veredicto y lo cuenta. Si el anillo está lleno shadow descarta y cuenta.
 */
#pragma once
#include <stdint.h>

#define SOT_VERDICT_REPLY_MAX 260u

typedef struct sot_verdict {
    uint64_t tap_seq;         /* la muestra del tap sobre la que se opina (sot_tap_hdr_t.seq) */
    uint8_t differential;     /* SOT_MEV_SHADOW_* (sot/mercury_events.h) */
    uint8_t _rsvd;
    uint16_t twin_status;     /* SOT_TWIN_* (sot/evidence.h) */
    uint32_t reply_len;       /* bytes que siguen */
} sot_verdict_t;              /* 16 bytes */
