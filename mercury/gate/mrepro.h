/* SPDX-License-Identifier: MIT
 * mrepro · armado de artefactos `.mrepro` en mercury_gate.
 *
 * Un `.mrepro` junta lo que sabe el gate (la entrada cruda, el veredicto del
 * contrato, el slot) con lo que sabe Shadow Twin (qué hizo el gemelo). El gate
 * no espera a Shadow Twin: recuerda las últimas muestras que mandó al tap y,
 * cuando llega un veredicto (sot/verdict.h), busca la muestra por su secuencia.
 *
 * Es una memoria acotada, no una sesión: MREPRO_REMEMBERED muestras, la más
 * vieja se pisa. Un veredicto que llega cuando su muestra ya se pisó no produce
 * artefacto; quien llama lo cuenta. Sin estado global: todo vive en
 * mrepro_cache_t, y este archivo no depende de Microkit (lo prueba
 * tests/host/gate_test.c a través del gate).
 */
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <sot/evidence.h>
#include <sot/verdict.h>

#define MREPRO_REMEMBERED 16u

typedef struct mrepro_sample {
    uint64_t tap_seq;
    uint8_t slot;
    uint8_t used;
    uint16_t conn;
    uint16_t contract_status;
    uint32_t contract_err_at;
    uint32_t len;
    uint8_t input[SOT_MREPRO_INPUT_MAX];
} mrepro_sample_t;

typedef struct mrepro_cache {
    mrepro_sample_t samples[MREPRO_REMEMBERED];
    uint32_t next;
} mrepro_cache_t;

/* Recuerda una muestra que se acaba de mandar al tap. `input` se copia. */
void mrepro_remember(mrepro_cache_t *cache, uint64_t tap_seq, uint8_t slot, uint16_t conn, uint16_t contract_status,
                     uint32_t contract_err_at, const uint8_t *input, uint32_t len);

/* El slot de la muestra `tap_seq`, o -1 si ya no se recuerda. */
int mrepro_slot_of(const mrepro_cache_t *cache, uint64_t tap_seq);

/* Arma en `out` el artefacto del veredicto `v` (ya validado por quien llama:
 * `reply` tiene v->reply_len bytes y no más de SOT_VERDICT_REPLY_MAX). Devuelve
 * su longitud, o 0 si la muestra ya no se recuerda o no entra en `cap`. */
size_t mrepro_build(const mrepro_cache_t *cache, const sot_verdict_t *v, const uint8_t *reply,
                    const uint8_t grammar_hash[32], uint8_t *out, size_t cap);
