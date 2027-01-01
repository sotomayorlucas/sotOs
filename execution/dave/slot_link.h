/* SPDX-License-Identifier: MIT
 * slot_link · el extremo de un slot en su enlace con mercury_gate.
 *
 * Las conexiones que Mercury le abre al slot (sot/stream.h), con su época y lo
 * que llegó de cada una después de verificar su cápsula. Es lo que LucAs tiene
 * adentro de lucas.c, acá como biblioteca: LucAs está congelado y no se toca, y
 * dAVE necesita lo mismo.
 *
 * Una conexión se nombra con su lugar y su época: quien guardó el nombre de una
 * que ya no existe no lee, no escribe ni cierra la que la reemplazó.
 *
 * Sin estado global y sin Microkit: quien la usa notifica cuando `dirty`.
 */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sot/ring.h>
#include <sot/stream.h>
#include "capsule.h"

#define SLOT_INBOX_BYTES 1024u

typedef enum { SLOT_CONN_FREE, SLOT_CONN_PENDING, SLOT_CONN_ACCEPTED } slot_conn_state_t;

typedef struct slot_conn {
    slot_conn_state_t state;
    bool peer_closed;
    uint32_t epoch;
    uint32_t head, tail;                    /* bytes pendientes de entregar */
    uint8_t inbox[SLOT_INBOX_BYTES];
} slot_conn_t;

typedef struct slot_conn_name {
    uint16_t place;
    uint32_t epoch;
} slot_conn_name_t;

typedef struct slot_link {
    sot_duplex_t gate;
    mc_capsule_ctx_t capsules;              /* solo la clave pública: este extremo no firma nada */
    slot_conn_t conns[SOT_STREAM_MAX_CONNS];
    bool dirty;                             /* hay registros nuevos para el gate */
    int last_capsule_error;
    uint64_t n_ok, n_bad, n_orphan;
} slot_link_t;

void slot_link_init(slot_link_t *l, void *rings, size_t ring_bytes, const char *self, const char *peer,
                    const uint8_t contract_hash[32], const uint8_t *link_public);
/* Atiende lo que mandó el gate. */
void slot_link_receive(slot_link_t *l);
/* Toma una conexión que espera ser aceptada. false si no hay ninguna. */
bool slot_link_accept(slot_link_t *l, slot_conn_name_t *name);

typedef enum { SLOT_READ_DATA, SLOT_READ_END, SLOT_READ_WAIT } slot_read_t;
/* Copia hasta `len` bytes en `dst`; en `*got`, cuántos. SLOT_READ_WAIT: todavía no hay nada. */
slot_read_t slot_link_read(slot_link_t *l, slot_conn_name_t name, uint8_t *dst, uint32_t len, uint32_t *got);
/* Devuelve los bytes tomados (0 si el anillo está lleno), o -1 si la conexión ya no existe. */
int slot_link_write(slot_link_t *l, slot_conn_name_t name, const uint8_t *src, uint32_t len);
void slot_link_close(slot_link_t *l, slot_conn_name_t name);
void slot_link_close_all(slot_link_t *l);
