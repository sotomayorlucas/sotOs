/* SPDX-License-Identifier: MIT
 * sot/stream.h · flujos orientados a conexión entre PDs, sobre un sot_duplex.
 *
 * Dos usos, mismo formato de registro:
 *   net_stack <-> mercury_gate   bytes crudos de TCP (lado NO confiable de la frontera)
 *   mercury_gate <-> slot        cápsulas (sot/capsule.h): un mensaje validado por registro
 *
 * Cada registro (sot_ring_put_rec) es un sot_stream_hdr_t seguido de `len` bytes.
 * El receptor valida `conn < SOT_STREAM_MAX_CONNS` y `len` contra el registro.
 *
 * Desde v0.3 (nota agregada; el formato no cambió): SOT_STREAM_MAX_CONNS es el
 * tope de conexiones de UN slot, que es como las numera el gate hacia él. Entre
 * net_stack y mercury_gate cada slot tiene su propio rango de ids y el tope es
 * L_NET_CONNS (system/include/layout.h).
 */
#pragma once
#include <stdint.h>

#define SOT_STREAM_MAX_CONNS 4u
#define SOT_STREAM_CHUNK 1024u

enum { SOT_STREAM_OPEN = 1, SOT_STREAM_DATA = 2, SOT_STREAM_CLOSE = 3 };

typedef struct sot_stream_hdr {
    uint8_t type;
    uint8_t _rsvd;
    uint16_t conn;
    uint32_t len;
} sot_stream_hdr_t;

/* Payload de OPEN desde net_stack: quién se conectó (informativo, no confiable). */
typedef struct sot_stream_open {
    uint32_t peer_ip;     /* orden de red */
    uint16_t peer_port;
    uint16_t local_port;
} sot_stream_open_t;
