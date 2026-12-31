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
 *
 * Época (v0.7). Un número de conexión nombra un LUGAR, y un lugar se reusa: lo que un extremo
 * manda sobre una conexión que acaba de terminar puede llegarle al otro cuando en ese lugar ya
 * hay una nueva. Para distinguirlas, quien abre (net_stack hacia el gate, el gate hacia un slot,
 * Shadow Twin hacia un gemelo) le pone a cada OPEN una época distinta de la anterior de ese
 * lugar, y los dos extremos la repiten en todo registro de esa conexión. Un DATA o un CLOSE cuya
 * época no es la de la conexión abierta en ese lugar es de una que ya no existe: se descarta, y
 * no es una falta de nadie. La época no autentica: es un eco, y cada extremo la compara con la
 * que él conoce. Da la vuelta después de 2^32 aperturas de un mismo lugar.
 * Es el único cambio de formato desde que se congeló: va al final del encabezado, que pasó de 8
 * a 12 bytes, sin mover lo que había.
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
    uint32_t epoch;       /* cuál de las conexiones que pasaron por `conn` es */
} sot_stream_hdr_t;
_Static_assert(sizeof(sot_stream_hdr_t) == 12, "el encabezado no tiene relleno: es lo que viaja");

/* Payload de OPEN desde net_stack: quién se conectó (informativo, no confiable). */
typedef struct sot_stream_open {
    uint32_t peer_ip;     /* orden de red */
    uint16_t peer_port;
    uint16_t local_port;
} sot_stream_open_t;
