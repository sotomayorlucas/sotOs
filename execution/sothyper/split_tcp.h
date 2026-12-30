/* SPDX-License-Identifier: MIT
 * split_tcp · el puente entre el flujo de cápsulas de mercury_gate y una
 * conexión TCP local hacia el invitado.
 *
 * Hacia afuera, este PD es un slot como LucAs: recibe de mercury_gate
 * registros sot/stream.h (OPEN, DATA con UNA cápsula MCP1, CLOSE) por un par
 * de anillos de un solo escritor y contesta con bytes crudos, que el gate
 * valida en `on_response`. Hacia adentro, donde LucAs entrega el contenido de
 * la cápsula en un recv() emulado, acá hay un kernel invitado con su propia
 * pila TCP: por cada conexión que Mercury aceptó se abre UNA conexión TCP al
 * puerto de servicio del invitado y por ella solo se escriben contenidos de
 * cápsulas verificadas.
 *
 *   OPEN(c)        -> tcp_connect(invitado:puerto)
 *   DATA(c, cap)   -> verificar firma, destino, contrato, secuencia y hash;
 *                     si pasa, el contenido va a la conexión; si no, se
 *                     descarta y se cuenta. Nada más llega al invitado.
 *   CLOSE(c)       -> cerrar la conexión local
 *   bytes del invitado -> DATA(c) hacia el gate, sin interpretar
 *   el invitado cierra o rechaza -> CLOSE(c) hacia el gate
 *
 * "Split-TCP": hay dos conexiones TCP (cliente <-> net_stack, VMM <-> invitado)
 * y entre ellas no viajan segmentos sino mensajes que un contrato aceptó. El
 * invitado nunca ve un segmento, una opción TCP ni una dirección del cliente.
 *
 * LÍMITES:
 *  - Un solo puerto de destino, fijo en el build (VM_TUNNEL_PORT).
 *  - Hasta SOT_STREAM_MAX_CONNS conexiones; el servidor de ejemplo atiende de
 *    a una.
 *  - Lo ya verificado espera en un buffer por conexión mientras TCP no lo
 *    acepta; si se llena, la conexión se corta (y se cuenta) antes que perder
 *    un mensaje en silencio.
 *  - Los temporizadores de lwIP avanzan cuando este PD corre (ver vmm.c).
 */
#pragma once
#include <stdbool.h>
#include <stdint.h>

typedef struct split_tcp_stats {
    uint64_t capsules_ok;        /* cápsulas verificadas y puestas en camino al invitado */
    uint64_t capsules_bad;       /* cápsulas que no verificaron: descartadas */
    int last_capsule_error;      /* MC_CAP_E_* de la última rechazada */
    uint64_t tcp_opened;         /* conexiones locales iniciadas */
    uint64_t tcp_established;    /* las que el invitado aceptó */
    uint64_t tcp_failed;         /* rechazadas, reseteadas o vencidas */
    uint64_t refused_not_running;/* OPEN con el invitado detenido */
    uint64_t overflowed;         /* cortadas por buffer de salida lleno */
    uint64_t capsules_orphan;    /* verificadas, pero su conexión local ya no existía: no se entregan */
    uint64_t bytes_to_guest;
    uint64_t bytes_from_guest;
} split_tcp_stats_t;

/* `gate_base`: par de anillos donde este PD es el extremo B. */
void split_tcp_init(void *gate_base);
/* Atiende lo que mandó mercury_gate. `guest_running`: si hay a quién conectarse. */
void split_tcp_from_gate(bool guest_running);
/* Corta todas las conexiones locales y avisa al gate (detención o reinicio). */
void split_tcp_abort_all(void);
/* true una vez si hay registros nuevos para el gate: hay que notificarlo. */
bool split_tcp_take_gate_dirty(void);
/* Conexiones locales abiertas en este momento. */
uint32_t split_tcp_active(void);
const split_tcp_stats_t *split_tcp_stats(void);
