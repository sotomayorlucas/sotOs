/* SPDX-License-Identifier: MIT
 * guest_link · el enlace Ethernet privado entre el invitado y la pila TCP
 * local del VMM.
 *
 * La NIC virtio-net que emula libvmm espera colas de red de sDDF. En el
 * ejemplo de upstream esas colas van a un virtualizador y de ahí al driver
 * físico: el invitado queda en la red real. Acá las colas son memoria PRIVADA
 * de este PD y del otro lado está lwIP, con una interfaz de red cuyo "cable"
 * es este módulo:
 *
 *   invitado -> virtio-net (libvmm) -> cola privada -> tunnel_filter -> lwIP
 *   lwIP -> cola privada -> virtio-net (libvmm) -> invitado
 *
 * No hay ningún otro consumidor de esas colas: una trama que el filtro
 * descarta no tiene a dónde ir. Eso, y no el filtro, es lo que impide el
 * egreso directo; el filtro reduce además lo que llega a lwIP y deja contado
 * qué intentó hacer el invitado.
 *
 * LÍMITES:
 *  - La emulación de dispositivos de libvmm procesa datos que controla el
 *    invitado y no fue auditada por este proyecto. Se asume que un invitado
 *    hostil puede comprometer este PD. El VMM no forma parte del TCB de la
 *    frontera: lo que gana quien lo compromete es lo que el slot ya tiene
 *    (mandarle bytes a mercury_gate, que los valida).
 *  - Si el invitado no repone buffers de recepción, las tramas hacia él se
 *    pierden (se cuentan) y TCP las retransmite.
 */
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "tunnel_filter.h"

typedef struct guest_link_stats {
    uint64_t frames_from_guest;             /* todas las que el invitado transmitió */
    uint64_t frames_to_guest;
    uint64_t dropped[TUNNEL_VERDICTS];      /* por veredicto del filtro; [TUNNEL_PASS] queda en 0 */
    uint64_t dropped_no_memory;             /* aceptadas por el filtro, sin pbuf para entregarlas */
    uint64_t dropped_to_guest;              /* sin buffer libre hacia el invitado */
} guest_link_stats_t;

/* Estado de la NIC virtio tal como la dejó el invitado, para `status`. */
typedef struct guest_link_state {
    uint32_t device_status;                 /* registro Status de virtio (0xf: el driver del invitado terminó de iniciar) */
    uint32_t interrupt_status;
    bool rx_ready, tx_ready;                /* el invitado configuró cada cola */
} guest_link_state_t;
guest_link_state_t guest_link_state(void);

/* Arma las colas privadas, registra la NIC virtio-net y levanta la interfaz de lwIP. */
bool guest_link_init(void);
/* Vuelve la NIC y las colas al estado inicial (reinicio del invitado). */
void guest_link_reset(void);
/* Filtra y entrega a lwIP lo que el invitado transmitió desde la última llamada. */
void guest_link_poll(void);
/* Avisa al invitado si quedaron tramas encoladas para él. */
void guest_link_flush(void);
const guest_link_stats_t *guest_link_stats(void);
/* Total de tramas descartadas por el filtro, por cualquier motivo. */
uint64_t guest_link_dropped_total(void);
