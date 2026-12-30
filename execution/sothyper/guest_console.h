/* SPDX-License-Identifier: MIT
 * guest_console · consola del invitado: virtio-console de libvmm <-> un par de
 * anillos sot/ring.h hacia sotsh_orch.
 *
 * El invitado no tiene UART. Lo que escribe en /dev/hvc0 llega a la emulación
 * de libvmm, que lo deja en una cola serie de sDDF PRIVADA de este PD (esas
 * colas tienen dos escritores por región, así que no se comparten con nadie);
 * de ahí este módulo lo pasa al anillo de un solo escritor que lee sotsh_orch.
 * El camino inverso lleva al invitado lo que el operador escribe.
 *
 * La consola nunca frena al invitado: si sotsh no consume, lo que no entra se
 * descarta y se cuenta.
 */
#pragma once
#include <stdbool.h>
#include <stdint.h>

typedef struct guest_console_stats {
    uint64_t bytes_out;          /* invitado -> operador */
    uint64_t bytes_out_dropped;  /* descartados por anillo lleno */
    uint64_t bytes_in;           /* operador -> invitado */
    uint64_t bytes_in_dropped;
} guest_console_stats_t;

/* `ring_base`: par de anillos donde este PD es el extremo B. `notify_ch`: canal
 * que libvmm señala al transmitir (el de sotsh_orch). Registra el dispositivo. */
bool guest_console_init(void *ring_base, int notify_ch);
/* Vuelve el dispositivo y las colas privadas al estado inicial. */
void guest_console_reset(void);
/* Pasa al anillo lo que el invitado escribió. true si hay que avisar a sotsh. */
bool guest_console_pump_out(void);
/* Pasa al invitado lo que el operador escribió. */
void guest_console_pump_in(void);
const guest_console_stats_t *guest_console_stats(void);
