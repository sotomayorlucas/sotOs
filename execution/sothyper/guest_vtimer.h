/* SPDX-License-Identifier: MIT
 * guest_vtimer · la interrupción del temporizador virtual del invitado cuando
 * el invitado todavía no la habilitó en su GIC.
 *
 * seL4 entrega cada disparo del temporizador virtual como una falta
 * (VPPIEvent) y deja la interrupción enmascarada hasta que el VMM la reconoce.
 * libvmm la inyecta en el GIC virtual; si el invitado no tiene habilitada esa
 * interrupción, libvmm la descarta y la reconoce igual. Con el temporizador
 * todavía disparado, el kernel vuelve a entregarla de inmediato: un ciclo sin
 * fin en el VMM, que tiene más prioridad que la VM, y el invitado no corre
 * nunca más.
 *
 * Pasa al reiniciar el invitado: el temporizador del arranque anterior sigue
 * armado (seL4 no deja apagarlo desde afuera mientras ese vCPU es el "actual"
 * del núcleo) y el kernel nuevo todavía no habilitó la interrupción.
 *
 * Este módulo se pone delante de libvmm para ese único caso: si la
 * interrupción no se puede entregar, la deja ESTACIONADA (enmascarada, sin
 * reconocer) y la reconoce recién cuando el invitado la habilita. No se pierde
 * ni se repite.
 *
 * Para saber si está habilitada lee el estado del GIC virtual de libvmm, por
 * sus cabeceras; no lo modifica.
 */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Llegó un VPPIEvent. true: quedó estacionado acá y libvmm no debe verlo.
 * false: el invitado puede recibirlo; que lo inyecte libvmm. */
bool guest_vtimer_park(size_t vcpu_id, uint64_t irq);
/* El invitado tocó su GIC: si había un disparo estacionado y ya lo puede
 * recibir, se reconoce (el kernel lo vuelve a entregar si sigue pendiente). */
void guest_vtimer_unpark(size_t vcpu_id);
/* Veces que un disparo se estacionó. */
uint64_t guest_vtimer_parked_total(void);

/* Diagnóstico, para `status`: qué interrupciones tiene cargadas el invitado en este
 * momento (inyectadas y todavía sin terminar de atender), según el GIC virtual. Solo lee. */
#define GUEST_IRQ_DIAG_MAX 4
typedef struct guest_irq_diag {
    unsigned count;
    int irq[GUEST_IRQ_DIAG_MAX];
} guest_irq_diag_t;
guest_irq_diag_t guest_irq_diag(size_t vcpu_id);
