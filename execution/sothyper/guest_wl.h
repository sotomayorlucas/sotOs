/* SPDX-License-Identifier: MIT
 * guest_wl · el dispositivo del túnel Wayland: una segunda virtio-console de
 * libvmm, dedicada. En el invitado es /dev/hvc1 y la abre wl_proxy.
 *
 * Reusa el mecanismo que ya funciona para la consola del invitado
 * (guest_console.c): libvmm emula el dispositivo y deja los bytes en colas
 * serie de sDDF PRIVADAS de este PD. Este módulo solo saca y pone bytes en
 * esas colas; qué significan lo sabe wl_tunnel.c.
 *
 * A diferencia de la consola, acá no se descarta: lo que no entra hoy hacia el
 * invitado queda en wl_tunnel para la próxima pasada, y lo que el invitado
 * escribió se retira SIEMPRE entero en cada pasada, para que nunca quede
 * esperando lugar.
 */
#pragma once
#include <stdbool.h>
#include <stdint.h>

typedef struct guest_wl_stats {
    uint64_t bytes_from_guest;
    uint64_t bytes_to_guest;
} guest_wl_stats_t;

/* Registra el dispositivo. `notify_ch`: canal que libvmm señala cuando el
 * invitado transmite; tiene que existir en el SDF. */
bool guest_wl_init(int notify_ch);
/* Vuelve el dispositivo y las colas privadas al estado inicial. */
void guest_wl_reset(void);
/* Retira hasta `max` bytes de lo que el invitado escribió. */
uint32_t guest_wl_read(uint8_t *bytes, uint32_t max);
/* Deja bytes para el invitado; devuelve cuántos entraron. */
uint32_t guest_wl_write(const uint8_t *bytes, uint32_t len);
/* Después de mover bytes: que libvmm entregue lo nuevo y retome lo que el
 * invitado tenía a medio transmitir. */
void guest_wl_kick(void);
const guest_wl_stats_t *guest_wl_stats(void);
