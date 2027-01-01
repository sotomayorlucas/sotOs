/* SPDX-License-Identifier: MIT
 * guest_wl · el dispositivo de un túnel Wayland: una virtio-console de libvmm,
 * dedicada. Hay uno por cliente Wayland del invitado (VM_WL_CLIENTS); allá son
 * /dev/hvc1, hvc2 y hvc3, y cada uno lo abre su wl_proxy.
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
#include <sddf/serial/queue.h>
#include <libvmm/libvmm.h>

typedef struct guest_wl_stats {
    uint64_t bytes_from_guest;
    uint64_t bytes_to_guest;
} guest_wl_stats_t;

/* Capacidad de cada cola serie privada: potencias de 2, como las usa sDDF. Este PD vacía entera
 * la que recibe del invitado después de cada salida suya, así que nunca acumula más que una tanda
 * de tramas. */
#define GUEST_WL_FROM_BYTES 16384u
#define GUEST_WL_TO_BYTES 8192u

typedef struct guest_wl {
    serial_queue_t from_queue, to_queue;
    char from_data[GUEST_WL_FROM_BYTES], to_data[GUEST_WL_TO_BYTES];
    serial_queue_handle_t from_guest, to_guest;
    struct virtio_console_device device;
    guest_wl_stats_t stats;
} guest_wl_t;

/* Registra el dispositivo del cliente `which` (0 a VM_WL_CLIENTS - 1). `notify_ch`: canal que libvmm señala cuando el
 * invitado transmite; tiene que existir en el SDF. */
bool guest_wl_init(guest_wl_t *g, unsigned which, int notify_ch);
/* Vuelve el dispositivo y las colas privadas al estado inicial. */
void guest_wl_reset(guest_wl_t *g);
/* Retira hasta `max` bytes de lo que el invitado escribió. */
uint32_t guest_wl_read(guest_wl_t *g, uint8_t *bytes, uint32_t max);
/* Deja bytes para el invitado; devuelve cuántos entraron. */
uint32_t guest_wl_write(guest_wl_t *g, const uint8_t *bytes, uint32_t len);
/* Después de mover bytes: que libvmm entregue lo nuevo y retome lo que el
 * invitado tenía a medio transmitir. */
void guest_wl_kick(guest_wl_t *g);
