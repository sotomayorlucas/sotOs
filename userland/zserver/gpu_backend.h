/* SPDX-License-Identifier: MIT
 * gpu_backend · cliente del driver virtio-gpu de sDDF (protocolo sddf/gpu).
 * El compositor es el único cliente, así que habla directo con el driver sin
 * el virtualizador de sDDF. El framebuffer es la "región de datos del cliente":
 * el driver solo conoce su dirección física (para ATTACH_BACKING) y no la mapea.
 */
#pragma once
#include <stdint.h>
#include <stdbool.h>

typedef struct gpu_backend {
    int w, h;
    bool ready;        /* scanout configurado */
    bool busy;         /* hay un transfer+flush en vuelo */
    bool dirty;        /* hay que volver a presentar cuando termine el actual */
    int dx0, dy0, dx1, dy1;
} gpu_backend_t;

void gpu_backend_init(gpu_backend_t *g);
/* Devuelve true si el backend pasó a `ready` en esta llamada. */
bool gpu_backend_on_notify(gpu_backend_t *g);
void gpu_backend_damage(gpu_backend_t *g, int x, int y, int w, int h);
void gpu_backend_present(gpu_backend_t *g);
