/* SPDX-License-Identifier: MIT */
#include <microkit.h>
#include <string.h>
#include <sddf/util/printf.h>
#include <sddf/gpu/queue.h>
#include <sddf/gpu/events.h>
#include "layout.h"
#include "gpu_backend.h"

#define GPU_CH 1
#define RES_ID 1

/* setvar_vaddr en el SDF */
gpu_req_queue_t *gpu_req_queue;
gpu_resp_queue_t *gpu_resp_queue;
gpu_events_t *gpu_events;
uintptr_t gpu_driver_data;

static gpu_queue_handle_t q;
static uint32_t next_id;
static enum { ST_INFO, ST_CREATE, ST_ATTACH, ST_SCANOUT, ST_RUN } st;
static int inflight;

static void send(gpu_req_t r)
{
    /* El driver indexa reqsbk[req.id] sin acotar (lo remapea su virtualizador, que acá
     * no se usa): los ids se reciclan dentro de la capacidad de la cola. A lo sumo hay
     * dos pedidos en vuelo, así que no se repiten. Ver OPEN_PROBLEMS P-07. */
    r.id = next_id++ % L_GPU_QUEUE_CAP;
    if (gpu_enqueue_req(&q, r) != 0) {
        sddf_dprintf("compositor: cola GPU llena\n");
    } else {
        inflight++;
    }
}

void gpu_backend_init(gpu_backend_t *g)
{
    memset(g, 0, sizeof *g);
    gpu_queue_init(&q, gpu_req_queue, gpu_resp_queue, L_GPU_QUEUE_CAP);
    st = ST_INFO;
    send((gpu_req_t){ .code = GPU_REQ_GET_DISPLAY_INFO, .get_display_info = { .mem_offset = 0 } });
    microkit_notify(GPU_CH);
}

static void step(gpu_backend_t *g)
{
    switch (st) {
    case ST_INFO: {
        gpu_resp_get_display_info_t *di = (gpu_resp_get_display_info_t *)gpu_driver_data;
        int w = L_SCREEN_W, h = L_SCREEN_H;
        if (di->num_scanouts > 0 && di->scanouts[0].enabled) {
            w = (int)di->scanouts[0].rect.width;
            h = (int)di->scanouts[0].rect.height;
        }
        /* El tamaño lo dicta el dispositivo, pero nunca más que el framebuffer. */
        if (w <= 0 || h <= 0 || (uint64_t)w * (uint64_t)h * 4 > L_FB_SIZE) { w = L_SCREEN_W; h = L_SCREEN_H; }
        g->w = w; g->h = h;
        send((gpu_req_t){ .code = GPU_REQ_RESOURCE_CREATE_2D,
            .resource_create_2d = { .resource_id = RES_ID, .width = w, .height = h, .format = GPU_FORMAT_B8G8R8X8_UNORM } });
        st = ST_CREATE;
        break;
    }
    case ST_CREATE:
        send((gpu_req_t){ .code = GPU_REQ_RESOURCE_ATTACH_BACKING,
            .resource_attach_backing = { .resource_id = RES_ID, .mem_offset = 0, .mem_size = (uint32_t)(g->w * g->h * 4) } });
        st = ST_ATTACH;
        break;
    case ST_ATTACH:
        send((gpu_req_t){ .code = GPU_REQ_SET_SCANOUT,
            .set_scanout = { .resource_id = RES_ID, .scanout_id = 0, .rect = { 0, 0, g->w, g->h } } });
        st = ST_SCANOUT;
        break;
    case ST_SCANOUT:
        st = ST_RUN;
        g->ready = true;
        break;
    case ST_RUN:
        break;
    }
}

bool gpu_backend_on_notify(gpu_backend_t *g)
{
    bool was = g->ready;
    gpu_resp_t resp;
    while (gpu_dequeue_resp(&q, &resp) == 0) {
        inflight--;
        if (resp.status != GPU_RESP_OK) sddf_dprintf("compositor: GPU req %u status %d\n", resp.id, resp.status);
        if (st != ST_RUN) step(g);
    }
    if (st == ST_RUN && inflight == 0) {
        g->busy = false;
        if (g->dirty) gpu_backend_present(g);
    }
    if (inflight > 0) microkit_notify(GPU_CH);
    return !was && g->ready;
}

void gpu_backend_damage(gpu_backend_t *g, int x, int y, int w, int h)
{
    int x1 = x + w, y1 = y + h;
    if (x < 0) x = 0;
    if (y < 0) y = 0;
    if (x1 > g->w) x1 = g->w;
    if (y1 > g->h) y1 = g->h;
    if (x >= x1 || y >= y1) return;
    if (!g->dirty) { g->dx0 = x; g->dy0 = y; g->dx1 = x1; g->dy1 = y1; g->dirty = true; return; }
    if (x < g->dx0) g->dx0 = x;
    if (y < g->dy0) g->dy0 = y;
    if (x1 > g->dx1) g->dx1 = x1;
    if (y1 > g->dy1) g->dy1 = y1;
}

void gpu_backend_present(gpu_backend_t *g)
{
    if (!g->ready || !g->dirty || g->busy) return;
    gpu_rect_t r = { g->dx0, g->dy0, g->dx1 - g->dx0, g->dy1 - g->dy0 };
    g->dirty = false;
    g->busy = true;
    send((gpu_req_t){ .code = GPU_REQ_TRANSFER_TO_2D,
        .transfer_to_2d = { .resource_id = RES_ID, .rect = r, .mem_offset = (uint64_t)(r.y * g->w + r.x) * 4 } });
    send((gpu_req_t){ .code = GPU_REQ_RESOURCE_FLUSH, .resource_flush = { .resource_id = RES_ID, .rect = r } });
    microkit_notify(GPU_CH);
}
