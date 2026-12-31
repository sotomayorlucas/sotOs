/* SPDX-License-Identifier: MIT
 * zsurface · ver zsurface.h.
 */
#include "zsurface.h"

/* Una lectura de un campo de la página compartida. La prueba con CBMC la cambia
 * por "cualquier valor, y otro en cada lectura": si lo que sigue fuera correcto
 * solo cuando la página se queda quieta, ahí se vería. */
#ifndef ZS_LOAD
#define ZS_LOAD(field) __atomic_load_n(&(field), __ATOMIC_ACQUIRE)
#endif

#define STRIDE_MAX (Z_SURFACE_SIDE_MAX * 4u)
#ifndef COPY_TRIES
#define COPY_TRIES 3
#endif

/* Copia los campos, una lectura cada uno. */
static void copy_fields(const z_surface_ctrl_t *shared, z_surface_ctrl_t *mine)
{
    mine->surface_id = ZS_LOAD(shared->surface_id);
    mine->num_bufs = ZS_LOAD(shared->num_bufs);
    for (unsigned i = 0; i < Z_SURFACE_BUFS_MAX; i++) {
        mine->buf_offset[i] = ZS_LOAD(shared->buf_offset[i]);
    }
    mine->width = ZS_LOAD(shared->width);
    mine->height = ZS_LOAD(shared->height);
    mine->stride = ZS_LOAD(shared->stride);
    mine->format = ZS_LOAD(shared->format);
    mine->active_buf_idx = ZS_LOAD(shared->active_buf_idx);
    mine->damage_x = ZS_LOAD(shared->damage_x);
    mine->damage_y = ZS_LOAD(shared->damage_y);
    mine->damage_w = ZS_LOAD(shared->damage_w);
    mine->damage_h = ZS_LOAD(shared->damage_h);
}

/* Valida la copia. De acá en más no se vuelve a mirar la página. */
static zs_status_t judge(const z_surface_ctrl_t *mine, uint32_t frame_bytes, zs_snap_t *out)
{
    if (mine->surface_id == 0) return ZS_E_FREE;
    if (mine->num_bufs == 0 || mine->num_bufs > Z_SURFACE_BUFS_MAX) return ZS_E_BUFS;
    if (mine->active_buf_idx >= mine->num_bufs) return ZS_E_INDEX;
    if (mine->format != Z_FORMAT_ARGB8888 && mine->format != Z_FORMAT_XRGB8888) return ZS_E_FORMAT;
    if (mine->width == 0 || mine->height == 0 || mine->width > Z_SURFACE_SIDE_MAX || mine->height > Z_SURFACE_SIDE_MAX) return ZS_E_SIZE;
    if (mine->stride < mine->width * 4u || mine->stride > STRIDE_MAX || (mine->stride & 3u)) return ZS_E_STRIDE;
    uint32_t offset = mine->buf_offset[mine->active_buf_idx];
    /* Con los topes de arriba el producto es menor que 2^26: no desborda. La suma va en 64 bits. */
    uint32_t span = mine->stride * mine->height;
    if ((offset & 3u) || (uint64_t)offset + span > (uint64_t)frame_bytes) return ZS_E_BOUNDS;
    *out = (zs_snap_t){
        .surface_id = mine->surface_id, .num_bufs = mine->num_bufs, .active_buf_idx = mine->active_buf_idx, .offset = offset,
        .width = mine->width, .height = mine->height, .stride = mine->stride, .format = mine->format,
        .commit_seq = mine->commit_seq,
    };
    /* El daño es una pista para repintar menos: se recorta, no se rechaza. */
    out->damage_x = mine->damage_x < mine->width ? mine->damage_x : mine->width;
    out->damage_y = mine->damage_y < mine->height ? mine->damage_y : mine->height;
    out->damage_w = mine->damage_w < mine->width - out->damage_x ? mine->damage_w : mine->width - out->damage_x;
    out->damage_h = mine->damage_h < mine->height - out->damage_y ? mine->damage_h : mine->height - out->damage_y;
    return ZS_OK;
}

zs_status_t zs_snapshot(const z_surface_ctrl_t *shared, uint32_t frame_bytes, zs_snap_t *out)
{
    z_surface_ctrl_t mine;
    /* `commit_seq` se lee antes y después: si cambió, el cliente estaba publicando y se copia
     * de nuevo, unas pocas veces. Es para mostrar un cuadro coherente; la seguridad no depende
     * de eso, porque lo que se valida es siempre la copia. */
    for (int attempt = 0; attempt < COPY_TRIES; attempt++) {
        uint32_t before = ZS_LOAD(shared->commit_seq);
        copy_fields(shared, &mine);
        mine.commit_seq = ZS_LOAD(shared->commit_seq);
        if (mine.commit_seq == before) break;
    }
    return judge(&mine, frame_bytes, out);
}

int zs_find(const z_client_ctrl_t *page, uint32_t surface_id, uint32_t frame_bytes, zs_snap_t *out)
{
    if (!page || surface_id == 0 || ZS_LOAD(page->magic) != Z_SURFACE_MAGIC) return -1;
    for (unsigned i = 0; i < Z_SURFACE_MAX; i++) {
        zs_snap_t snap;
        /* El id que cuenta es el de la copia: no se vuelve a leer para compararlo. */
        if (zs_snapshot(&page->surface[i], frame_bytes, &snap) == ZS_OK && snap.surface_id == surface_id) {
            *out = snap;
            return (int)i;
        }
    }
    return -1;
}

const char *zs_why(zs_status_t status)
{
    static const char *const why[] = { "vale", "lugar libre", "cantidad de buffers", "indice de buffer", "formato", "medidas", "stride",
                                       "el buffer no entra en la region" };
    return status <= ZS_E_BOUNDS ? why[status] : "?";
}
