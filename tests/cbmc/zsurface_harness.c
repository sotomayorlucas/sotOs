/* SPDX-License-Identifier: MIT
 * Arneses de CBMC para userland/zserver/zsurface.c: la validación que hace z-core de lo que un
 * cliente dice de sus buffers (sot/zsurface.h), antes de leer un píxel suyo.
 *
 *   HARNESS_SNAPSHOT  zs_snapshot con una página HOSTIL
 *   HARNESS_FIND      zs_find, igual, sobre la página entera de un cliente
 *   HARNESS_STABLE    zs_snapshot con una página que no cambia: acepta exactamente lo válido
 *
 * "Hostil" es el punto: con HOSTILE_PAGE cada lectura de un campo de la página devuelve un valor
 * cualquiera, y OTRO en la lectura siguiente del mismo campo. Es más de lo que puede hacer un
 * cliente (que tendría que ganarle una carrera a z-core), y cubre todo lo que puede hacer: si en
 * algún lugar se validara un valor y después se usara otra lectura del mismo campo (TOCTOU), la
 * prueba lo encuentra.
 *
 * Qué se comprueba, para toda página y todo tamaño de región:
 *   Z1  si se acepta: 1 <= num_bufs <= Z_SURFACE_BUFS_MAX y active_buf_idx < num_bufs
 *   Z2  si se acepta: offset + stride * height <= región, con stride >= 4 * width, sin que
 *       ninguna cuenta dé la vuelta. De ahí sale que TODO píxel (x < width, y < height) está
 *       adentro; eso último se comprueba además tal cual en superficies de hasta 64 de lado
 *       (HARNESS_SNAPSHOT con PIXEL_SIDE), que es donde el resolvedor llega
 *   Z3  el daño queda dentro de la superficie
 *   Z4  ningún acceso fuera de la página ni de la copia (los índices de buf_offset)
 *   Z5  (página quieta) se acepta si y solo si la descripción es válida, y la copia es la página
 *
 * Qué NO se comprueba acá: que quien usa la copia (core_main.c, decor.c) use solo la copia. Eso
 * es lectura del código, más el arnés del recorte (zscene_harness.c, HARNESS_BLIT).
 */
#include <stdbool.h>
#include <stdint.h>

uint32_t nondet_u32(void);

#ifdef HOSTILE_PAGE
#define ZS_LOAD(field) ((__typeof__(field))nondet_u32())
#else
#define ZS_LOAD(field) (field)
#endif
#include "zsurface.c"

/* Lo que tiene que valer de toda copia aceptada. */
static void accepted_is_safe(const zs_snap_t *snap, uint32_t frame)
{
    __CPROVER_assert(snap->num_bufs >= 1 && snap->num_bufs <= Z_SURFACE_BUFS_MAX && snap->active_buf_idx < snap->num_bufs,
                     "Z1 el indice de buffer esta dentro de los que hay");
    __CPROVER_assert(snap->width >= 1 && snap->width <= Z_SURFACE_SIDE_MAX && snap->height >= 1 && snap->height <= Z_SURFACE_SIDE_MAX,
                     "Z2 medidas dentro de los topes");
    __CPROVER_assert(snap->stride >= snap->width * 4u && (snap->stride & 3u) == 0 && (snap->offset & 3u) == 0, "Z2 stride y offset");
    __CPROVER_assert(snap->stride <= Z_SURFACE_SIDE_MAX * 4u, "Z2 stride dentro del tope");
    /* Con lo ya comprobado arriba los productos de abajo caben en 32 bits: se le dice al
     * resolvedor para que no arme multiplicadores de 64. Que no desbordan lo comprueba CBMC. */
    __CPROVER_assume(snap->stride <= Z_SURFACE_SIDE_MAX * 4u && snap->height <= Z_SURFACE_SIDE_MAX && snap->width <= Z_SURFACE_SIDE_MAX);
    __CPROVER_assert((uint64_t)snap->offset + snap->stride * snap->height <= (uint64_t)frame, "Z2 el buffer entra en la region");
#ifdef PIXEL_SIDE
    /* Todo pixel adentro: sale de lo anterior por aritmetica (y < height => y * stride <= (height - 1) * stride).
     * Se lo comprueba ademas, tal cual, para superficies de hasta PIXEL_SIDE de lado. */
    uint32_t x = nondet_u32(), y = nondet_u32();
    __CPROVER_assume(snap->width <= PIXEL_SIDE && snap->height <= PIXEL_SIDE && snap->stride <= PIXEL_SIDE * 8u && x < snap->width && y < snap->height);
    __CPROVER_assert((uint64_t)snap->offset + y * snap->stride + x * 4u + 4u <= (uint64_t)frame, "Z2 todo pixel de la superficie esta dentro de la region");
#endif
    __CPROVER_assert(snap->format == Z_FORMAT_ARGB8888 || snap->format == Z_FORMAT_XRGB8888, "Z2 formato conocido");
    __CPROVER_assert((uint64_t)snap->damage_x + snap->damage_w <= snap->width && (uint64_t)snap->damage_y + snap->damage_h <= snap->height,
                     "Z3 el dano queda dentro de la superficie");
}

#if defined(HARNESS_SNAPSHOT)
int main(void)
{
    z_surface_ctrl_t page;
    zs_snap_t snap;
    uint32_t frame = nondet_u32();
    if (zs_snapshot(&page, frame, &snap) == ZS_OK) {
        accepted_is_safe(&snap, frame);
    }
    return 0;
}
#elif defined(HARNESS_FIND)
int main(void)
{
    z_client_ctrl_t page;
    zs_snap_t snap;
    uint32_t frame = nondet_u32(), id = nondet_u32();
    int place = zs_find(&page, id, frame, &snap);
    __CPROVER_assert(place >= -1 && place < (int)Z_SURFACE_MAX, "Z4 el lugar es uno de la pagina, o ninguno");
    if (place >= 0) {
        /* Lo que devuelve es una copia que zs_snapshot acepto (HARNESS_SNAPSHOT dice que vale de
         * todas ellas); aca, que es la que se pidio y que sus indices son los de una aceptada. */
        __CPROVER_assert(id != 0 && snap.surface_id == id, "la superficie encontrada es la que se pidio");
        __CPROVER_assert(snap.num_bufs >= 1 && snap.num_bufs <= Z_SURFACE_BUFS_MAX && snap.active_buf_idx < snap.num_bufs
                             && snap.width >= 1 && snap.width <= Z_SURFACE_SIDE_MAX && snap.height >= 1 && snap.height <= Z_SURFACE_SIDE_MAX
                             && snap.stride >= snap.width * 4u && snap.stride <= Z_SURFACE_SIDE_MAX * 4u,
                         "Z1 y los topes de una copia aceptada");
    }
    return 0;
}
#elif defined(HARNESS_STABLE)
int main(void)
{
    z_surface_ctrl_t page;
    zs_snap_t snap;
    uint32_t frame = nondet_u32();
    bool in_range = page.num_bufs >= 1 && page.num_bufs <= Z_SURFACE_BUFS_MAX && page.active_buf_idx < page.num_bufs;
    uint32_t offset = in_range ? page.buf_offset[page.active_buf_idx] : 0;
    __CPROVER_assume(page.stride > Z_SURFACE_SIDE_MAX * 4u || page.height > Z_SURFACE_SIDE_MAX || page.stride * page.height < 0x10000000u);    /* trivial: guia al resolvedor */
    bool valid = page.surface_id != 0 && in_range && (page.format == Z_FORMAT_ARGB8888 || page.format == Z_FORMAT_XRGB8888)
                 && page.width >= 1 && page.width <= Z_SURFACE_SIDE_MAX && page.height >= 1 && page.height <= Z_SURFACE_SIDE_MAX
                 && page.stride >= page.width * 4u && page.stride <= Z_SURFACE_SIDE_MAX * 4u && (page.stride & 3u) == 0 && (offset & 3u) == 0
                 && (page.stride > Z_SURFACE_SIDE_MAX * 4u || page.height > Z_SURFACE_SIDE_MAX || (uint64_t)offset + page.stride * page.height <= (uint64_t)frame);
    zs_status_t status = zs_snapshot(&page, frame, &snap);
    __CPROVER_assert((status == ZS_OK) == valid, "Z5 se acepta si y solo si la descripcion es valida");
    if (status == ZS_OK) {
        __CPROVER_assert(snap.surface_id == page.surface_id && snap.offset == offset && snap.width == page.width && snap.height == page.height
                             && snap.stride == page.stride && snap.format == page.format && snap.active_buf_idx == page.active_buf_idx
                             && snap.commit_seq == page.commit_seq,
                         "Z5 la copia dice lo que dice la pagina");
        accepted_is_safe(&snap, frame);
    }
    return 0;
}
#endif
