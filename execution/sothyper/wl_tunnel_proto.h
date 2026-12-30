/* SPDX-License-Identifier: MIT
 * wl_tunnel_proto.h · el formato de cable del túnel Wayland entre el proxy
 * que corre dentro del invitado (guest/wl_proxy.c) y el VMM (wl_tunnel.c).
 *
 * El transporte es un flujo de bytes confiable y ordenado: una segunda
 * virtio-console (en el invitado, /dev/hvc1). Sobre ese flujo viajan tramas:
 * un encabezado fijo de WLT_HDR_BYTES y hasta WLT_PAYLOAD_MAX bytes.
 *
 *   offset 0  'W' 'T'            marca
 *          2  tipo               WLT_G_* (invitado -> VMM) o WLT_H_* (VMM -> invitado)
 *          3  0                  reservado
 *          4  len     u32 LE     bytes de contenido que siguen
 *          8  arg0    u32 LE
 *         12  arg1    u32 LE
 *
 * Qué viaja:
 *  - Los bytes del socket Wayland del cliente, en los dos sentidos, sin
 *    interpretar (WLT_G_DATA, WLT_H_EVENTS).
 *  - Los descriptores no cruzan. En su lugar viaja un identificador de un
 *    byte por descriptor, empaquetado en arg1 (el primero en el byte bajo):
 *      * un descriptor que manda el cliente es, para el proxy, memoria de un
 *        pool de wl_shm: lo mapea, le da un id de pool (0..WLT_POOLS-1) y le
 *        avisa al VMM su tamaño (WLT_G_POOL_OPEN). WLT_FD_INVALID si no pudo.
 *      * un descriptor que el VMM le manda al cliente (el mapa de teclado) es
 *        un archivo que el proxy arma con el contenido que recibe
 *        (WLT_H_FILE, WLT_H_FILE_DATA); su id es WLT_FILE_BASE + n.
 *  - Los píxeles: el proxy guarda una copia de cada pool y, antes de reenviar
 *    cada tanda de bytes del cliente, manda los bloques de WLT_BLOCK bytes que
 *    cambiaron (WLT_G_POOL_DATA). El VMM mantiene con eso un espejo del pool,
 *    que es la memoria que lee wayland_bridge al copiar en cada commit.
 *
 * Ningún extremo confía en el otro: los dos validan marca, tipo, largo e
 * identificadores antes de usar una trama. El VMM, además, acota cada
 * escritura contra el tamaño del espejo. Una trama cuyo encabezado no se puede
 * creer deja el túnel inservible hasta que el invitado se reinicie: ya no se
 * sabe dónde empieza la siguiente.
 *
 * Esta cabecera la incluyen los dos lados y no depende de nada más.
 */
#pragma once
#include <stdint.h>

#define WLT_MAGIC0 0x57u            /* 'W' */
#define WLT_MAGIC1 0x54u            /* 'T' */
#define WLT_HDR_BYTES 16u
#define WLT_BLOCK 4096u             /* granularidad con que se comparan y mandan los pools */
#define WLT_PAYLOAD_MAX 4096u
#define WLT_FRAME_MAX (WLT_HDR_BYTES + WLT_PAYLOAD_MAX)

#define WLT_POOLS 4u                /* = WB_MAX_POOLS de wayland_bridge */
#define WLT_FILES 4u
#define WLT_MAX_FDS 4u              /* descriptores por trama; = WB_MAX_FDS */
#define WLT_FILE_BASE 16u           /* los ids de archivo van de 16 a 19: no se confunden con pools */
#define WLT_FD_INVALID 0xffu
#define WLT_ARENA_BYTES 0x400000u   /* suma máxima de los pools de un cliente: la región shm del slot */

enum {
    /* invitado -> VMM */
    WLT_G_CONNECT = 1,      /* un cliente se conectó al socket Wayland */
    WLT_G_DISCONNECT = 2,   /* el cliente cerró o murió */
    WLT_G_POOL_OPEN = 3,    /* arg0 = pool, arg1 = tamaño en bytes (también cuando crece) */
    WLT_G_POOL_DATA = 4,    /* arg0 = pool, arg1 = offset; contenido: los bytes del bloque */
    WLT_G_DATA = 5,         /* arg0 = cuántos descriptores, arg1 = sus ids; contenido: bytes del cliente */
    /* VMM -> invitado */
    WLT_H_EVENTS = 16,      /* arg0 = cuántos descriptores, arg1 = sus ids; contenido: bytes para el cliente */
    WLT_H_FILE = 17,        /* arg0 = archivo, arg1 = tamaño total; empieza un archivo nuevo */
    WLT_H_FILE_DATA = 18,   /* arg0 = archivo, arg1 = offset; contenido: un tramo */
    WLT_H_POOL_CLOSE = 19,  /* arg0 = pool: el VMM ya no lo usa, el proxy lo suelta */
    WLT_H_HANGUP = 20,      /* el VMM cortó la conexión: el proxy cierra el socket del cliente */
};

typedef struct wlt_frame {
    uint8_t type;
    uint32_t len;
    uint32_t arg0;
    uint32_t arg1;
} wlt_frame_t;

static inline uint32_t wlt_get_u32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void wlt_put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static inline void wlt_encode(uint8_t out[WLT_HDR_BYTES], uint8_t type, uint32_t len, uint32_t arg0, uint32_t arg1)
{
    out[0] = WLT_MAGIC0;
    out[1] = WLT_MAGIC1;
    out[2] = type;
    out[3] = 0;
    wlt_put_u32(out + 4, len);
    wlt_put_u32(out + 8, arg0);
    wlt_put_u32(out + 12, arg1);
}

/* Decodifica un encabezado. Devuelve 0 si la marca o el largo no valen: el
 * llamador no puede seguir leyendo tramas de ese flujo. El tipo lo juzga quien
 * recibe, que sabe cuáles espera. */
static inline int wlt_decode(const uint8_t in[WLT_HDR_BYTES], wlt_frame_t *f)
{
    if (in[0] != WLT_MAGIC0 || in[1] != WLT_MAGIC1 || in[3] != 0) return 0;
    f->type = in[2];
    f->len = wlt_get_u32(in + 4);
    f->arg0 = wlt_get_u32(in + 8);
    f->arg1 = wlt_get_u32(in + 12);
    return f->len <= WLT_PAYLOAD_MAX;
}

/* El id del descriptor número `i` de una trama (empaquetados en arg1). */
static inline uint8_t wlt_fd_id(uint32_t packed, uint32_t i)
{
    return (uint8_t)(packed >> (8u * i));
}
