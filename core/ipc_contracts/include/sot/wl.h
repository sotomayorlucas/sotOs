/* SPDX-License-Identifier: MIT
 * sot/wl.h · Wayland sobre memoria compartida de Microkit.
 *
 * Formato de cable: el de Wayland, sin cambios. Cada mensaje es
 *   u32 object_id; u32 (size << 16 | opcode); argumentos en palabras de 32 bits
 * con strings y arrays prefijados por longitud y rellenados a 4 bytes.
 *
 * Transporte: en lugar de un socket Unix, una región `ctrl` partida en dos
 * anillos SPSC (sot/ring.h): la primera mitad cliente->compositor, la segunda
 * compositor->cliente. Cada lado notifica por su canal de Microkit después de
 * escribir.
 *
 * Diferencias con Wayland sobre socket (son las únicas):
 *  1. No hay paso de descriptores. Los dos mensajes del subconjunto que llevan
 *     un fd fuera de banda lo omiten:
 *       - wl_shm.create_pool(new_id, [fd], size): el "fd" es implícitamente la
 *         región `shm` estática del cliente. Todo pool es un alias de esa región
 *         desde el offset 0; `size` no puede exceder su tamaño.
 *       - wl_keyboard.keymap(format, [fd], size): se envía format = 0
 *         (NO_KEYMAP), size = 0. Las teclas son códigos evdev (sot/input.h).
 *  2. La identidad del cliente no la da el socket sino el canal: el compositor
 *     sabe por qué canal llegó la notificación, y eso lo fija el SDF.
 *  3. Un error de protocolo no cierra un socket: el compositor marca al cliente
 *     como muerto, deja de leerlo y lo muestra en su marco.
 *  4. (v0.2) Tampoco hay un socket que cerrar cuando el cliente termina bien.
 *     Lo reemplaza un pedido al objeto 0, que en Wayland no existe:
 *     SOT_WL_TRANSPORT_RESET. El compositor suelta todos los objetos y
 *     ventanas del cliente, como si se hubiera cerrado la conexión, y el
 *     siguiente mensaje empieza una conexión nueva. Lo usa el puente cuando
 *     el programa del invitado cierra su socket o se lo reinicia.
 *
 * Un puente para clientes Wayland reales (userland/wayland_bridge) solo tiene
 * que traducir (1): mover bytes socket<->anillo y copiar el contenido de los
 * pools memfd a la región `shm`.
 */
#pragma once
#include <stdint.h>
#include "ring.h"

#define SOT_WL_MSG_MAX 1024u   /* bytes; mayor => error de protocolo */

/* Nombres de los globals que anuncia el compositor (wl_registry.global.name). */
enum { SOT_WL_G_COMPOSITOR = 1, SOT_WL_G_SHM = 2, SOT_WL_G_XDG_WM_BASE = 3, SOT_WL_G_SEAT = 4 };

/* Opcodes del subconjunto implementado (numeración de wayland.xml / xdg-shell.xml). */
enum { WL_DISPLAY_SYNC = 0, WL_DISPLAY_GET_REGISTRY = 1 };
enum { WL_DISPLAY_EV_ERROR = 0, WL_DISPLAY_EV_DELETE_ID = 1 };
enum { WL_REGISTRY_BIND = 0 };
enum { WL_REGISTRY_EV_GLOBAL = 0 };
enum { WL_CALLBACK_EV_DONE = 0 };
enum { WL_COMPOSITOR_CREATE_SURFACE = 0, WL_COMPOSITOR_CREATE_REGION = 1 };
enum { WL_SHM_CREATE_POOL = 0 };
enum { WL_SHM_EV_FORMAT = 0 };
enum { WL_SHM_POOL_CREATE_BUFFER = 0, WL_SHM_POOL_DESTROY = 1, WL_SHM_POOL_RESIZE = 2 };
enum { WL_BUFFER_DESTROY = 0 };
enum { WL_BUFFER_EV_RELEASE = 0 };
enum { WL_SURFACE_DESTROY = 0, WL_SURFACE_ATTACH = 1, WL_SURFACE_DAMAGE = 2, WL_SURFACE_FRAME = 3,
       WL_SURFACE_SET_OPAQUE_REGION = 4, WL_SURFACE_SET_INPUT_REGION = 5, WL_SURFACE_COMMIT = 6,
       WL_SURFACE_SET_BUFFER_TRANSFORM = 7, WL_SURFACE_SET_BUFFER_SCALE = 8, WL_SURFACE_DAMAGE_BUFFER = 9 };
enum { WL_SEAT_GET_POINTER = 0, WL_SEAT_GET_KEYBOARD = 1, WL_SEAT_GET_TOUCH = 2, WL_SEAT_RELEASE = 3 };
enum { WL_SEAT_EV_CAPABILITIES = 0, WL_SEAT_EV_NAME = 1 };
enum { WL_KEYBOARD_RELEASE = 0 };
enum { WL_KEYBOARD_EV_KEYMAP = 0, WL_KEYBOARD_EV_ENTER = 1, WL_KEYBOARD_EV_LEAVE = 2, WL_KEYBOARD_EV_KEY = 3,
       WL_KEYBOARD_EV_MODIFIERS = 4, WL_KEYBOARD_EV_REPEAT_INFO = 5 };
enum { XDG_WM_BASE_DESTROY = 0, XDG_WM_BASE_CREATE_POSITIONER = 1, XDG_WM_BASE_GET_XDG_SURFACE = 2, XDG_WM_BASE_PONG = 3 };
enum { XDG_SURFACE_DESTROY = 0, XDG_SURFACE_GET_TOPLEVEL = 1, XDG_SURFACE_GET_POPUP = 2,
       XDG_SURFACE_SET_WINDOW_GEOMETRY = 3, XDG_SURFACE_ACK_CONFIGURE = 4 };
enum { XDG_SURFACE_EV_CONFIGURE = 0 };
enum { XDG_TOPLEVEL_DESTROY = 0, XDG_TOPLEVEL_SET_PARENT = 1, XDG_TOPLEVEL_SET_TITLE = 2, XDG_TOPLEVEL_SET_APP_ID = 3 };
enum { XDG_TOPLEVEL_EV_CONFIGURE = 0, XDG_TOPLEVEL_EV_CLOSE = 1 };

enum { WL_SHM_FORMAT_ARGB8888 = 0, WL_SHM_FORMAT_XRGB8888 = 1 };
enum { WL_SEAT_CAP_KEYBOARD = 2 };
enum { XDG_TOPLEVEL_STATE_ACTIVATED = 4 };

/* ---- Agregados en v0.2 (puntero, desconexión). Nada de lo anterior cambió. ---- */

/* Pedido de transporte: objeto 0, sin argumentos. Ver la diferencia 4 arriba. */
#define SOT_WL_OBJ_TRANSPORT 0u
enum { SOT_WL_TRANSPORT_RESET = 0 };

enum { WL_POINTER_SET_CURSOR = 0, WL_POINTER_RELEASE = 1 };
enum { WL_POINTER_EV_ENTER = 0, WL_POINTER_EV_LEAVE = 1, WL_POINTER_EV_MOTION = 2, WL_POINTER_EV_BUTTON = 3,
       WL_POINTER_EV_AXIS = 4, WL_POINTER_EV_FRAME = 5 };
enum { WL_POINTER_BUTTON_STATE_RELEASED = 0, WL_POINTER_BUTTON_STATE_PRESSED = 1 };
enum { WL_POINTER_AXIS_VERTICAL_SCROLL = 0 };
enum { WL_SEAT_CAP_POINTER = 1 };
enum { WL_KEYBOARD_KEYMAP_FORMAT_NO_KEYMAP = 0, WL_KEYBOARD_KEYMAP_FORMAT_XKB_V1 = 1 };
enum { XDG_WM_BASE_EV_PING = 0 };
/* Último opcode de xdg_toplevel en xdg-shell estable (set_minimized). El
 * compositor acepta e ignora los que no implementa, para no matar a un cliente
 * estándar por pedir un tamaño mínimo. */
enum { XDG_TOPLEVEL_SET_MINIMIZED = 13 };

/* Coordenadas de puntero: punto fijo 24.8 de Wayland (wl_fixed_t). */
static inline uint32_t sot_wl_fixed_from_int(int v)
{
    return (uint32_t)(v * 256);
}
static inline int sot_wl_fixed_to_int(uint32_t f)
{
    return (int32_t)f / 256;
}

/* Constructor de mensajes. */
typedef struct sot_wl_msg {
    uint32_t w[SOT_WL_MSG_MAX / 4];
    uint32_t n;       /* palabras usadas */
    int overflow;
} sot_wl_msg_t;

static inline void sot_wl_begin(sot_wl_msg_t *m, uint32_t obj, uint32_t opcode)
{
    m->w[0] = obj; m->w[1] = opcode; m->n = 2; m->overflow = 0;
}
static inline void sot_wl_u32(sot_wl_msg_t *m, uint32_t v)
{
    if (m->n >= SOT_WL_MSG_MAX / 4) { m->overflow = 1; return; }
    m->w[m->n++] = v;
}
static inline void sot_wl_str(sot_wl_msg_t *m, const char *s)
{
    uint32_t len = 0;
    while (s[len]) len++;
    len++;                                   /* incluye el NUL */
    uint32_t words = (len + 3) / 4;
    if (m->n + 1 + words > SOT_WL_MSG_MAX / 4) { m->overflow = 1; return; }
    m->w[m->n++] = len;
    for (uint32_t i = 0; i < words; i++) m->w[m->n + i] = 0;
    uint8_t *d = (uint8_t *)&m->w[m->n];
    for (uint32_t i = 0; i < len - 1; i++) d[i] = (uint8_t)s[i];
    m->n += words;
}
static inline void sot_wl_array(sot_wl_msg_t *m, const void *p, uint32_t bytes)
{
    uint32_t words = (bytes + 3) / 4;
    if (m->n + 1 + words > SOT_WL_MSG_MAX / 4) { m->overflow = 1; return; }
    m->w[m->n++] = bytes;
    for (uint32_t i = 0; i < words; i++) m->w[m->n + i] = 0;
    uint8_t *d = (uint8_t *)&m->w[m->n];
    for (uint32_t i = 0; i < bytes; i++) d[i] = ((const uint8_t *)p)[i];
    m->n += words;
}
static inline bool sot_wl_send(sot_ring_t *r, sot_wl_msg_t *m)
{
    if (m->overflow) return false;
    m->w[1] = (m->w[1] & 0xffffu) | ((m->n * 4) << 16);
    return sot_ring_write(r, m->w, m->n * 4);
}

/* Lector: 1 = mensaje completo en `m` (m->n palabras), 0 = nada todavía,
 * -1 = encabezado inválido (error de protocolo). */
static inline int sot_wl_recv(sot_ring_t *r, sot_wl_msg_t *m)
{
    uint32_t hdr[2];
    if (sot_ring_used(r) > r->cap) return -1;
    if (sot_ring_peek(r, 0, hdr, 8) != 8) return 0;
    uint32_t size = hdr[1] >> 16;
    if (size < 8 || size > SOT_WL_MSG_MAX || (size & 3)) return -1;
    if (sot_ring_peek(r, 0, m->w, size) != size) return 0;
    sot_ring_skip(r, size);
    m->n = size / 4;
    m->overflow = 0;
    return 1;
}

/* Cursor de argumentos sobre un mensaje recibido. `bad` queda en 1 si se pidió
 * algo fuera del mensaje: el llamador lo revisa una sola vez al final. */
typedef struct sot_wl_args {
    const sot_wl_msg_t *m;
    uint32_t i;
    int bad;
} sot_wl_args_t;

static inline sot_wl_args_t sot_wl_args(const sot_wl_msg_t *m)
{
    return (sot_wl_args_t){ m, 2, 0 };
}
static inline uint32_t sot_wl_get_u32(sot_wl_args_t *a)
{
    if (a->i >= a->m->n) { a->bad = 1; return 0; }
    return a->m->w[a->i++];
}
/* Copia un string a `out` (truncando a cap-1 y terminando en NUL). */
static inline void sot_wl_get_str(sot_wl_args_t *a, char *out, uint32_t cap)
{
    uint32_t len = sot_wl_get_u32(a);
    uint32_t words = (len + 3) / 4;
    if (cap) out[0] = 0;
    if (a->bad || words > a->m->n - a->i) { a->bad = 1; return; }
    const uint8_t *s = (const uint8_t *)&a->m->w[a->i];
    uint32_t n = len ? len - 1 : 0;
    if (cap && n > cap - 1) n = cap - 1;
    for (uint32_t k = 0; k < n; k++) out[k] = (char)s[k];
    if (cap) out[n] = 0;
    a->i += words;
}
static inline void sot_wl_skip_array(sot_wl_args_t *a)
{
    uint32_t len = sot_wl_get_u32(a);
    uint32_t words = (len + 3) / 4;
    if (a->bad || words > a->m->n - a->i) { a->bad = 1; return; }
    a->i += words;
}
