/* SPDX-License-Identifier: MIT
 * wl_demo · un cliente Wayland común, para probar wayland_bridge.
 *
 * Habla el protocolo Wayland estándar por donde lo habla cualquier cliente:
 * un socket Unix en $XDG_RUNTIME_DIR/$WAYLAND_DISPLAY, con el descriptor del
 * pool de wl_shm pasado por SCM_RIGHTS (memfd_create + ftruncate + mmap) y el
 * del mapa de teclado recibido igual. No sabe que existen sotOs, sotHyper ni
 * el puente: es un proceso Linux aarch64 estático, y el mismo archivo corre
 *   - en Linux (qemu-aarch64) contra un servidor Wayland de socket
 *     (tests/wl_client_on_linux.py), y
 *   - dentro del invitado Linux de una nanoVM de sotHyper, donde del otro lado
 *     del socket está wl_proxy (execution/sothyper/guest/wl_proxy.c).
 * Comparte directorio con el servidor Modbus porque usa la misma libc mínima.
 *
 * No usa libwayland-client: en el árbol no hay una libc completa contra la
 * cual enlazarla (ver userland/wayland_bridge/README.md). Lo que escribe en el
 * socket es, byte por byte, lo que escribiría libwayland: los opcodes y las
 * firmas son los de wayland.xml y xdg-shell.xml.
 *
 * Qué muestra: dos ventanas (xdg_toplevel) sobre un mismo pool. En la
 * principal, un cuadro cambia de color con cada clic y otro con cada tecla,
 * así una prueba puede ver en píxeles que la entrada llegó.
 */
#include <mlibc.h>
#include <linux_extra.h>
#include "gfx.h"

/* ------------------------------------------------------------------ */
/* Protocolo: opcodes de wayland.xml y xdg-shell.xml que este cliente usa */
/* ------------------------------------------------------------------ */

enum { DISPLAY_SYNC = 0, DISPLAY_GET_REGISTRY = 1, DISPLAY_EV_ERROR = 0 };
enum { REGISTRY_BIND = 0, REGISTRY_EV_GLOBAL = 0 };
enum { COMPOSITOR_CREATE_SURFACE = 0 };
enum { SHM_CREATE_POOL = 0 };
enum { POOL_CREATE_BUFFER = 0 };
enum { BUFFER_DESTROY = 0 };
enum { SURFACE_ATTACH = 1, SURFACE_COMMIT = 6, SURFACE_DAMAGE_BUFFER = 9 };
enum { SEAT_GET_POINTER = 0, SEAT_GET_KEYBOARD = 1, SEAT_EV_CAPABILITIES = 0 };
enum { POINTER_EV_ENTER = 0, POINTER_EV_LEAVE = 1, POINTER_EV_MOTION = 2, POINTER_EV_BUTTON = 3 };
enum { KEYBOARD_EV_KEYMAP = 0, KEYBOARD_EV_ENTER = 1, KEYBOARD_EV_LEAVE = 2, KEYBOARD_EV_KEY = 3 };
enum { WM_BASE_GET_XDG_SURFACE = 2, WM_BASE_PONG = 3, WM_BASE_EV_PING = 0 };
enum { XDG_SURFACE_GET_TOPLEVEL = 1, XDG_SURFACE_ACK_CONFIGURE = 4, XDG_SURFACE_EV_CONFIGURE = 0 };
enum { TOPLEVEL_SET_TITLE = 2, TOPLEVEL_SET_APP_ID = 3, TOPLEVEL_EV_CONFIGURE = 0, TOPLEVEL_EV_CLOSE = 1 };

#define SHM_FORMAT_XRGB8888 1
#define CAP_POINTER 1u
#define CAP_KEYBOARD 2u
#define KEYMAP_FORMAT_XKB_V1 1

#define ID_DISPLAY 1u
#define ID_REGISTRY 2u

/* ------------------------------------------------------------------ */
/* Estado                                                              */
/* ------------------------------------------------------------------ */

#define WIRE_BYTES 4096
#define MAX_FDS 4
#define POOL_BYTES 0x200000         /* 2 MiB: la mitad para cada ventana */
#define HALF_POOL (POOL_BYTES / 2)

typedef struct window {
    const char *title;
    const char *app_id;
    int default_w, default_h;       /* si el compositor no impone un tamaño */
    uint32_t pool_offset;
    uint32_t surface, xdg_surface, toplevel, buffer;
    int pending_w, pending_h;
    gfx_surf_t surf;
    bool dirty;
} window_t;

static window_t windows[2] = {
    { .title = "wl_demo", .app_id = "wl-demo", .default_w = 480, .default_h = 240, .pool_offset = 0 },
    { .title = "wl_demo: paleta", .app_id = "wl-demo", .default_w = 320, .default_h = 200, .pool_offset = HALF_POOL },
};
#define NWINDOWS 2

static int sock = -1;
static uint8_t out[WIRE_BYTES];
static uint32_t out_len;
static int out_fd = -1;             /* descriptor que viaja con lo pendiente en `out` */
static uint8_t in[WIRE_BYTES];
static uint32_t in_len;
static int in_fds[MAX_FDS];
static uint32_t in_nfds;

static uint32_t next_id = 3;
static uint32_t name_compositor, name_shm, name_wm_base, name_seat;
static uint32_t wl_compositor, wl_shm, xdg_wm_base, wl_seat, wl_pointer, wl_keyboard, shm_pool, sync_callback;
static bool sync_done;
static uint32_t *pool_pixels;

static unsigned clicks, keys, last_key, keymap_bytes;
static bool has_focus, pointer_inside;
static int pointer_x, pointer_y;
static window_t *pointer_window;

/* ------------------------------------------------------------------ */
/* Cable: armar pedidos y mandarlos                                    */
/* ------------------------------------------------------------------ */

static void die(const char *why)
{
    printf("wl_demo: %s (errno %d)\n", why, errno);
    exit(1);
}

/* Manda todo lo pendiente; si hay un descriptor, va como SCM_RIGHTS. */
static void flush(void)
{
    uint32_t sent = 0;
    while (sent < out_len) {
        char control[CMSG_SPACE(sizeof(int))];
        struct iovec iov = { out + sent, out_len - sent };
        struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1 };
        if (out_fd >= 0) {
            struct cmsghdr *c = (struct cmsghdr *)control;
            memset(control, 0, sizeof control);
            c->cmsg_len = CMSG_LEN(sizeof(int));
            c->cmsg_level = SOL_SOCKET;
            c->cmsg_type = SCM_RIGHTS;
            memcpy(CMSG_DATA(c), &out_fd, sizeof(int));
            msg.msg_control = control;
            msg.msg_controllen = sizeof control;
        }
        ssize_t n = sendmsg(sock, &msg, MSG_NOSIGNAL);
        if (n <= 0) {
            die("no pude escribir en el socket");
        }
        sent += (uint32_t)n;
        out_fd = -1;
    }
    out_len = 0;
}

static uint32_t *request_start;

static void put_u32(uint32_t v)
{
    if (out_len + 4 > WIRE_BYTES) {
        die("pedido demasiado largo");
    }
    memcpy(out + out_len, &v, 4);
    out_len += 4;
}

static void request(uint32_t object, uint32_t opcode)
{
    if (out_len + 256 > WIRE_BYTES) {
        flush();
    }
    request_start = (uint32_t *)(void *)(out + out_len);
    put_u32(object);
    put_u32(opcode);
}

static void put_string(const char *s)
{
    uint32_t len = (uint32_t)strlen(s) + 1;
    put_u32(len);
    for (uint32_t i = 0; i < ((len + 3) & ~3u); i++) {
        out[out_len++] = i < len - 1 ? (uint8_t)s[i] : 0;
    }
}

/* Cierra el pedido en curso: escribe su tamaño en el encabezado. */
static void request_end(void)
{
    uint32_t size = (uint32_t)((out + out_len) - (uint8_t *)request_start);
    uint32_t header;
    memcpy(&header, (uint8_t *)request_start + 4, 4);
    header = (header & 0xffffu) | (size << 16);
    memcpy((uint8_t *)request_start + 4, &header, 4);
}

static void request_u32(uint32_t object, uint32_t opcode, uint32_t value)
{
    request(object, opcode);
    put_u32(value);
    request_end();
}

static uint32_t bind_global(uint32_t name, const char *interface, uint32_t version)
{
    uint32_t id = next_id++;
    request(ID_REGISTRY, REGISTRY_BIND);
    put_u32(name);
    put_string(interface);
    put_u32(version);
    put_u32(id);
    request_end();
    return id;
}

/* ------------------------------------------------------------------ */
/* Dibujo                                                              */
/* ------------------------------------------------------------------ */

static const uint32_t palette[4] = { 0x00D03030u, 0x0030B040u, 0x003060D0u, 0x00D0C030u };

static int put_text(gfx_surf_t *s, int x, int y, const char *t)
{
    return gfx_text(s, x, y, t, 0x00E8E8E8u, GFX_TRANSPARENT);
}

static int put_number(gfx_surf_t *s, int x, int y, unsigned v)
{
    char digits[12];
    int n = 0;
    do {
        digits[n++] = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    while (n) {
        gfx_char(s, x, y, (unsigned char)digits[--n], 0x00FFE080u, GFX_TRANSPARENT);
        x += GFX_CW;
    }
    return x;
}

/* Ventana principal. Los dos cuadros están en posiciones fijas: (16,56) el de
 * clics y (80,56) el de teclas, de 48x48 (las pruebas miran su centro). */
static void draw_main(window_t *w)
{
    gfx_surf_t *s = &w->surf;
    gfx_fill(s, 0, 0, s->w, s->h, 0x00203050u);
    put_text(s, 16, 8, "wl_demo: cliente Wayland por socket Unix");
    put_text(s, 16, 28, has_focus ? "teclado: con foco" : "teclado: sin foco");
    gfx_fill(s, 16, 56, 48, 48, palette[clicks % 4]);
    gfx_fill(s, 80, 56, 48, 48, (keys % 2) ? 0x00F0F0F0u : 0x00505050u);
    int x = put_text(s, 144, 60, "clics ");
    x = put_number(s, x, 60, clicks);
    x = put_text(s, x, 60, "  teclas ");
    x = put_number(s, x, 60, keys);
    x = put_text(s, x, 60, "  ultima ");
    put_number(s, x, 60, last_key);
    x = put_text(s, 144, 84, "mapa xkb: ");
    if (keymap_bytes) {
        x = put_number(s, x, 84, keymap_bytes);
        put_text(s, x, 84, " bytes por fd");
    } else {
        put_text(s, x, 84, "no recibido");
    }
    if (pointer_inside && pointer_window == w) {
        x = put_text(s, 16, 116, "puntero ");
        x = put_number(s, x, 116, (unsigned)pointer_x);
        x = put_text(s, x, 116, ",");
        put_number(s, x, 116, (unsigned)pointer_y);
        gfx_fill(s, pointer_x - 2, pointer_y - 2, 5, 5, 0x00FFFFFFu);
    }
}

static void draw_palette(window_t *w)
{
    gfx_surf_t *s = &w->surf;
    int stripe = s->w / 4;
    for (int i = 0; i < 4; i++) {
        gfx_fill(s, i * stripe, 0, i == 3 ? s->w - 3 * stripe : stripe, s->h, palette[i]);
    }
    gfx_fill(s, 8, 8, 216, 24, 0x00101010u);
    put_text(s, 12, 12, "segunda ventana, mismo pool");
}

/* Dibuja, adjunta el buffer, declara el daño y confirma. */
static void present(window_t *w)
{
    if (!w->buffer) return;
    if (w == &windows[0]) {
        draw_main(w);
    } else {
        draw_palette(w);
    }
    request(w->surface, SURFACE_ATTACH);
    put_u32(w->buffer);
    put_u32(0);
    put_u32(0);
    request_end();
    request(w->surface, SURFACE_DAMAGE_BUFFER);
    put_u32(0);
    put_u32(0);
    put_u32((uint32_t)w->surf.w);
    put_u32((uint32_t)w->surf.h);
    request_end();
    request(w->surface, SURFACE_COMMIT);
    request_end();
    w->dirty = false;
}

/* ------------------------------------------------------------------ */
/* Ventanas                                                            */
/* ------------------------------------------------------------------ */

static void create_window(window_t *w)
{
    w->surface = next_id++;
    w->xdg_surface = next_id++;
    w->toplevel = next_id++;
    request_u32(wl_compositor, COMPOSITOR_CREATE_SURFACE, w->surface);
    request(xdg_wm_base, WM_BASE_GET_XDG_SURFACE);
    put_u32(w->xdg_surface);
    put_u32(w->surface);
    request_end();
    request_u32(w->xdg_surface, XDG_SURFACE_GET_TOPLEVEL, w->toplevel);
    request(w->toplevel, TOPLEVEL_SET_TITLE);
    put_string(w->title);
    request_end();
    request(w->toplevel, TOPLEVEL_SET_APP_ID);
    put_string(w->app_id);
    request_end();
    request(w->surface, SURFACE_COMMIT);        /* commit inicial sin buffer: pide el configure */
    request_end();
}

/* El compositor configuró la ventana: se acusa y se arma un buffer de esa medida. */
static void on_configure(window_t *w, uint32_t serial)
{
    int width = w->pending_w > 0 ? w->pending_w : w->default_w;
    int height = w->pending_h > 0 ? w->pending_h : w->default_h;
    request_u32(w->xdg_surface, XDG_SURFACE_ACK_CONFIGURE, serial);
    while ((long)width * height * 4 > HALF_POOL) {      /* no más que su mitad del pool */
        height /= 2;
    }
    if (w->buffer && width == w->surf.w && height == w->surf.h) {
        w->dirty = true;
        return;
    }
    if (w->buffer) {
        request(w->buffer, BUFFER_DESTROY);
        request_end();
    }
    w->buffer = next_id++;
    request(shm_pool, POOL_CREATE_BUFFER);
    put_u32(w->buffer);
    put_u32(w->pool_offset);
    put_u32((uint32_t)width);
    put_u32((uint32_t)height);
    put_u32((uint32_t)width * 4);
    put_u32(SHM_FORMAT_XRGB8888);
    request_end();
    w->surf = (gfx_surf_t){ pool_pixels + w->pool_offset / 4, width, height, width };
    w->dirty = true;
}

static window_t *window_of_surface(uint32_t surface)
{
    for (int i = 0; i < NWINDOWS; i++) {
        if (windows[i].surface == surface) return &windows[i];
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Eventos                                                             */
/* ------------------------------------------------------------------ */

static int take_fd(void)
{
    if (in_nfds == 0) return -1;
    int fd = in_fds[0];
    in_nfds--;
    for (uint32_t i = 0; i < in_nfds; i++) {
        in_fds[i] = in_fds[i + 1];
    }
    return fd;
}

static void on_global(const uint32_t *a)
{
    const char *interface = (const char *)&a[2];
    if (!strcmp(interface, "wl_compositor")) {
        name_compositor = a[0];
    } else if (!strcmp(interface, "wl_shm")) {
        name_shm = a[0];
    } else if (!strcmp(interface, "xdg_wm_base")) {
        name_wm_base = a[0];
    } else if (!strcmp(interface, "wl_seat")) {
        name_seat = a[0];
    }
}

/* wl_keyboard.keymap(format, fd, size): el descriptor llegó fuera de banda. */
static void on_keymap(const uint32_t *a)
{
    int fd = take_fd();
    if (fd < 0) {
        die("keymap sin descriptor");
    }
    if (a[0] == KEYMAP_FORMAT_XKB_V1 && a[1] > 0) {
        char *text = mmap(NULL, a[1], PROT_READ, MAP_PRIVATE, fd, 0);
        if (text == MAP_FAILED) {
            die("no pude mapear el mapa de teclado");
        }
        if (text[a[1] - 1] == 0 && strstr(text, "xkb_keymap")) {
            keymap_bytes = a[1];
        }
        munmap(text, a[1]);
    }
    close(fd);
    printf("wl_demo: mapa de teclado xkb de %u bytes\n", keymap_bytes);
    windows[0].dirty = true;
}

static void on_keyboard(uint32_t opcode, const uint32_t *a)
{
    if (opcode == KEYBOARD_EV_KEYMAP) {
        on_keymap(a);
    } else if (opcode == KEYBOARD_EV_ENTER || opcode == KEYBOARD_EV_LEAVE) {
        has_focus = opcode == KEYBOARD_EV_ENTER;
        windows[0].dirty = true;
    } else if (opcode == KEYBOARD_EV_KEY && a[3] == 1) {
        keys++;
        last_key = a[2];
        windows[0].dirty = true;
        printf("wl_demo: tecla %u\n", last_key);
    }
}

static void on_pointer(uint32_t opcode, const uint32_t *a)
{
    if (opcode == POINTER_EV_ENTER) {
        pointer_window = window_of_surface(a[1]);
        pointer_inside = true;
        pointer_x = (int32_t)a[2] / 256;
        pointer_y = (int32_t)a[3] / 256;
    } else if (opcode == POINTER_EV_LEAVE) {
        pointer_inside = false;
    } else if (opcode == POINTER_EV_MOTION) {
        pointer_x = (int32_t)a[1] / 256;
        pointer_y = (int32_t)a[2] / 256;
    } else if (opcode == POINTER_EV_BUTTON && a[3] == 1) {
        clicks++;
        printf("wl_demo: clic %u en %d,%d\n", clicks, pointer_x, pointer_y);
    } else {
        return;
    }
    windows[0].dirty = true;
}

static void on_seat_capabilities(uint32_t caps)
{
    if ((caps & CAP_POINTER) && !wl_pointer) {
        wl_pointer = next_id++;
        request_u32(wl_seat, SEAT_GET_POINTER, wl_pointer);
    }
    if ((caps & CAP_KEYBOARD) && !wl_keyboard) {
        wl_keyboard = next_id++;
        request_u32(wl_seat, SEAT_GET_KEYBOARD, wl_keyboard);
    }
}

static void on_window_event(window_t *w, uint32_t object, uint32_t opcode, const uint32_t *a)
{
    if (object == w->toplevel && opcode == TOPLEVEL_EV_CONFIGURE) {
        w->pending_w = (int)a[0];
        w->pending_h = (int)a[1];
    } else if (object == w->toplevel && opcode == TOPLEVEL_EV_CLOSE) {
        printf("wl_demo: el compositor pidio cerrar\n");
        exit(0);
    } else if (object == w->xdg_surface && opcode == XDG_SURFACE_EV_CONFIGURE) {
        on_configure(w, a[0]);
    }
}

static void on_event(uint32_t object, uint32_t opcode, const uint32_t *a)
{
    if (object == ID_DISPLAY && opcode == DISPLAY_EV_ERROR) {
        printf("wl_demo: error de protocolo %u en el objeto %u: %s\n", a[1], a[0], (const char *)&a[3]);
        exit(1);
    } else if (object == ID_REGISTRY && opcode == REGISTRY_EV_GLOBAL) {
        on_global(a);
    } else if (object == sync_callback) {
        sync_done = true;
    } else if (object == xdg_wm_base && opcode == WM_BASE_EV_PING) {
        request_u32(xdg_wm_base, WM_BASE_PONG, a[0]);
    } else if (object == wl_seat && opcode == SEAT_EV_CAPABILITIES) {
        on_seat_capabilities(a[0]);
    } else if (object == wl_keyboard && wl_keyboard) {
        on_keyboard(opcode, a);
    } else if (object == wl_pointer && wl_pointer) {
        on_pointer(opcode, a);
    } else {
        for (int i = 0; i < NWINDOWS; i++) {
            on_window_event(&windows[i], object, opcode, a);
        }
    }
    /* delete_id, formatos de wl_shm, release de buffers, nombre del seat: nada que hacer */
}

/* Lee del socket (bloquea) y guarda los descriptores que vengan. */
static void read_socket(void)
{
    char control[CMSG_SPACE(sizeof(int) * MAX_FDS)];
    struct iovec iov = { in + in_len, WIRE_BYTES - in_len };
    struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = control, .msg_controllen = sizeof control };
    ssize_t n = recvmsg(sock, &msg, MSG_CMSG_CLOEXEC);
    if (n == 0) {
        printf("wl_demo: el compositor cerro la conexion\n");
        exit(1);
    }
    if (n < 0) {
        die("no pude leer del socket");
    }
    in_len += (uint32_t)n;
    struct cmsghdr *c = (struct cmsghdr *)control;
    if (msg.msg_controllen >= sizeof *c && c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) {
        uint32_t count = (uint32_t)((c->cmsg_len - CMSG_LEN(0)) / sizeof(int));
        for (uint32_t i = 0; i < count && in_nfds < MAX_FDS; i++) {
            memcpy(&in_fds[in_nfds++], CMSG_DATA(c) + i * sizeof(int), sizeof(int));
        }
    }
}

/* Atiende todos los eventos completos que haya en `in`. */
static void dispatch(void)
{
    static uint32_t message[WIRE_BYTES / 4];
    uint32_t at = 0;
    while (in_len - at >= 8) {
        uint32_t header[2];
        memcpy(header, in + at, 8);
        uint32_t size = header[1] >> 16;
        if (size < 8 || size > WIRE_BYTES || (size & 3)) {
            die("evento mal formado");
        }
        if (in_len - at < size) break;
        memset(message, 0, sizeof message);     /* los argumentos que falten se leen como 0 */
        memcpy(message, in + at, size);
        on_event(header[0], header[1] & 0xffffu, message + 2);
        at += size;
    }
    memmove(in, in + at, in_len - at);
    in_len -= at;
}

/* Un paso del lazo: mandar lo pendiente, esperar algo y atenderlo. */
static void step(void)
{
    struct pollfd p = { sock, POLLIN, 0 };
    flush();
    if (poll(&p, 1, -1) < 0) {
        die("poll");
    }
    read_socket();
    dispatch();
    for (int i = 0; i < NWINDOWS; i++) {
        if (windows[i].dirty) {
            present(&windows[i]);
        }
    }
}

/* ------------------------------------------------------------------ */
/* Arranque                                                            */
/* ------------------------------------------------------------------ */

static void connect_to_compositor(void)
{
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    const char *dir = getenv("XDG_RUNTIME_DIR");
    const char *name = getenv("WAYLAND_DISPLAY");
    name = name ? name : "wayland-0";
    if (!dir || strlen(dir) + strlen(name) + 2 > sizeof addr.sun_path) {
        die("XDG_RUNTIME_DIR no esta definido o es demasiado largo");
    }
    memcpy(addr.sun_path, dir, strlen(dir));
    addr.sun_path[strlen(dir)] = '/';
    memcpy(addr.sun_path + strlen(dir) + 1, name, strlen(name) + 1);
    sock = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (sock < 0 || connect(sock, (struct sockaddr *)&addr, sizeof addr) < 0) {
        die("no pude conectarme al compositor");
    }
    printf("wl_demo: conectado a %s\n", addr.sun_path);
}

/* El pool: un memfd mapeado. Su descriptor viaja con wl_shm.create_pool. */
static void create_pool(void)
{
    int fd = memfd_create("wl_demo-shm", MFD_CLOEXEC);
    if (fd < 0 || ftruncate(fd, POOL_BYTES) < 0) {
        die("memfd_create");
    }
    pool_pixels = mmap(NULL, POOL_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (pool_pixels == MAP_FAILED) {
        die("mmap del pool");
    }
    flush();                                    /* el descriptor acompaña SOLO a este pedido */
    shm_pool = next_id++;
    request(wl_shm, SHM_CREATE_POOL);
    put_u32(shm_pool);
    put_u32(POOL_BYTES);
    request_end();
    out_fd = fd;
    flush();
    close(fd);                                  /* el mapeo sigue valiendo, como en cualquier cliente */
}

int main(void)
{
    connect_to_compositor();
    request_u32(ID_DISPLAY, DISPLAY_GET_REGISTRY, ID_REGISTRY);
    sync_callback = next_id++;
    request_u32(ID_DISPLAY, DISPLAY_SYNC, sync_callback);
    while (!sync_done) {
        step();
    }
    if (!name_compositor || !name_shm || !name_wm_base || !name_seat) {
        die("al compositor le falta wl_compositor, wl_shm, xdg_wm_base o wl_seat");
    }
    wl_compositor = bind_global(name_compositor, "wl_compositor", 4);
    wl_shm = bind_global(name_shm, "wl_shm", 1);
    xdg_wm_base = bind_global(name_wm_base, "xdg_wm_base", 1);
    wl_seat = bind_global(name_seat, "wl_seat", 5);
    create_pool();
    for (int i = 0; i < NWINDOWS; i++) {
        create_window(&windows[i]);
    }
    printf("wl_demo: %d ventanas pedidas\n", NWINDOWS);
    for (;;) {
        step();
    }
}
