/* SPDX-License-Identifier: MIT
 * lucas_gfx · el módulo gráfico de LucAs: lo que hace falta para que el
 * programa del sotBox sea un cliente Wayland.
 *
 * Tres cosas, todas del lado confiable respecto del invitado:
 *   - memfd_create, ftruncate, mmap y munmap sobre una arena de la memoria del
 *     invitado (guest_shm.h): el sotBox no puede mapear nada nuevo;
 *   - un socket Unix emulado con un solo destino, $XDG_RUNTIME_DIR/wayland-0:
 *     connect, sendmsg y recvmsg con SCM_RIGHTS, ppoll y fcntl;
 *   - userland/wayland_bridge, que es quien está "del otro lado" del socket y
 *     une al invitado con el compositor del host.
 *
 * Solo se enlaza en un slot gráfico (SLOT_WINDOW_BRIDGE): ver lucas_priv.h.
 *
 * Límites: un cliente Wayland por slot; solo se pueden pasar por el socket
 * descriptores de memfd; los timeouts de ppoll se ignoran salvo el de valor
 * cero; mmap sin offset, sin MAP_FIXED y sin protecciones.
 */
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include "bridge.h"
#include "guest_shm.h"
#include "linux_abi.h"
#include "lucas_priv.h"

static gshm_t shm;                /* mmap y memfd del invitado */
static wb_t bridge;               /* socket del invitado <-> compositor */

/* ------------------------------------------------------------------ */
/* wayland_bridge: lo que el puente le pide a su anfitrión              */
/* Para el puente, un "fd" es un archivo de guest_shm con una referencia. */
/* ------------------------------------------------------------------ */

static int bridge_pool_open(void *ctx, int file)
{
    (void)ctx;
    return file;                    /* la referencia que traía el descriptor pasa a ser la del pool */
}

static const uint8_t *bridge_pool_memory(void *ctx, int file, uint32_t *size)
{
    (void)ctx;
    uint64_t bytes;
    const uint8_t *memory = gshm_file_host(&shm, file, &bytes);
    *size = bytes > 0xffffffffu ? 0xffffffffu : (uint32_t)bytes;
    return memory;
}

static void bridge_release(void *ctx, int file)
{
    (void)ctx;
    gshm_file_release(&shm, file);
}

/* El mapa de teclado viaja como un archivo de memoria que el invitado mapea. */
static int bridge_keymap_fd(void *ctx, const char *text, uint32_t size)
{
    (void)ctx;
    uint64_t bytes;
    int file = gshm_file_new(&shm);
    if (file < 0) return -1;
    if (!gshm_file_resize(&shm, file, size)) {
        gshm_file_release(&shm, file);
        return -1;
    }
    memcpy(gshm_file_host(&shm, file, &bytes), text, size);
    return file;
}

static const wb_ops_t bridge_ops = {
    .pool_open = bridge_pool_open,
    .pool_memory = bridge_pool_memory,
    .pool_close = bridge_release,
    .keymap_fd = bridge_keymap_fd,
    .discard_fd = bridge_release,
};

/* ------------------------------------------------------------------ */
/* Memoria: memfd_create, ftruncate, mmap, munmap (guest_shm.h)        */
/* ------------------------------------------------------------------ */

static bool sys_memfd_create(void)
{
    int file = gshm_file_new(&shm);
    if (file < 0) { lucas_return(-LINUX_EMFILE); return true; }
    int fd = lucas_fd_alloc(FD_MEMFD, file);
    if (fd < 0) {
        gshm_file_release(&shm, file);
    }
    lucas_return(fd);
    return true;
}

static bool sys_ftruncate(long fd, uint64_t length)
{
    fd_entry_t *f = lucas_fd_get(fd);
    if (!f || f->kind != FD_MEMFD) { lucas_return(f ? -LINUX_EINVAL : -LINUX_EBADF); return true; }
    lucas_return(gshm_file_resize(&shm, f->conn, length) ? 0 : -LINUX_ENOMEM);
    return true;
}

/* TODO(clementina): mapeos con offset, MAP_FIXED y protecciones. Lo que hay
 * alcanza para un pool de wl_shm y para el malloc de una libc. */
static bool sys_mmap(uint64_t addr, uint64_t len, long flags, long fd, uint64_t offset)
{
    (void)addr;
    if ((flags & LINUX_MAP_FIXED) || len == 0 || offset != 0) { lucas_return(-LINUX_EINVAL); return true; }
    if (flags & LINUX_MAP_ANONYMOUS) {
        uint64_t at = gshm_anon_map(&shm, len);
        lucas_return(at ? (long)at : -LINUX_ENOMEM);
        return true;
    }
    fd_entry_t *f = lucas_fd_get(fd);
    if (!f || f->kind != FD_MEMFD) { lucas_return(-LINUX_EBADF); return true; }
    uint64_t size;
    uint64_t at = gshm_file_addr(&shm, f->conn);
    gshm_file_host(&shm, f->conn, &size);
    if (!at || len > ((size + GSHM_PAGE - 1) & ~(GSHM_PAGE - 1))) { lucas_return(-LINUX_EINVAL); return true; }
    gshm_file_retain(&shm, f->conn);            /* el mapeo lo mantiene vivo aunque se cierre el fd */
    lucas_return((long)at);
    return true;
}

static bool sys_munmap(uint64_t addr)
{
    int file = gshm_file_at(&shm, addr);
    if (file >= 0) {
        gshm_file_release(&shm, file);
    } else {
        gshm_anon_unmap(&shm, addr);
    }
    lucas_return(0);
    return true;
}

/* ------------------------------------------------------------------ */
/* Socket Wayland: connect, sendmsg, recvmsg, ppoll                    */
/* Del otro lado del socket está wayland_bridge, en este mismo PD.     */
/* ------------------------------------------------------------------ */

static bool sys_connect(long fd, uint64_t addr, uint64_t len)
{
    fd_entry_t *f = lucas_fd_get(fd);
    if (!f || f->kind != FD_UNIX) { lucas_return(f ? -LINUX_EISCONN : -LINUX_EBADF); return true; }
    linux_sockaddr_un_t sa;
    memset(&sa, 0, sizeof sa);
    const void *src = len >= 3 && len <= sizeof sa ? lucas_guest_ptr(addr, len) : NULL;
    if (!src) { lucas_return(-LINUX_EFAULT); return true; }
    memcpy(&sa, src, len);
    sa.path[sizeof sa.path - 1] = 0;
    if (sa.family != LINUX_AF_UNIX || strcmp(sa.path, GFX_RUNTIME_DIR "/" GFX_SOCKET_NAME) != 0) {
        lucas_return(-LINUX_ENOENT);            /* no hay ningún otro socket en este mundo */
        return true;
    }
    if (!wb_connect(&bridge)) {                 /* ya hay un cliente: uno por slot */
        lucas_return(-LINUX_ECONNREFUSED);
        return true;
    }
    f->kind = FD_WAYLAND;
    lucas_return(0);
    return true;
}

/* Descriptores que viajan con un sendmsg (SCM_RIGHTS): solo archivos de
 * memoria. Devuelve cuántos, o -1 si alguno no lo es o el mensaje está mal. */
static int outgoing_files(const linux_msghdr_t *msg, int files[WB_MAX_FDS])
{
    linux_cmsghdr_t c;
    if (!msg->control || msg->controllen < sizeof c) return 0;
    const uint8_t *control = lucas_guest_ptr(msg->control, msg->controllen);
    if (!control) return -1;
    memcpy(&c, control, sizeof c);
    if (c.level != LINUX_SOL_SOCKET || c.type != LINUX_SCM_RIGHTS) return 0;
    if (c.len < sizeof c || c.len > msg->controllen) return -1;
    uint64_t count = (c.len - sizeof c) / sizeof(int32_t);
    if (count > WB_MAX_FDS) return -1;
    for (uint64_t i = 0; i < count; i++) {
        int32_t guest_fd;
        memcpy(&guest_fd, control + sizeof c + i * sizeof guest_fd, sizeof guest_fd);
        fd_entry_t *f = lucas_fd_get(guest_fd);
        if (!f || f->kind != FD_MEMFD) return -1;
        files[i] = f->conn;
    }
    return (int)count;
}

static bool sys_sendmsg(long fd, uint64_t msg_addr, long flags)
{
    fd_entry_t *f = lucas_fd_get(fd);
    if (!f || f->kind != FD_WAYLAND) { lucas_return(f ? -LINUX_ENOTSOCK : -LINUX_EBADF); return true; }
    linux_msghdr_t msg;
    const void *msg_src = lucas_guest_ptr(msg_addr, sizeof msg);
    if (!msg_src) { lucas_return(-LINUX_EFAULT); return true; }
    memcpy(&msg, msg_src, sizeof msg);
    int files[WB_MAX_FDS];
    int nfiles = outgoing_files(&msg, files);
    const linux_iovec_t *iov = msg.iovlen <= 8 ? lucas_guest_ptr(msg.iov, msg.iovlen * sizeof *iov) : NULL;
    if (nfiles < 0 || !iov) { lucas_return(-LINUX_EINVAL); return true; }

    long total = 0;
    for (uint64_t i = 0; i < msg.iovlen; i++) {
        linux_iovec_t v;
        memcpy(&v, &iov[i], sizeof v);
        const uint8_t *data = v.len <= 0x10000 ? lucas_guest_ptr(v.base, v.len) : NULL;
        if (!data) { lucas_return(total ? total : -LINUX_EFAULT); return true; }
        if (v.len == 0) continue;
        /* Los descriptores acompañan a los primeros bytes; el puente se queda con ellos. */
        for (int k = 0; k < nfiles; k++) {
            gshm_file_retain(&shm, files[k]);
        }
        int taken = wb_write(&bridge, data, (uint32_t)v.len, files, (uint32_t)nfiles);
        if (taken < 0) { lucas_return(total ? total : -LINUX_EPIPE); return true; }
        if (taken == 0) {                       /* no tomó nada: los descriptores siguen siendo del invitado */
            for (int k = 0; k < nfiles; k++) {
                gshm_file_release(&shm, files[k]);
            }
        } else {
            nfiles = 0;
        }
        total += taken;
        if ((uint64_t)taken < v.len) break;
    }
    if (total == 0 && !(flags & LINUX_MSG_DONTWAIT)) {
        lucas_block();                 /* el compositor no dio abasto: se reintenta cuando avise */
        return false;
    }
    lucas_return(total ? total : -LINUX_EAGAIN);
    return true;
}

/* Entrega al invitado los descriptores que llegaron con los eventos: cada
 * archivo recibe un fd nuevo y se arma el mensaje de control SCM_RIGHTS. */
static void incoming_files(linux_msghdr_t *msg, const int files[], uint32_t nfiles)
{
    linux_cmsghdr_t c = { .len = sizeof c + nfiles * sizeof(int32_t), .level = LINUX_SOL_SOCKET,
                          .type = LINUX_SCM_RIGHTS };
    uint64_t space = (c.len + 7) & ~7ull;
    uint8_t *control = nfiles && msg->controllen >= space ? lucas_guest_ptr(msg->control, space) : NULL;
    msg->controllen = 0;
    if (nfiles == 0) return;
    if (!control) {                             /* no hay dónde dejarlos: se pierden, como en Linux */
        for (uint32_t i = 0; i < nfiles; i++) {
            gshm_file_release(&shm, files[i]);
        }
        msg->flags |= LINUX_MSG_CTRUNC;
        return;
    }
    memset(control, 0, space);
    for (uint32_t i = 0; i < nfiles; i++) {
        int32_t guest_fd = lucas_fd_alloc(FD_MEMFD, files[i]);
        if (guest_fd < 0) {
            gshm_file_release(&shm, files[i]);
        }
        memcpy(control + sizeof c + i * sizeof guest_fd, &guest_fd, sizeof guest_fd);
    }
    memcpy(control, &c, sizeof c);
    msg->controllen = space;
}

static bool sys_recvmsg(long fd, uint64_t msg_addr, long flags)
{
    fd_entry_t *f = lucas_fd_get(fd);
    if (!f || f->kind != FD_WAYLAND) { lucas_return(f ? -LINUX_ENOTSOCK : -LINUX_EBADF); return true; }
    linux_msghdr_t msg;
    uint8_t *msg_dst = lucas_guest_ptr(msg_addr, sizeof msg);
    if (!msg_dst) { lucas_return(-LINUX_EFAULT); return true; }
    memcpy(&msg, msg_dst, sizeof msg);
    const linux_iovec_t *iov = msg.iovlen <= 8 ? lucas_guest_ptr(msg.iov, msg.iovlen * sizeof *iov) : NULL;
    if (!iov) { lucas_return(-LINUX_EINVAL); return true; }

    int files[WB_MAX_FDS];
    uint32_t nfiles = 0;
    long total = 0;
    for (uint64_t i = 0; i < msg.iovlen; i++) {
        linux_iovec_t v;
        uint32_t got_files = 0;
        memcpy(&v, &iov[i], sizeof v);
        uint8_t *data = v.len <= 0x10000 ? lucas_guest_ptr(v.base, v.len) : NULL;
        if (!data) { lucas_return(total ? total : -LINUX_EFAULT); return true; }
        /* Los descriptores llegan con los primeros bytes: solo se piden mientras no hay ninguno. */
        uint32_t got = wb_read(&bridge, data, (uint32_t)v.len, files, nfiles ? 0 : WB_MAX_FDS, &got_files);
        nfiles += got_files;
        total += got;
        if (got < v.len) break;
    }
    if (total == 0 && bridge.broken) {          /* el puente cortó: fin de archivo, como un socket cerrado */
        lucas_return(0);
        return true;
    }
    if (total == 0 && !(flags & LINUX_MSG_DONTWAIT)) {
        lucas_block();
        return false;
    }
    if (total == 0) { lucas_return(-LINUX_EAGAIN); return true; }
    msg.flags = 0;
    incoming_files(&msg, files, nfiles);
    memcpy(msg_dst, &msg, sizeof msg);
    lucas_return(total);
    return true;
}

static int16_t poll_events(long fd, int16_t wanted)
{
    fd_entry_t *f = lucas_fd_get(fd);
    int16_t ready = 0;
    if (!f) return LINUX_POLLNVAL;
    if ((wanted & LINUX_POLLIN) && lucas_fd_readable(f)) {
        ready |= LINUX_POLLIN;
    }
    if ((wanted & LINUX_POLLOUT) && (f->kind == FD_CONSOLE || f->kind == FD_CONN
                                     || (f->kind == FD_WAYLAND && wb_writable(&bridge)))) {
        ready |= LINUX_POLLOUT;
    }
    if (f->kind == FD_WAYLAND && bridge.broken) {
        ready |= LINUX_POLLHUP;
    }
    return ready;
}

/* ppoll. TODO(clementina): igual que select, el timeout solo se honra si es
 * cero (sondeo); cualquier otro espera hasta que haya algo. */
static bool sys_ppoll(uint64_t fds_addr, uint64_t nfds, uint64_t timeout)
{
    linux_pollfd_t *fds = nfds <= MAX_FDS ? lucas_guest_ptr(fds_addr, nfds * sizeof *fds) : NULL;
    if (!fds) { lucas_return(nfds > MAX_FDS ? -LINUX_EINVAL : -LINUX_EFAULT); return true; }
    int count = 0;
    for (uint64_t i = 0; i < nfds; i++) {
        linux_pollfd_t p;
        memcpy(&p, &fds[i], sizeof p);
        p.revents = p.fd < 0 ? 0 : poll_events(p.fd, p.events);
        memcpy(&fds[i], &p, sizeof p);
        count += p.revents != 0;
    }
    const uint64_t *ts = timeout ? lucas_guest_ptr(timeout, 16) : NULL;
    bool poll_only = ts && ts[0] == 0 && ts[1] == 0;
    if (count == 0 && !poll_only) {
        lucas_block();
        return false;
    }
    lucas_return(count);
    return true;
}

/* fcntl: los flags de descriptor y de estado se aceptan y no se guardan (no
 * hay exec que herede nada, y O_NONBLOCK se pide por llamada con MSG_DONTWAIT). */
static bool sys_fcntl(long fd, long cmd)
{
    if (!lucas_fd_get(fd)) { lucas_return(-LINUX_EBADF); return true; }
    lucas_return(cmd >= LINUX_F_GETFD && cmd <= LINUX_F_SETFL ? 0 : -LINUX_EINVAL);
    return true;
}

/* ------------------------------------------------------------------ */
/* Interfaz hacia el núcleo de LucAs                                   */
/* ------------------------------------------------------------------ */

void gfx_init(void *wl_ctrl, uint32_t ring_bytes, uint8_t *wl_shm, uint32_t shm_bytes)
{
    wb_init(&bridge, wl_ctrl, ring_bytes, wl_shm, shm_bytes, &bridge_ops, NULL);
}

void gfx_start(const guest_mem_t *mem, uint64_t arena_base, uint64_t arena_bytes)
{
    gshm_init(&shm, mem, arena_base, arena_bytes);
}

void gfx_hangup(void)
{
    wb_disconnect(&bridge);         /* el compositor cierra las ventanas del invitado */
}

bool gfx_syscall(long nr, const uint64_t args[6], bool *resumed)
{
    switch (nr) {
    case LINUX_SYS_connect:
        *resumed = sys_connect((long)args[0], args[1], args[2]);
        return true;
    case LINUX_SYS_sendmsg:
        *resumed = sys_sendmsg((long)args[0], args[1], (long)args[2]);
        return true;
    case LINUX_SYS_recvmsg:
        *resumed = sys_recvmsg((long)args[0], args[1], (long)args[2]);
        return true;
    case LINUX_SYS_ppoll:
        *resumed = sys_ppoll(args[0], args[1], args[2]);
        return true;
    case LINUX_SYS_fcntl:
        *resumed = sys_fcntl((long)args[0], (long)args[1]);
        return true;
    case LINUX_SYS_memfd_create:
        *resumed = sys_memfd_create();
        return true;
    case LINUX_SYS_ftruncate:
        *resumed = sys_ftruncate((long)args[0], args[1]);
        return true;
    case LINUX_SYS_mmap:
        *resumed = sys_mmap(args[0], args[1], (long)args[3], (long)args[4], args[5]);
        return true;
    case LINUX_SYS_munmap:
        *resumed = sys_munmap(args[0]);
        return true;
    default:
        return false;
    }
}

bool gfx_readable(void)
{
    return bridge.broken || wb_readable(&bridge);
}

void gfx_close(const fd_entry_t *f)
{
    if (f->kind == FD_WAYLAND) {
        wb_disconnect(&bridge);
    } else if (f->kind == FD_MEMFD) {
        gshm_file_release(&shm, f->conn);       /* sigue vivo mientras esté mapeado o sea un pool */
    }
}

void gfx_on_compositor(void)
{
    wb_pump(&bridge);
}

bool gfx_take_notify(void)
{
    return wb_take_notify(&bridge);
}

void gfx_status(gfx_status_t *out)
{
    out->state = bridge.broken ? "cortado" : bridge.connected ? "conectado" : "sin cliente";
    out->error = bridge.broken ? bridge.error : NULL;
    out->commits = bridge.commits;
    out->pixel_bytes = bridge.pixels_copied;
}
