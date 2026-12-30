/* SPDX-License-Identifier: MIT
 * LucAs · capa de ABI Linux en espacio de usuario (Nivel 2), sobre Microkit.
 *
 * Un slot son dos PDs: este (el servidor de ABI) y un hijo (`sotbox_N`) donde
 * corre el programa Linux sin modificar. El hijo no tiene ningún canal ni
 * región compartida salvo su propia memoria. Cuando ejecuta `svc #0`, seL4 no
 * reconoce el número de llamada (viene en x8, y seL4 mira x7), genera una
 * falta UnknownSyscall y Microkit la entrega acá, en fault(). Este PD lee los
 * registros del hijo, atiende la llamada con la semántica de Linux y lo
 * reanuda escribiéndole los registros con el resultado.
 *
 * Nada de esto toca el kernel. La contracara es el problema abierto P-01: si
 * x7 contiene por casualidad un número de llamada válido de seL4, el kernel
 * la ejecuta en vez de generar la falta. El hijo solo tiene las capacidades
 * mínimas que Microkit le da a cualquier PD, así que el daño posible es a sí
 * mismo, pero la emulación deja de ser fiel. sotOs resolvía esto con un parche
 * al kernel; acá no se parchea, así que queda documentado y sin resolver.
 *
 * Qué ve el invitado del mundo:
 *   stdout/stderr  -> una terminal que este PD dibuja en su ventana Wayland
 *                     (o, en un slot gráfico, el serie de depuración)
 *   sockets TCP    -> conexiones que Mercury ya aceptó; cada recv entrega el
 *                     contenido de una cápsula verificada, nunca bytes crudos
 *   socket Unix    -> solo $XDG_RUNTIME_DIR/wayland-0, y solo en un slot
 *                     gráfico: del otro lado está userland/wayland_bridge,
 *                     que lo une al compositor del host
 *   memfd y mmap   -> tramos de su propia memoria (guest_shm.h)
 *   todo lo demás  -> -ENOSYS
 *
 * Un slot es de consola o gráfico (SLOT_WINDOW_BRIDGE), no las dos cosas: su
 * único par de anillos hacia el compositor lleva la terminal que dibuja este
 * PD o los mensajes del cliente Wayland del invitado.
 *
 * Límites: un proceso, un hilo, sin señales, sin archivos, sin fork/exec. Los
 * timeouts de select y de poll se ignoran salvo el de valor cero (no hay timer
 * en el slot): bloquean hasta que haya algo. Cada uno es un TODO(clementina)
 * abajo.
 */
#include <microkit.h>
#include <string.h>
#include <sddf/util/printf.h>
#include <sot/ring.h>
#include <sot/ctl.h>
#include <sot/stream.h>
#include "layout.h"
#include "wlc.h"
#include "vt.h"
#include "capsule.h"
#ifndef SLOT_LINK_PK_HEADER
#define SLOT_LINK_PK_HEADER "gate_slot0_pk.h"
#endif
#include SLOT_LINK_PK_HEADER      /* clave pública del enlace que entrega a este slot */
#include "modbus_tcp_request.h"
#include "guest_loader.h"
#include "guest_shm.h"
#include "linux_abi.h"
#include "bridge.h"

#define CH_GATE 1
#define CH_COMPOSITOR 2
#define CH_ORCH 3
#define CHILD 0

/* El mismo servidor de ABI se compila tres veces: como sotBox del slot 0
 * (consola, red por Mercury), como "gemelo" desechable de Shadow Twin, y como
 * slot 1 (gráfico, sin red). Lo que cambia es la identidad con la que verifica
 * cápsulas, el tamaño de su memoria invitada y qué hace con su ventana. */
#ifndef SLOT_NODE_NAME
#define SLOT_NODE_NAME "sotos/slot/0"
#define SLOT_PEER_NAME "sotos/pd/mercury_gate"
#define SLOT_GUEST_SIZE L_GUEST_SIZE
#endif
#ifndef SLOT_LABEL
#define SLOT_LABEL "slot0"
#endif
#ifndef SLOT_GUEST_NAME
#define SLOT_GUEST_NAME "modbus_server"
#endif
#ifndef SLOT_WINDOW_BRIDGE
#define SLOT_WINDOW_BRIDGE 0        /* 1: la ventana es del cliente Wayland del invitado */
#endif

/* Dónde encuentra el invitado al compositor en un slot gráfico. */
#define WAYLAND_RUNTIME_DIR "/run/sot"
#define WAYLAND_SOCKET_NAME "wayland-0"
#define WAYLAND_SOCKET_PATH WAYLAND_RUNTIME_DIR "/" WAYLAND_SOCKET_NAME
#define WL_SHM_BYTES 0x400000u
#define MMAP_ARENA_BYTES (SLOT_GUEST_SIZE / 4)      /* de la memoria del invitado, para mmap y memfd */

/* setvar_vaddr en el SDF */
uintptr_t guest_vaddr, gate_vaddr, wl_ctrl_vaddr, wl_shm_vaddr, ctl_vaddr;

extern const uint8_t guest_image[], guest_image_end[];

/* ------------------------------------------------------------------ */
/* Estado del slot                                                     */
/* ------------------------------------------------------------------ */

typedef enum {
    SLOT_STOPPED = SOT_SLOT_STOPPED,
    SLOT_RUNNING = SOT_SLOT_RUNNING,
    SLOT_EXITED = SOT_SLOT_EXITED,
    SLOT_FAULTED = SOT_SLOT_FAULTED,
} slot_state_t;
typedef enum { WAIT_NONE, WAIT_ACCEPT, WAIT_RECV, WAIT_SELECT, WAIT_WAYLAND, WAIT_POLL } wait_t;

typedef enum {
    FD_FREE,
    FD_CONSOLE,
    FD_SOCKET,                /* TCP, antes de listen */
    FD_LISTENER,
    FD_CONN,
    FD_UNIX,                  /* socket Unix sin conectar */
    FD_WAYLAND,               /* socket Unix conectado al puente */
    FD_MEMFD,                 /* archivo de memoria (guest_shm.h) */
} fd_kind_t;
typedef struct fd_entry {
    fd_kind_t kind;
    int conn;                 /* FD_CONN: índice en conns[]. FD_MEMFD: archivo de guest_shm */
} fd_entry_t;

#define INBOX_BYTES 1024u
typedef enum { CONN_FREE, CONN_PENDING, CONN_ACCEPTED } conn_state_t;
typedef struct conn {
    conn_state_t state;
    bool peer_closed;
    uint8_t inbox[INBOX_BYTES];
    uint32_t head, tail;      /* bytes pendientes de entregar al invitado */
} conn_t;

#define MAX_FDS 16
static slot_state_t state = SLOT_STOPPED;
static int exit_code;
static guest_mem_t mem;
static guest_start_t start;
static uint64_t brk_now;
static fd_entry_t fds[MAX_FDS];
static conn_t conns[SOT_STREAM_MAX_CONNS];
static wait_t waiting;
static seL4_UserContext regs;     /* registros del hijo en la llamada en curso */

static sot_duplex_t gate, ctl;
static mc_capsule_ctx_t capsule_rx;
static bool gate_dirty;

static wlc_t window;
static vt_t console;
static bool has_window;           /* consola propia; ni el gemelo ni un slot gráfico la tienen */
static bool has_gate;             /* un slot sin red no tiene flujo de Mercury */

static gshm_t shm;                /* mmap y memfd del invitado */
static wb_t bridge;               /* wayland_bridge: socket del invitado <-> compositor */
static bool has_bridge;

static uint64_t n_syscalls, n_enosys, n_capsules_ok, n_capsules_bad;

static void control_announce(void);   /* definida con el plano de control */
static int last_enosys = -1, last_capsule_error;

/* ------------------------------------------------------------------ */
/* Consola del invitado                                                */
/* ------------------------------------------------------------------ */

/* En un slot gráfico no hay terminal: lo que el invitado imprime sale, línea
 * por línea y saneado, por el serie de depuración con el nombre del slot. */
static void serial_write(const char *text, uint32_t len)
{
    static char line[120];
    static uint32_t used;
    for (uint32_t i = 0; i < len; i++) {
        char c = text[i];
        if (c != '\n' && used < sizeof line - 1) {
            line[used++] = (c >= 32 && c < 127) ? c : '?';
            continue;
        }
        line[used] = 0;
        sddf_dprintf(SLOT_LABEL "| %s\n", line);
        used = 0;
    }
}

static void console_write(const char *text, uint32_t len)
{
    if (SLOT_WINDOW_BRIDGE) {
        serial_write(text, len);
        return;
    }
    for (uint32_t i = 0; i < len; i++) {
        if (text[i] == '\n') {
            vt_feed(&console, "\r\n", 2);
        } else {
            vt_feed(&console, &text[i], 1);
        }
    }
}

static void console_note(const char *text)
{
    if (SLOT_WINDOW_BRIDGE) {
        serial_write(text, (uint32_t)strlen(text));
        return;
    }
    vt_feed(&console, "\033[33m", 5);
    console_write(text, (uint32_t)strlen(text));
    vt_feed(&console, "\033[0m", 4);
}

static void console_redraw(void)
{
    if (!has_window || !window.configured || !console.dirty) return;
    vt_render(&console, &window.surf, false);
    console.dirty = false;
    wlc_commit(&window);
}

/* ------------------------------------------------------------------ */
/* Control del hilo invitado                                           */
/* ------------------------------------------------------------------ */

#define CHILD_TCB (BASE_TCB_CAP + CHILD)
#define REG_COUNT (sizeof(seL4_UserContext) / sizeof(seL4_Word))

static bool child_read_regs(void)
{
    return seL4_TCB_ReadRegisters(CHILD_TCB, false, 0, REG_COUNT, &regs) == seL4_NoError;
}

/* Reanuda al invitado después de una llamada, con `result` en x0. */
static void child_return(long result)
{
    regs.x0 = (seL4_Word)result;
    waiting = WAIT_NONE;
    seL4_TCB_WriteRegisters(CHILD_TCB, true, 0, REG_COUNT, &regs);
}

static void child_start(void)
{
    memset(&regs, 0, sizeof regs);
    regs.pc = start.entry;
    regs.sp = start.sp;
    seL4_TCB_WriteRegisters(CHILD_TCB, true, 0, REG_COUNT, &regs);
}

/* ------------------------------------------------------------------ */
/* Mercury: flujo de cápsulas                                          */
/* ------------------------------------------------------------------ */

static bool gate_send(uint8_t type, uint16_t conn, const void *data, uint32_t len)
{
    static uint8_t rec[sizeof(sot_stream_hdr_t) + SOT_STREAM_CHUNK];
    if (!has_gate) return false;
    sot_stream_hdr_t h = { .type = type, .conn = conn, .len = len };
    memcpy(rec, &h, sizeof h);
    if (len) memcpy(rec + sizeof h, data, len);
    if (!sot_ring_put_rec(&gate.tx, rec, (uint32_t)sizeof h + len)) return false;
    gate_dirty = true;
    return true;
}

static uint32_t inbox_used(const conn_t *c)
{
    return c->tail - c->head;
}

/* Una cápsula llegó para `c`: se verifica y, solo si pasa, su contenido queda
 * disponible para el invitado. Lo que no pasa se descarta y se cuenta. */
static void deliver_capsule(conn_t *c, const uint8_t *capsule, uint32_t len)
{
    const uint8_t *payload;
    size_t payload_len;
    int rc = mc_capsule_open(&capsule_rx, capsule, len, &payload, &payload_len);
    if (rc != MC_CAP_OK) {
        n_capsules_bad++;
        last_capsule_error = rc;
        return;
    }
    if (payload_len > INBOX_BYTES - inbox_used(c)) {
        n_capsules_bad++;           /* el invitado no lee: no se acumula sin límite */
        return;
    }
    n_capsules_ok++;
    for (size_t i = 0; i < payload_len; i++) {
        c->inbox[c->tail++ % INBOX_BYTES] = payload[i];
    }
}

static void gate_receive(void)
{
    static uint8_t rec[sizeof(sot_stream_hdr_t) + SOT_STREAM_CHUNK];
    int n;
    while ((n = sot_ring_get_rec(&gate.rx, rec, sizeof rec)) != 0) {
        if (n < (int)sizeof(sot_stream_hdr_t)) continue;
        sot_stream_hdr_t h;
        memcpy(&h, rec, sizeof h);
        if (h.conn >= SOT_STREAM_MAX_CONNS || h.len > (uint32_t)n - sizeof h) continue;
        conn_t *c = &conns[h.conn];
        if (h.type == SOT_STREAM_OPEN) {
            memset(c, 0, sizeof *c);
            c->state = CONN_PENDING;
        } else if (h.type == SOT_STREAM_DATA && c->state != CONN_FREE) {
            deliver_capsule(c, rec + sizeof h, h.len);
        } else if (h.type == SOT_STREAM_CLOSE && c->state != CONN_FREE) {
            c->peer_closed = true;
        }
    }
}

/* ------------------------------------------------------------------ */
/* Tabla de descriptores                                               */
/* ------------------------------------------------------------------ */

static int fd_alloc(fd_kind_t kind, int conn)
{
    for (int fd = 3; fd < MAX_FDS; fd++) {
        if (fds[fd].kind == FD_FREE) {
            fds[fd] = (fd_entry_t){ kind, conn };
            return fd;
        }
    }
    return -LINUX_EMFILE;
}

static fd_entry_t *fd_get(long fd)
{
    if (fd < 0 || fd >= MAX_FDS || fds[fd].kind == FD_FREE) return NULL;
    return &fds[fd];
}

static int pending_conn(void)
{
    for (unsigned i = 0; i < SOT_STREAM_MAX_CONNS; i++) {
        if (conns[i].state == CONN_PENDING) return (int)i;
    }
    return -1;
}

static bool fd_readable(const fd_entry_t *f)
{
    if (f->kind == FD_LISTENER) return pending_conn() >= 0;
    if (f->kind == FD_CONN) return inbox_used(&conns[f->conn]) > 0 || conns[f->conn].peer_closed;
    if (f->kind == FD_WAYLAND) return bridge.broken || wb_readable(&bridge);
    return false;
}

/* ------------------------------------------------------------------ */
/* Llamadas al sistema                                                 */
/* Cada sys_* devuelve true si terminó (y reanudó al invitado) o false  */
/* si el invitado queda bloqueado esperando un evento de Mercury.       */
/* ------------------------------------------------------------------ */

static bool sys_write(long fd, uint64_t buf, uint64_t len)
{
    fd_entry_t *f = fd_get(fd);
    if (!f || f->kind != FD_CONSOLE) { child_return(-LINUX_EBADF); return true; }
    if (len > 4096) len = 4096;
    const char *text = guest_ptr(&mem, buf, len);
    if (!text) { child_return(-LINUX_EFAULT); return true; }
    console_write(text, (uint32_t)len);
    child_return((long)len);
    return true;
}

static bool sys_brk(uint64_t want)
{
    if (want >= start.brk_start && want <= start.brk_limit) {
        brk_now = want;
    }
    child_return((long)brk_now);
    return true;
}

static bool sys_socket(long domain, long type)
{
    bool stream = (type & 0xf) == LINUX_SOCK_STREAM;        /* los bits altos son SOCK_CLOEXEC y afines */
    if (stream && domain == LINUX_AF_INET) {
        child_return(fd_alloc(FD_SOCKET, -1));
    } else if (stream && domain == LINUX_AF_UNIX) {
        child_return(fd_alloc(FD_UNIX, -1));
    } else {
        child_return(-LINUX_EAFNOSUPPORT);
    }
    return true;
}

static bool sys_listen(long fd)
{
    fd_entry_t *f = fd_get(fd);
    if (!f || (f->kind != FD_SOCKET && f->kind != FD_LISTENER)) { child_return(-LINUX_ENOTSOCK); return true; }
    f->kind = FD_LISTENER;
    child_return(0);
    return true;
}

static bool sys_accept(long fd)
{
    fd_entry_t *f = fd_get(fd);
    if (!f || f->kind != FD_LISTENER) { child_return(-LINUX_EINVAL); return true; }
    int conn = pending_conn();
    if (conn < 0) {
        waiting = WAIT_ACCEPT;
        return false;
    }
    int newfd = fd_alloc(FD_CONN, conn);
    if (newfd >= 0) conns[conn].state = CONN_ACCEPTED;
    child_return(newfd);
    return true;
}

static bool sys_recvfrom(long fd, uint64_t buf, uint64_t len, long flags)
{
    fd_entry_t *f = fd_get(fd);
    if (!f || f->kind != FD_CONN) { child_return(-LINUX_ENOTSOCK); return true; }
    conn_t *c = &conns[f->conn];
    uint32_t have = inbox_used(c);
    if (have == 0) {
        if (c->peer_closed) { child_return(0); return true; }
        if (flags & LINUX_MSG_DONTWAIT) { child_return(-LINUX_EAGAIN); return true; }
        waiting = WAIT_RECV;
        return false;
    }
    if (len > have) len = have;
    uint8_t *dst = guest_ptr(&mem, buf, len);
    if (!dst) { child_return(-LINUX_EFAULT); return true; }
    for (uint64_t i = 0; i < len; i++) {
        dst[i] = c->inbox[c->head++ % INBOX_BYTES];
    }
    child_return((long)len);
    return true;
}

static bool sys_sendto(long fd, uint64_t buf, uint64_t len)
{
    fd_entry_t *f = fd_get(fd);
    if (!f || f->kind != FD_CONN) { child_return(-LINUX_ENOTSOCK); return true; }
    if (len > SOT_STREAM_CHUNK) len = SOT_STREAM_CHUNK;
    const uint8_t *src = guest_ptr(&mem, buf, len);
    if (!src) { child_return(-LINUX_EFAULT); return true; }
    /* Los bytes salen crudos hacia Mercury: es el gate el que decide si son
     * una respuesta válida para un pedido pendiente. */
    bool sent = gate_send(SOT_STREAM_DATA, (uint16_t)f->conn, src, (uint32_t)len);
    child_return(sent ? (long)len : -LINUX_EAGAIN);
    return true;
}

/* select: solo el conjunto de lectura. TODO(clementina): el timeout se
 * ignora salvo cuando es cero (sondeo); con timer en el slot se podrá honrar. */
static bool sys_pselect6(long nfds, uint64_t readfds, uint64_t timeout)
{
    if (nfds > MAX_FDS) nfds = MAX_FDS;
    uint64_t *set = readfds ? guest_ptr(&mem, readfds, 16) : NULL;
    if (readfds && !set) { child_return(-LINUX_EFAULT); return true; }
    uint64_t ready = 0;
    int count = 0;
    for (long fd = 0; set && fd < nfds; fd++) {
        fd_entry_t *f = fd_get(fd);
        if ((set[0] >> fd & 1) && f && fd_readable(f)) {
            ready |= 1ull << fd;
            count++;
        }
    }
    const uint64_t *ts = timeout ? guest_ptr(&mem, timeout, 16) : NULL;
    bool poll_only = ts && ts[0] == 0 && ts[1] == 0;
    if (count == 0 && !poll_only && set) {
        waiting = WAIT_SELECT;
        return false;
    }
    if (set) {
        set[0] = ready;
        set[1] = 0;
    }
    child_return(count);
    return true;
}

static bool sys_close(long fd)
{
    fd_entry_t *f = fd_get(fd);
    if (!f || f->kind == FD_CONSOLE) { child_return(f ? 0 : -LINUX_EBADF); return true; }
    if (f->kind == FD_CONN) {
        gate_send(SOT_STREAM_CLOSE, (uint16_t)f->conn, 0, 0);
        conns[f->conn].state = CONN_FREE;
    } else if (f->kind == FD_WAYLAND) {
        wb_disconnect(&bridge);                 /* el compositor cierra las ventanas del invitado */
    } else if (f->kind == FD_MEMFD) {
        gshm_file_release(&shm, f->conn);       /* sigue vivo mientras esté mapeado o sea un pool */
    }
    f->kind = FD_FREE;
    child_return(0);
    return true;
}

/* ------------------------------------------------------------------ */
/* Memoria: memfd_create, ftruncate, mmap, munmap (guest_shm.h)        */
/* ------------------------------------------------------------------ */

static bool sys_memfd_create(void)
{
    int file = gshm_file_new(&shm);
    if (file < 0) { child_return(-LINUX_EMFILE); return true; }
    int fd = fd_alloc(FD_MEMFD, file);
    if (fd < 0) {
        gshm_file_release(&shm, file);
    }
    child_return(fd);
    return true;
}

static bool sys_ftruncate(long fd, uint64_t length)
{
    fd_entry_t *f = fd_get(fd);
    if (!f || f->kind != FD_MEMFD) { child_return(f ? -LINUX_EINVAL : -LINUX_EBADF); return true; }
    child_return(gshm_file_resize(&shm, f->conn, length) ? 0 : -LINUX_ENOMEM);
    return true;
}

/* TODO(clementina): mapeos con offset, MAP_FIXED y protecciones. Lo que hay
 * alcanza para un pool de wl_shm y para el malloc de una libc. */
static bool sys_mmap(uint64_t addr, uint64_t len, long flags, long fd, uint64_t offset)
{
    (void)addr;
    if ((flags & LINUX_MAP_FIXED) || len == 0 || offset != 0) { child_return(-LINUX_EINVAL); return true; }
    if (flags & LINUX_MAP_ANONYMOUS) {
        uint64_t at = gshm_anon_map(&shm, len);
        child_return(at ? (long)at : -LINUX_ENOMEM);
        return true;
    }
    fd_entry_t *f = fd_get(fd);
    if (!f || f->kind != FD_MEMFD) { child_return(-LINUX_EBADF); return true; }
    uint64_t size;
    uint64_t at = gshm_file_addr(&shm, f->conn);
    gshm_file_host(&shm, f->conn, &size);
    if (!at || len > ((size + GSHM_PAGE - 1) & ~(GSHM_PAGE - 1))) { child_return(-LINUX_EINVAL); return true; }
    gshm_file_retain(&shm, f->conn);            /* el mapeo lo mantiene vivo aunque se cierre el fd */
    child_return((long)at);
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
    child_return(0);
    return true;
}

/* ------------------------------------------------------------------ */
/* Socket Wayland: connect, sendmsg, recvmsg, ppoll                    */
/* Del otro lado del socket está wayland_bridge, en este mismo PD.     */
/* ------------------------------------------------------------------ */

static bool sys_connect(long fd, uint64_t addr, uint64_t len)
{
    fd_entry_t *f = fd_get(fd);
    if (!f || f->kind != FD_UNIX) { child_return(f ? -LINUX_EISCONN : -LINUX_EBADF); return true; }
    linux_sockaddr_un_t sa;
    memset(&sa, 0, sizeof sa);
    const void *src = len >= 3 && len <= sizeof sa ? guest_ptr(&mem, addr, len) : NULL;
    if (!src) { child_return(-LINUX_EFAULT); return true; }
    memcpy(&sa, src, len);
    sa.path[sizeof sa.path - 1] = 0;
    if (sa.family != LINUX_AF_UNIX || strcmp(sa.path, WAYLAND_SOCKET_PATH) != 0) {
        child_return(-LINUX_ENOENT);            /* no hay ningún otro socket en este mundo */
        return true;
    }
    if (!has_bridge || !wb_connect(&bridge)) {  /* slot de consola, o ya hay un cliente */
        child_return(-LINUX_ECONNREFUSED);
        return true;
    }
    f->kind = FD_WAYLAND;
    child_return(0);
    return true;
}

/* Descriptores que viajan con un sendmsg (SCM_RIGHTS): solo archivos de
 * memoria. Devuelve cuántos, o -1 si alguno no lo es o el mensaje está mal. */
static int outgoing_files(const linux_msghdr_t *msg, int files[WB_MAX_FDS])
{
    linux_cmsghdr_t c;
    if (!msg->control || msg->controllen < sizeof c) return 0;
    const uint8_t *control = guest_ptr(&mem, msg->control, msg->controllen);
    if (!control) return -1;
    memcpy(&c, control, sizeof c);
    if (c.level != LINUX_SOL_SOCKET || c.type != LINUX_SCM_RIGHTS) return 0;
    if (c.len < sizeof c || c.len > msg->controllen) return -1;
    uint64_t count = (c.len - sizeof c) / sizeof(int32_t);
    if (count > WB_MAX_FDS) return -1;
    for (uint64_t i = 0; i < count; i++) {
        int32_t guest_fd;
        memcpy(&guest_fd, control + sizeof c + i * sizeof guest_fd, sizeof guest_fd);
        fd_entry_t *f = fd_get(guest_fd);
        if (!f || f->kind != FD_MEMFD) return -1;
        files[i] = f->conn;
    }
    return (int)count;
}

static bool sys_sendmsg(long fd, uint64_t msg_addr, long flags)
{
    fd_entry_t *f = fd_get(fd);
    if (!f || f->kind != FD_WAYLAND) { child_return(f ? -LINUX_ENOTSOCK : -LINUX_EBADF); return true; }
    linux_msghdr_t msg;
    const void *msg_src = guest_ptr(&mem, msg_addr, sizeof msg);
    if (!msg_src) { child_return(-LINUX_EFAULT); return true; }
    memcpy(&msg, msg_src, sizeof msg);
    int files[WB_MAX_FDS];
    int nfiles = outgoing_files(&msg, files);
    const linux_iovec_t *iov = msg.iovlen <= 8 ? guest_ptr(&mem, msg.iov, msg.iovlen * sizeof *iov) : NULL;
    if (nfiles < 0 || !iov) { child_return(-LINUX_EINVAL); return true; }

    long total = 0;
    for (uint64_t i = 0; i < msg.iovlen; i++) {
        linux_iovec_t v;
        memcpy(&v, &iov[i], sizeof v);
        const uint8_t *data = v.len <= 0x10000 ? guest_ptr(&mem, v.base, v.len) : NULL;
        if (!data) { child_return(total ? total : -LINUX_EFAULT); return true; }
        if (v.len == 0) continue;
        /* Los descriptores acompañan a los primeros bytes; el puente se queda con ellos. */
        for (int k = 0; k < nfiles; k++) {
            gshm_file_retain(&shm, files[k]);
        }
        int taken = wb_write(&bridge, data, (uint32_t)v.len, files, (uint32_t)nfiles);
        if (taken < 0) { child_return(total ? total : -LINUX_EPIPE); return true; }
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
        waiting = WAIT_WAYLAND;                 /* el compositor no dio abasto: se reintenta cuando avise */
        return false;
    }
    child_return(total ? total : -LINUX_EAGAIN);
    return true;
}

/* Entrega al invitado los descriptores que llegaron con los eventos: cada
 * archivo recibe un fd nuevo y se arma el mensaje de control SCM_RIGHTS. */
static void incoming_files(linux_msghdr_t *msg, const int files[], uint32_t nfiles)
{
    linux_cmsghdr_t c = { .len = sizeof c + nfiles * sizeof(int32_t), .level = LINUX_SOL_SOCKET,
                          .type = LINUX_SCM_RIGHTS };
    uint64_t space = (c.len + 7) & ~7ull;
    uint8_t *control = nfiles && msg->controllen >= space ? guest_ptr(&mem, msg->control, space) : NULL;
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
        int32_t guest_fd = fd_alloc(FD_MEMFD, files[i]);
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
    fd_entry_t *f = fd_get(fd);
    if (!f || f->kind != FD_WAYLAND) { child_return(f ? -LINUX_ENOTSOCK : -LINUX_EBADF); return true; }
    linux_msghdr_t msg;
    uint8_t *msg_dst = guest_ptr(&mem, msg_addr, sizeof msg);
    if (!msg_dst) { child_return(-LINUX_EFAULT); return true; }
    memcpy(&msg, msg_dst, sizeof msg);
    const linux_iovec_t *iov = msg.iovlen <= 8 ? guest_ptr(&mem, msg.iov, msg.iovlen * sizeof *iov) : NULL;
    if (!iov) { child_return(-LINUX_EINVAL); return true; }

    int files[WB_MAX_FDS];
    uint32_t nfiles = 0;
    long total = 0;
    for (uint64_t i = 0; i < msg.iovlen; i++) {
        linux_iovec_t v;
        uint32_t got_files = 0;
        memcpy(&v, &iov[i], sizeof v);
        uint8_t *data = v.len <= 0x10000 ? guest_ptr(&mem, v.base, v.len) : NULL;
        if (!data) { child_return(total ? total : -LINUX_EFAULT); return true; }
        /* Los descriptores llegan con los primeros bytes: solo se piden mientras no hay ninguno. */
        uint32_t got = wb_read(&bridge, data, (uint32_t)v.len, files, nfiles ? 0 : WB_MAX_FDS, &got_files);
        nfiles += got_files;
        total += got;
        if (got < v.len) break;
    }
    if (total == 0 && bridge.broken) {          /* el puente cortó: fin de archivo, como un socket cerrado */
        child_return(0);
        return true;
    }
    if (total == 0 && !(flags & LINUX_MSG_DONTWAIT)) {
        waiting = WAIT_WAYLAND;
        return false;
    }
    if (total == 0) { child_return(-LINUX_EAGAIN); return true; }
    msg.flags = 0;
    incoming_files(&msg, files, nfiles);
    memcpy(msg_dst, &msg, sizeof msg);
    child_return(total);
    return true;
}

static int16_t poll_events(long fd, int16_t wanted)
{
    fd_entry_t *f = fd_get(fd);
    int16_t ready = 0;
    if (!f) return LINUX_POLLNVAL;
    if ((wanted & LINUX_POLLIN) && fd_readable(f)) {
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
    linux_pollfd_t *fds = nfds <= MAX_FDS ? guest_ptr(&mem, fds_addr, nfds * sizeof *fds) : NULL;
    if (!fds) { child_return(nfds > MAX_FDS ? -LINUX_EINVAL : -LINUX_EFAULT); return true; }
    int count = 0;
    for (uint64_t i = 0; i < nfds; i++) {
        linux_pollfd_t p;
        memcpy(&p, &fds[i], sizeof p);
        p.revents = p.fd < 0 ? 0 : poll_events(p.fd, p.events);
        memcpy(&fds[i], &p, sizeof p);
        count += p.revents != 0;
    }
    const uint64_t *ts = timeout ? guest_ptr(&mem, timeout, 16) : NULL;
    bool poll_only = ts && ts[0] == 0 && ts[1] == 0;
    if (count == 0 && !poll_only) {
        waiting = WAIT_POLL;
        return false;
    }
    child_return(count);
    return true;
}

/* fcntl: los flags de descriptor y de estado se aceptan y no se guardan (no
 * hay exec que herede nada, y O_NONBLOCK se pide por llamada con MSG_DONTWAIT). */
static bool sys_fcntl(long fd, long cmd)
{
    if (!fd_get(fd)) { child_return(-LINUX_EBADF); return true; }
    child_return(cmd >= LINUX_F_GETFD && cmd <= LINUX_F_SETFL ? 0 : -LINUX_EINVAL);
    return true;
}

static bool sys_exit(long code)
{
    state = SLOT_EXITED;
    exit_code = (int)code;
    waiting = WAIT_NONE;
    if (has_bridge) {
        wb_disconnect(&bridge);                 /* un proceso que termina cierra su socket */
    }
    console_note("\n[LucAs] el proceso termino\n");
    control_announce();
    return true;        /* no se reanuda: el hilo queda detenido en la falta */
}

static bool dispatch(void)
{
    n_syscalls++;
    switch ((long)regs.x8) {
    case LINUX_SYS_write:      return sys_write((long)regs.x0, regs.x1, regs.x2);
    case LINUX_SYS_brk:        return sys_brk(regs.x0);
    case LINUX_SYS_socket:     return sys_socket((long)regs.x0, (long)regs.x1);
    case LINUX_SYS_listen:     return sys_listen((long)regs.x0);
    case LINUX_SYS_accept:
    case LINUX_SYS_accept4:    return sys_accept((long)regs.x0);
    case LINUX_SYS_recvfrom:   return sys_recvfrom((long)regs.x0, regs.x1, regs.x2, (long)regs.x3);
    case LINUX_SYS_sendto:     return sys_sendto((long)regs.x0, regs.x1, regs.x2);
    case LINUX_SYS_pselect6:   return sys_pselect6((long)regs.x0, regs.x1, regs.x4);
    case LINUX_SYS_close:      return sys_close((long)regs.x0);
    case LINUX_SYS_connect:    return sys_connect((long)regs.x0, regs.x1, regs.x2);
    case LINUX_SYS_sendmsg:    return sys_sendmsg((long)regs.x0, regs.x1, (long)regs.x2);
    case LINUX_SYS_recvmsg:    return sys_recvmsg((long)regs.x0, regs.x1, (long)regs.x2);
    case LINUX_SYS_ppoll:      return sys_ppoll(regs.x0, regs.x1, regs.x2);
    case LINUX_SYS_fcntl:      return sys_fcntl((long)regs.x0, (long)regs.x1);
    case LINUX_SYS_memfd_create: return sys_memfd_create();
    case LINUX_SYS_ftruncate:  return sys_ftruncate((long)regs.x0, regs.x1);
    case LINUX_SYS_mmap:       return sys_mmap(regs.x0, regs.x1, (long)regs.x3, (long)regs.x4, regs.x5);
    case LINUX_SYS_munmap:     return sys_munmap(regs.x0);
    case LINUX_SYS_exit:
    case LINUX_SYS_exit_group: return sys_exit((long)regs.x0);
    case LINUX_SYS_bind:           /* el puerto lo fija el SDF, no el invitado */
    case LINUX_SYS_setsockopt:
    case LINUX_SYS_shutdown:
    case LINUX_SYS_nanosleep:
        child_return(0);
        return true;
    case LINUX_SYS_ioctl:
        child_return(-LINUX_ENOTTY);
        return true;
    default:
        n_enosys++;
        last_enosys = (int)regs.x8;
        child_return(-LINUX_ENOSYS);
        return true;
    }
}

/* Llegó algo de Mercury o del compositor: si el invitado estaba bloqueado, se
 * reintenta la misma llamada con los mismos registros. */
static void retry_blocked_call(void)
{
    if (state != SLOT_RUNNING || waiting == WAIT_NONE) return;
    n_syscalls--;       /* es la misma llamada, no una nueva */
    dispatch();
}

/* ------------------------------------------------------------------ */
/* Ciclo de vida del slot                                              */
/* ------------------------------------------------------------------ */

static void slot_reset_io(void)
{
    for (unsigned i = 0; i < SOT_STREAM_MAX_CONNS; i++) {
        if (conns[i].state != CONN_FREE) gate_send(SOT_STREAM_CLOSE, (uint16_t)i, 0, 0);
        conns[i].state = CONN_FREE;
    }
    memset(fds, 0, sizeof fds);
    fds[0].kind = fds[1].kind = fds[2].kind = FD_CONSOLE;
    waiting = WAIT_NONE;
    if (has_bridge) {
        wb_disconnect(&bridge);                 /* las ventanas del proceso anterior se cierran */
    }
}

/* Entorno del proceso: en un slot gráfico, dónde está el compositor. */
static const char *const guest_environment[] = {
#if SLOT_WINDOW_BRIDGE
    "XDG_RUNTIME_DIR=" WAYLAND_RUNTIME_DIR,
    "WAYLAND_DISPLAY=" WAYLAND_SOCKET_NAME,
#endif
    NULL,
};

static int slot_start(void)
{
    size_t image_len = (size_t)(guest_image_end - guest_image);
    int rc = guest_load_env(&mem, guest_image, image_len, SLOT_GUEST_NAME, guest_environment, &start);
    if (rc != GUEST_LOAD_OK || start.brk_limit - start.brk_start < 2 * MMAP_ARENA_BYTES) {
        console_note("[LucAs] la imagen del invitado no se pudo cargar\n");
        return rc != GUEST_LOAD_OK ? rc : GUEST_LOAD_E_RANGE;
    }
    slot_reset_io();
    /* El tramo alto del heap, debajo de la pila, es la arena de mmap y memfd. */
    start.brk_limit -= MMAP_ARENA_BYTES;
    gshm_init(&shm, &mem, start.brk_limit, MMAP_ARENA_BYTES);
    brk_now = start.brk_start;
    n_syscalls = n_enosys = 0;
    state = SLOT_RUNNING;
    console_note("[LucAs] proceso Linux iniciado en el sotBox\n");
    child_start();
    return GUEST_LOAD_OK;
}

static void slot_stop(void)
{
    if (state == SLOT_RUNNING) microkit_pd_stop(CHILD);
    slot_reset_io();
    state = SLOT_STOPPED;
    console_note("[LucAs] sotBox detenido por el operador\n");
}

/* ------------------------------------------------------------------ */
/* Plano de control (sotsh_orch)                                       */
/* ------------------------------------------------------------------ */

static sot_ctl_resp_t resp;

static void say(const char *s)
{
    while (*s && resp.len < SOT_CTL_TEXT_MAX) resp.text[resp.len++] = *s++;
}

static void say_u(uint64_t v)
{
    char digits[24];
    int n = 0;
    do {
        digits[n++] = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    while (n && resp.len < SOT_CTL_TEXT_MAX) resp.text[resp.len++] = digits[--n];
}

static void say_status(void)
{
    static const char *names[] = { "detenido", "corriendo", "termino", "FALTA" };
    say(SLOT_LABEL " [lucAs] "); say(names[state]);
    if (state == SLOT_EXITED) { say(" con codigo "); say_u((uint64_t)exit_code); }
    if (state == SLOT_RUNNING && waiting != WAIT_NONE) {
        say(waiting == WAIT_WAYLAND || waiting == WAIT_POLL ? " (esperando eventos)" : " (bloqueado esperando a Mercury)");
    }
    say("\nsyscalls atendidas "); say_u(n_syscalls); say(" | no soportadas "); say_u(n_enosys);
    if (last_enosys >= 0) { say(" (ultima: nr "); say_u((uint64_t)last_enosys); say(")"); }
    say("\ncapsulas verificadas "); say_u(n_capsules_ok); say(" | rechazadas "); say_u(n_capsules_bad);
    if (n_capsules_bad) { say(" (ultimo motivo "); say_u((uint64_t)last_capsule_error); say(")"); }
    say("\nheap "); say_u((brk_now - start.brk_start) / 1024); say(" KiB");
    if (has_bridge) {
        say("\nwayland_bridge ");
        say(bridge.broken ? "cortado: " : bridge.connected ? "conectado" : "sin cliente");
        if (bridge.broken) say(bridge.error);
        say(" | commits "); say_u(bridge.commits);
        say(" | pixeles copiados "); say_u(bridge.pixels_copied / 1024); say(" KiB");
    }
}

/* Avisa a quien controla el slot que el proceso dejó de correr por su cuenta. */
static void control_announce(void)
{
    resp.op = SOT_CTL_EVENT; resp.seq = 0; resp.status = (uint16_t)state; resp.len = 0;
    say(state == SLOT_FAULTED ? "el proceso falto" : "el proceso termino");
    sot_ring_put_rec(&ctl.tx, &resp, SOT_CTL_RESP_HDR + resp.len);
    microkit_notify(CH_ORCH);
}

static void control_receive(void)
{
    sot_ctl_req_t q;
    int n;
    while ((n = sot_ring_get_rec(&ctl.rx, &q, sizeof q)) != 0) {
        if (n != (int)sizeof q) continue;
        resp.op = q.op; resp.seq = q.seq; resp.status = SOT_CTL_OK; resp.len = 0;
        switch (q.op) {
        case SOT_CTL_PING:
            say("lucAs " SLOT_LABEL " vivo");
            break;
        case SOT_CTL_STATUS:
            say_status();
            break;
        case SOT_CTL_SLOT_STOP:
            slot_stop();
            say(SLOT_LABEL " detenido");
            break;
        case SOT_CTL_SLOT_START:
            if (state == SLOT_RUNNING) microkit_pd_stop(CHILD);
            if (slot_start() == GUEST_LOAD_OK) {
                say(SLOT_LABEL " iniciado");
            } else {
                resp.status = SOT_CTL_EINVAL;
                say("la imagen no se pudo cargar");
            }
            break;
        default:
            resp.status = SOT_CTL_ENOSYS;
            say("operacion no soportada por el slot");
        }
        sot_ring_put_rec(&ctl.tx, &resp, SOT_CTL_RESP_HDR + resp.len);
        microkit_notify(CH_ORCH);
    }
}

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
/* Puntos de entrada de Microkit                                       */
/* ------------------------------------------------------------------ */

static void flush_outputs(void)
{
    if (gate_dirty) {
        gate_dirty = false;
        microkit_notify(CH_GATE);
    }
    if (has_bridge && wb_take_notify(&bridge)) {
        microkit_notify(CH_COMPOSITOR);
    }
    console_redraw();
}

void init(void)
{
    mem = (guest_mem_t){ (uint8_t *)guest_vaddr, L_GUEST_BASE, SLOT_GUEST_SIZE };
    has_gate = gate_vaddr != 0;
    if (has_gate) {
        sot_duplex_open(&gate, (void *)gate_vaddr, L_STREAM_RING, 1);
    }
    sot_duplex_open(&ctl, (void *)ctl_vaddr, L_CTL_RING, 1);
    mc_node_id(SLOT_NODE_NAME, capsule_rx.self_id);
    mc_node_id(SLOT_PEER_NAME, capsule_rx.peer_id);
    memcpy(capsule_rx.grammar_hash, MODBUS_TCP_REQUEST_V1_GRAMMAR_HASH, 32);
    capsule_rx.link_public = MC_LINK_PUBLIC;      /* este PD no tiene ninguna clave privada */
    vt_init(&console, 78, 20);
    console.cursor_on = false;
    has_window = wl_ctrl_vaddr != 0 && !SLOT_WINDOW_BRIDGE;
    has_bridge = wl_ctrl_vaddr != 0 && SLOT_WINDOW_BRIDGE;
    if (has_window) {
        wlc_init(&window, (void *)wl_ctrl_vaddr, L_WL_RING, (void *)wl_shm_vaddr, WL_SHM_BYTES, CH_COMPOSITOR,
                 SLOT_GUEST_NAME, "lucas-console");
    }
    if (has_bridge) {
        wb_init(&bridge, (void *)wl_ctrl_vaddr, L_WL_RING, (uint8_t *)wl_shm_vaddr, WL_SHM_BYTES, &bridge_ops, NULL);
    }
    slot_start();
    flush_outputs();
}

void notified(microkit_channel ch)
{
    if (ch == CH_GATE && has_gate) {
        gate_receive();
        retry_blocked_call();
    } else if (ch == CH_COMPOSITOR && has_bridge) {
        wb_pump(&bridge);
        retry_blocked_call();
    } else if (ch == CH_COMPOSITOR && has_window) {
        unsigned events = wlc_dispatch(&window);
        if (events & WLC_EV_CONFIGURED) {
            vt_resize(&console, window.surf.w / GFX_CW, window.surf.h / GFX_CH);
        }
        wlc_key_t key;
        while (wlc_next_key(&window, &key)) {
            /* TODO(clementina): stdin del invitado. Hoy las teclas se descartan. */
        }
    } else if (ch == CH_ORCH) {
        control_receive();
    }
    flush_outputs();
}

seL4_Bool fault(microkit_child child, microkit_msginfo msginfo, microkit_msginfo *reply)
{
    (void)child; (void)reply;
    seL4_Word label = microkit_msginfo_get_label(msginfo);
    if (state != SLOT_RUNNING || !child_read_regs()) return seL4_False;

    if (label == seL4_Fault_UnknownSyscall) {
        /* El PC informado puede ser el del `svc` o el de la instrucción
         * siguiente; se mira la instrucción para no adivinar. */
        const uint32_t *insn = guest_ptr(&mem, regs.pc, 4);
        if (insn && *insn == AARCH64_SVC_0) regs.pc += 4;
        dispatch();
    } else {
        state = SLOT_FAULTED;
        if (has_bridge) {
            wb_disconnect(&bridge);
        }
        console_note("\n[LucAs] el proceso falto (acceso invalido o instruccion ilegal)\n");
        sddf_dprintf("lucas: falta %lu del invitado, pc=0x%lx\n", label, regs.pc);
        control_announce();
    }
    flush_outputs();
    /* Nunca se responde la falta por IPC: el hilo se reanuda, si corresponde,
     * escribiéndole los registros (child_return). */
    return seL4_False;
}
