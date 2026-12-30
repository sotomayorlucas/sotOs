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
 * Todo lo gráfico (el socket Unix, memfd, mmap, el puente) está en
 * lucas_gfx.c y SOLO se compila y se enlaza en un slot gráfico. El servidor
 * del slot 0 y el del gemelo, que abren cápsulas y por eso están en el TCB de
 * G1, siguen atendiendo las 17 llamadas de v0.1 y ni una más: lo comprueba
 * tests/check_lucas_split.py sobre los binarios.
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
#include "capsule_intake.h"
#ifndef SLOT_LINK_PK_HEADER
#define SLOT_LINK_PK_HEADER "gate_slot0_pk.h"
#endif
#include SLOT_LINK_PK_HEADER      /* clave pública del enlace que entrega a este slot */
#include "modbus_tcp_request.h"
#include "guest_loader.h"
#include "linux_abi.h"
#include "lucas_priv.h"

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

#define WL_SHM_BYTES 0x400000u
#define MMAP_ARENA_BYTES (SLOT_GUEST_SIZE / 4)      /* slot gráfico: de la memoria del invitado, para mmap y memfd */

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
typedef enum { WAIT_NONE, WAIT_ACCEPT, WAIT_RECV, WAIT_SELECT, WAIT_GFX } wait_t;

#define INBOX_BYTES 1024u
typedef enum { CONN_FREE, CONN_PENDING, CONN_ACCEPTED } conn_state_t;
typedef struct conn {
    conn_state_t state;
    bool peer_closed;
    uint8_t inbox[INBOX_BYTES];
    uint32_t head, tail;      /* bytes pendientes de entregar al invitado */
} conn_t;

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

static bool has_bridge;           /* slot gráfico: la ventana es del invitado (lucas_gfx.c) */

static uint64_t n_syscalls, n_enosys, n_capsules_ok, n_capsules_bad, n_capsules_orphan;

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
    const uint8_t *payload = NULL;
    size_t payload_len = 0;
    bool conn_exists = c->state != CONN_FREE;
    uint32_t room = conn_exists ? INBOX_BYTES - inbox_used(c) : 0;
    /* La decisión (y la razón de abrir siempre) está en capsule_intake.h. */
    switch (slot_capsule_intake(&capsule_rx, conn_exists, room, capsule, len, &payload, &payload_len,
                                &last_capsule_error)) {
    case INTAKE_DELIVER:
        n_capsules_ok++;
        for (size_t i = 0; i < payload_len; i++) {
            c->inbox[c->tail++ % INBOX_BYTES] = payload[i];
        }
        break;
    case INTAKE_ORPHAN:
        n_capsules_orphan++;        /* llegó tarde: su conexión ya no existe */
        break;
    case INTAKE_NO_ROOM:
        n_capsules_bad++;           /* el invitado no lee: no se acumula sin límite */
        break;
    case INTAKE_BAD:
        n_capsules_bad++;
        break;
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
        } else if (h.type == SOT_STREAM_DATA) {
            deliver_capsule(c, rec + sizeof h, h.len);      /* también si la conexión ya no existe */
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
#if SLOT_WINDOW_BRIDGE
    if (f->kind == FD_WAYLAND) return gfx_readable();
#endif
    return false;
}

#if SLOT_WINDOW_BRIDGE
/* Lo que el módulo gráfico necesita del núcleo (lucas_priv.h). */
void *lucas_guest_ptr(uint64_t addr, uint64_t len)
{
    return guest_ptr(&mem, addr, len);
}

int lucas_fd_alloc(fd_kind_t kind, int index)
{
    return fd_alloc(kind, index);
}

fd_entry_t *lucas_fd_get(long fd)
{
    return fd_get(fd);
}

bool lucas_fd_readable(const fd_entry_t *f)
{
    return fd_readable(f);
}
#endif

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
    } else if (stream && domain == LINUX_AF_UNIX && SLOT_WINDOW_BRIDGE) {
        child_return(fd_alloc(FD_UNIX, -1));                /* solo un slot gráfico tiene a quién conectarse */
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
    }
#if SLOT_WINDOW_BRIDGE
    gfx_close(f);
#endif
    f->kind = FD_FREE;
    child_return(0);
    return true;
}

static bool sys_exit(long code)
{
    state = SLOT_EXITED;
    exit_code = (int)code;
    waiting = WAIT_NONE;
#if SLOT_WINDOW_BRIDGE
    gfx_hangup();                               /* un proceso que termina cierra su socket */
#endif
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
        break;
    }
#if SLOT_WINDOW_BRIDGE
    /* Lo que pide un cliente Wayland lo atiende el módulo gráfico. */
    const uint64_t args[6] = { regs.x0, regs.x1, regs.x2, regs.x3, regs.x4, regs.x5 };
    bool resumed;
    if (gfx_syscall((long)regs.x8, args, &resumed)) return resumed;
#endif
    n_enosys++;
    last_enosys = (int)regs.x8;
    child_return(-LINUX_ENOSYS);
    return true;
}

#if SLOT_WINDOW_BRIDGE
void lucas_return(long result)
{
    child_return(result);
}

void lucas_block(void)
{
    waiting = WAIT_GFX;
}
#endif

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
#if SLOT_WINDOW_BRIDGE
    gfx_hangup();                               /* las ventanas del proceso anterior se cierran */
#endif
}

/* Entorno del proceso: en un slot gráfico, dónde está el compositor. */
static const char *const guest_environment[] = {
#if SLOT_WINDOW_BRIDGE
    "XDG_RUNTIME_DIR=" GFX_RUNTIME_DIR,
    "WAYLAND_DISPLAY=" GFX_SOCKET_NAME,
#endif
    NULL,
};

static int slot_start(void)
{
    size_t image_len = (size_t)(guest_image_end - guest_image);
    int rc = guest_load_env(&mem, guest_image, image_len, SLOT_GUEST_NAME, guest_environment, &start);
    if (rc == GUEST_LOAD_OK && SLOT_WINDOW_BRIDGE && start.brk_limit - start.brk_start < 2 * MMAP_ARENA_BYTES) {
        rc = GUEST_LOAD_E_RANGE;
    }
    if (rc != GUEST_LOAD_OK) {
        console_note("[LucAs] la imagen del invitado no se pudo cargar\n");
        return rc;
    }
    slot_reset_io();
#if SLOT_WINDOW_BRIDGE
    /* El tramo alto del heap, debajo de la pila, es la arena de mmap y memfd. */
    start.brk_limit -= MMAP_ARENA_BYTES;
    gfx_start(&mem, start.brk_limit, MMAP_ARENA_BYTES);
#endif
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
        say(waiting == WAIT_GFX ? " (esperando eventos)" : " (bloqueado esperando a Mercury)");
    }
    say("\nsyscalls atendidas "); say_u(n_syscalls); say(" | no soportadas "); say_u(n_enosys);
    if (last_enosys >= 0) { say(" (ultima: nr "); say_u((uint64_t)last_enosys); say(")"); }
    say("\ncapsulas verificadas "); say_u(n_capsules_ok); say(" | rechazadas "); say_u(n_capsules_bad);
    if (n_capsules_bad) {
        say(" (ultimo motivo "); say_u((uint64_t)last_capsule_error); say(")");
    }
    say(" | huerfanas "); say_u(n_capsules_orphan);
    say("\nheap "); say_u((brk_now - start.brk_start) / 1024); say(" KiB");
#if SLOT_WINDOW_BRIDGE
    gfx_status_t g;
    gfx_status(&g);
    say("\nwayland_bridge "); say(g.state);
    if (g.error) { say(": "); say(g.error); }
    say(" | commits "); say_u(g.commits);
    say(" | pixeles copiados "); say_u(g.pixel_bytes / 1024); say(" KiB");
#endif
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
/* Puntos de entrada de Microkit                                       */
/* ------------------------------------------------------------------ */

static void flush_outputs(void)
{
    if (gate_dirty) {
        gate_dirty = false;
        microkit_notify(CH_GATE);
    }
#if SLOT_WINDOW_BRIDGE
    if (has_bridge && gfx_take_notify()) {
        microkit_notify(CH_COMPOSITOR);
    }
#endif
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
#if SLOT_WINDOW_BRIDGE
    if (has_bridge) {
        gfx_init((void *)wl_ctrl_vaddr, L_WL_RING, (uint8_t *)wl_shm_vaddr, WL_SHM_BYTES);
    }
#endif
    slot_start();
    flush_outputs();
}

void notified(microkit_channel ch)
{
    if (ch == CH_GATE && has_gate) {
        gate_receive();
        retry_blocked_call();
#if SLOT_WINDOW_BRIDGE
    } else if (ch == CH_COMPOSITOR && has_bridge) {
        gfx_on_compositor();
        retry_blocked_call();
#endif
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
#if SLOT_WINDOW_BRIDGE
        gfx_hangup();
#endif
        console_note("\n[LucAs] el proceso falto (acceso invalido o instruccion ilegal)\n");
        sddf_dprintf("lucas: falta %lu del invitado, pc=0x%lx\n", label, regs.pc);
        control_announce();
    }
    flush_outputs();
    /* Nunca se responde la falta por IPC: el hilo se reanuda, si corresponde,
     * escribiéndole los registros (child_return). */
    return seL4_False;
}
