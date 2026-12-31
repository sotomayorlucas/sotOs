/* SPDX-License-Identifier: MIT
 * LucAs · capa de ABI Linux en espacio de usuario (Nivel 2), sobre Microkit.
 *
 * Un slot son dos PDs: este (el servidor de ABI) y un hijo (`sotbox_N`) donde
 * corre el programa Linux sin modificar. El hijo no tiene ningún canal ni
 * región compartida salvo su propia memoria. Cuando hace una llamada al
 * sistema de Linux, seL4 no reconoce el número, genera una falta
 * UnknownSyscall y Microkit la entrega acá, en fault(). Este PD lee los
 * registros del hijo, atiende la llamada con la semántica de Linux y lo
 * reanuda escribiéndole los registros con el resultado.
 *
 * En qué registros viaja una llamada y con qué instrucción se hace depende de
 * la arquitectura, y es lo único de este servidor que depende de ella: está
 * en arch/<arquitectura>/guest_cpu.h, detrás de seis funciones. Este archivo
 * no nombra ningún registro.
 *
 * Nada de esto toca el kernel. La contracara es el problema abierto P-01, que
 * tiene una forma distinta en cada arquitectura (guest_cpu.h la describe): en
 * AArch64 un registro cualquiera del invitado puede contener por casualidad un
 * número de llamada válido de seL4, y entonces el kernel la ejecuta en vez de
 * generar la falta. El hijo solo tiene las capacidades mínimas que Microkit
 * le da a cualquier PD, así que el daño posible es a sí mismo, pero la
 * emulación deja de ser fiel. sotOs resolvía esto con un parche al kernel; acá
 * no se parchea, así que queda documentado y sin resolver.
 *
 * Qué ve el invitado del mundo:
 *   stdout/stderr  -> una terminal que este PD dibuja en su ventana Wayland
 *   sockets TCP    -> conexiones que Mercury ya aceptó; cada recv entrega el
 *                     contenido de una cápsula verificada, nunca bytes crudos
 *   todo lo demás  -> -ENOSYS
 *
 * Atiende 17 llamadas al sistema y ni una más: están todas en la tabla
 * `lucas_syscalls`, y tests/check_lucas_syscalls.py lo comprueba sobre el
 * binario. Durante v0.2 hubo un slot gráfico sobre LucAs con nueve llamadas
 * más (socket Unix, memfd, mmap) para alojar wayland_bridge; se retiró cuando
 * el puente pasó a correr sobre sotHyper, que es donde va el software que
 * necesita un Linux de verdad.
 *
 * Límites: un proceso, un hilo, sin señales, sin archivos, sin mmap, sin
 * fork/exec. Los timeouts de select se ignoran (no hay timer en el slot):
 * select bloquea hasta que haya algo. Cada uno es un TODO(clementina) abajo.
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
#ifndef SLOT_CONTRACT_HEADER
#define SLOT_CONTRACT_HEADER "modbus_tcp_request.h"
#define SLOT_CONTRACT_HASH MODBUS_TCP_REQUEST_V1_GRAMMAR_HASH
#endif
#include SLOT_CONTRACT_HEADER     /* de acá solo sale la identidad del contrato que tienen que atestiguar las cápsulas */
#include "guest_loader.h"
#include "linux_abi.h"
#include "guest_cpu.h"       /* el de la arquitectura: arch/<arquitectura>/ */

#define CH_GATE 1
#define CH_COMPOSITOR 2
#define CH_ORCH 3
#define CHILD 0

/* El mismo servidor de ABI se compila una vez por slot LucAs y una vez por
 * "gemelo" desechable de Shadow Twin (ver el Makefile). Lo único que cambia
 * entre esas variantes es lo de acá abajo: la identidad con la que verifica
 * cápsulas, el contrato que esas cápsulas tienen que atestiguar (el del
 * protocolo de su slot: SLOT_CONTRACT_HASH, más arriba), el tamaño de la
 * memoria invitada, y cómo se llaman el slot y su programa. El código que
 * atiende llamadas al sistema es el mismo, y la imagen del invitado se enlaza
 * aparte (guest_image.S). */
#ifndef SLOT_NODE_NAME
#define SLOT_NODE_NAME "sotos/slot/0"
#define SLOT_PEER_NAME "sotos/pd/mercury_gate"
#define SLOT_GUEST_SIZE L_GUEST_SIZE
#endif
#ifndef SLOT_LABEL
#define SLOT_LABEL "slot0"              /* como lo nombran el operador y `status` */
#define SLOT_GUEST_NAME "modbus_server" /* argv[0] del invitado y título de su ventana */
#endif

/* Un slot que además puede cargar su programa desde sotDB (sot/image.h) define dos cosas: su
 * número y la cabecera con la clave pública que firma las imágenes. Los demás, y todos los
 * gemelos, corren solo el programa con el que se construyó el sistema. */
#ifdef SLOT_IMAGE_NUMBER
#define MC_LINK_NAMED_ONLY       /* MC_LINK_PUBLIC es la del enlace con el gate, y no esta */
#include "images_pk.h"
#include "image_intake.h"
static image_intake_t loaded;
#define SLOT_CTL_EXTRA SOT_IMAGE_CHUNK          /* lo que puede seguir a un pedido de control */
#define SLOT_CTL_WITH_EXTRA SOT_CTL_SLOT_IMAGE  /* y el único pedido que lo lleva */
#else
#define SLOT_CTL_EXTRA 1u
#define SLOT_CTL_WITH_EXTRA 0
#endif

/* setvar_vaddr en el SDF */
uintptr_t guest_vaddr, gate_vaddr, wl_ctrl_vaddr, wl_shm_vaddr, ctl_vaddr;
/* Las páginas de Z Server de los slots con ventana (sot/zsurface.h). La de captura está
 * mapeada porque el slot puede pedir una (y recibe la que z-core arma para él); este
 * servidor no la pide ni la lee. */
uintptr_t z_surf_vaddr, z_done_vaddr, z_cap_vaddr;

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
typedef enum { WAIT_NONE, WAIT_ACCEPT, WAIT_RECV, WAIT_SELECT } wait_t;

typedef enum { FD_FREE, FD_CONSOLE, FD_SOCKET, FD_LISTENER, FD_CONN } fd_kind_t;
typedef struct fd_entry {
    fd_kind_t kind;
    int conn;                 /* FD_CONN: índice en conns[] */
    uint32_t epoch;           /* FD_CONN: cuál de las conexiones que pasaron por ese lugar es la suya */
} fd_entry_t;

#define INBOX_BYTES 1024u
typedef enum { CONN_FREE, CONN_PENDING, CONN_ACCEPTED } conn_state_t;
typedef struct conn {
    conn_state_t state;
    bool peer_closed;
    uint32_t epoch;           /* la que le puso Mercury al abrirla; se le repite en cada registro (sot/stream.h) */
    uint8_t inbox[INBOX_BYTES];
    uint32_t head, tail;      /* bytes pendientes de entregar al invitado */
} conn_t;

#define MAX_FDS 16
static slot_state_t state = SLOT_STOPPED;
static int exit_code;
static uint32_t image_version;    /* de la imagen que corre: 0, la del sistema (program) */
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
static bool has_window;           /* el gemelo de Shadow Twin no tiene ventana */

static uint64_t n_syscalls, n_enosys, n_capsules_ok, n_capsules_bad, n_capsules_orphan;

static void control_announce(void);   /* definida con el plano de control */
static int last_enosys = -1, last_capsule_error;

/* ------------------------------------------------------------------ */
/* Consola del invitado                                                */
/* ------------------------------------------------------------------ */

static void console_write(const char *text, uint32_t len)
{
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

/* Reanuda al invitado después de una llamada, con `result` como su valor de retorno. */
static void child_return(long result)
{
    guest_set_result(&regs, result);
    waiting = WAIT_NONE;
    seL4_TCB_WriteRegisters(CHILD_TCB, true, 0, REG_COUNT, &regs);
}

static void child_start(void)
{
    guest_set_entry(&regs, start.entry, start.sp);
    seL4_TCB_WriteRegisters(CHILD_TCB, true, 0, REG_COUNT, &regs);
}

/* ------------------------------------------------------------------ */
/* Mercury: flujo de cápsulas                                          */
/* ------------------------------------------------------------------ */

static bool gate_send(uint8_t type, const conn_t *c, const void *data, uint32_t len)
{
    static uint8_t rec[sizeof(sot_stream_hdr_t) + SOT_STREAM_CHUNK];
    sot_stream_hdr_t h = { .type = type, .conn = (uint16_t)(c - conns), .len = len, .epoch = c->epoch };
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
static void deliver_capsule(conn_t *c, bool conn_exists, const uint8_t *capsule, uint32_t len)
{
    const uint8_t *payload = NULL;
    size_t payload_len = 0;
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
        bool current = c->state != CONN_FREE && h.epoch == c->epoch;
        if (h.type == SOT_STREAM_OPEN) {
            memset(c, 0, sizeof *c);            /* otra conexión en este lugar: la anterior ya no existe */
            c->epoch = h.epoch;
            c->state = CONN_PENDING;
        } else if (h.type == SOT_STREAM_DATA) {
            deliver_capsule(c, current, rec + sizeof h, h.len);     /* también si la conexión ya no existe */
        } else if (h.type == SOT_STREAM_CLOSE && current) {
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
            fds[fd] = (fd_entry_t){ kind, conn, conn >= 0 ? conns[conn].epoch : 0 };
            return fd;
        }
    }
    return -LINUX_EMFILE;
}

/* La conexión que nombra un descriptor del invitado, o NULL si ya no existe.
 *
 * Mercury numera las conexiones de un slot por su lugar en el cupo, y reusa un lugar
 * apenas la conexión se cierra del lado de la red. El invitado, mientras tanto, puede
 * seguir con su descriptor abierto: todavía no leyó el fin de flujo, o lo leyó y no
 * llegó a llamar a close(). Si en ese intervalo Mercury abre otra conexión en el mismo
 * lugar, el descriptor viejo nombra un lugar que ahora es de otra. `epoch` las
 * distingue: un descriptor viejo no lee los datos de la nueva, no escribe en ella y,
 * sobre todo, no la cierra. */
static conn_t *fd_conn(const fd_entry_t *f)
{
    conn_t *c = &conns[f->conn];
    return (c->state == CONN_ACCEPTED && c->epoch == f->epoch) ? c : NULL;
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
    if (f->kind == FD_CONN) {
        const conn_t *c = fd_conn(f);
        return !c || inbox_used(c) > 0 || c->peer_closed;      /* sin conexión: hay un fin de flujo para leer */
    }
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
    if (domain != LINUX_AF_INET || (type & 0xf) != LINUX_SOCK_STREAM) {
        child_return(-LINUX_EAFNOSUPPORT);
        return true;
    }
    child_return(fd_alloc(FD_SOCKET, -1));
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
    conn_t *c = fd_conn(f);
    if (!c) { child_return(0); return true; }       /* la conexión de este descriptor ya no existe: fin de flujo */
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
    const conn_t *c = fd_conn(f);
    if (!c) { child_return(-LINUX_EPIPE); return true; }
    if (len > SOT_STREAM_CHUNK) len = SOT_STREAM_CHUNK;
    const uint8_t *src = guest_ptr(&mem, buf, len);
    if (!src) { child_return(-LINUX_EFAULT); return true; }
    /* Los bytes salen crudos hacia Mercury: es el gate el que decide si son
     * una respuesta válida para un pedido pendiente. */
    bool sent = gate_send(SOT_STREAM_DATA, c, src, (uint32_t)len);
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

/* El invitado cierra una conexión, o el slot se reinicia con ella abierta. Al par se le avisa
 * siempre, también si fue él quien la cerró primero: Shadow Twin lo espera para dar por
 * terminada una muestra, y a mercury_gate no le hace nada, aunque en ese lugar ya haya abierto
 * otra conexión, porque el aviso lleva la época de esta. */
static void conn_close(conn_t *c)
{
    if (!c) return;             /* descriptor viejo: su conexión ya no existe (fd_conn) */
    gate_send(SOT_STREAM_CLOSE, c, 0, 0);
    c->state = CONN_FREE;
}

static bool sys_close(long fd)
{
    fd_entry_t *f = fd_get(fd);
    if (!f || f->kind == FD_CONSOLE) { child_return(f ? 0 : -LINUX_EBADF); return true; }
    if (f->kind == FD_CONN) {
        conn_close(fd_conn(f));
    }
    f->kind = FD_FREE;
    child_return(0);
    return true;
}

static bool sys_exit(long code)
{
    state = SLOT_EXITED;
    exit_code = (int)code;
    waiting = WAIT_NONE;
    console_note("\n[LucAs] el proceso termino\n");
    control_announce();
    return true;        /* no se reanuda: el hilo queda detenido en la falta */
}

/* ------------------------------------------------------------------ */
/* La tabla de llamadas                                                */
/* ------------------------------------------------------------------ */

/* El argumento n de la llamada en curso, venga en el registro que venga. */
#define ARG(n) guest_syscall_arg(&regs, (n))

static bool on_write(void)
{
    return sys_write((long)ARG(0), ARG(1), ARG(2));
}

static bool on_brk(void)
{
    return sys_brk(ARG(0));
}

static bool on_socket(void)
{
    return sys_socket((long)ARG(0), (long)ARG(1));
}

static bool on_listen(void)
{
    return sys_listen((long)ARG(0));
}

static bool on_accept(void)
{
    return sys_accept((long)ARG(0));
}

static bool on_recvfrom(void)
{
    return sys_recvfrom((long)ARG(0), ARG(1), ARG(2), (long)ARG(3));
}

static bool on_sendto(void)
{
    return sys_sendto((long)ARG(0), ARG(1), ARG(2));
}

static bool on_pselect6(void)
{
    return sys_pselect6((long)ARG(0), ARG(1), ARG(4));
}

static bool on_close(void)
{
    return sys_close((long)ARG(0));
}

static bool on_exit(void)
{
    return sys_exit((long)ARG(0));
}

/* Se acepta y no hace nada: el puerto lo fija el SDF, no el invitado; no hay
 * opciones de socket que guardar, ni reloj con el que dormir. */
static bool on_accepted_noop(void)
{
    child_return(0);
    return true;
}

static bool on_ioctl(void)
{
    child_return(-LINUX_ENOTTY);
    return true;
}

/* TODAS las llamadas al sistema que este servidor atiende. No hay otro camino:
 * dispatch() solo mira esta tabla, y lo que no figura devuelve -ENOSYS.
 *
 * Son las 17 de v0.1 y la cuenta es parte del diseño (docs/ROADMAP.md,
 * principio 1): LucAs es para servicios chicos, y lo que pida más que esto va
 * a una nanoVM de sotHyper. tests/check_lucas_syscalls.py lee esta tabla DEL
 * BINARIO (por eso tiene nombre externo) y falla si crece o cambia. */
typedef struct lucas_syscall {
    long nr;
    bool (*serve)(void);
} lucas_syscall_t;

#define LUCAS_SYSCALL_COUNT 17

const lucas_syscall_t lucas_syscalls[] = {
    { LINUX_SYS_write, on_write },
    { LINUX_SYS_brk, on_brk },
    { LINUX_SYS_socket, on_socket },
    { LINUX_SYS_listen, on_listen },
    { LINUX_SYS_accept, on_accept },
    { LINUX_SYS_accept4, on_accept },
    { LINUX_SYS_recvfrom, on_recvfrom },
    { LINUX_SYS_sendto, on_sendto },
    { LINUX_SYS_pselect6, on_pselect6 },
    { LINUX_SYS_close, on_close },
    { LINUX_SYS_exit, on_exit },
    { LINUX_SYS_exit_group, on_exit },
    { LINUX_SYS_bind, on_accepted_noop },
    { LINUX_SYS_setsockopt, on_accepted_noop },
    { LINUX_SYS_shutdown, on_accepted_noop },
    { LINUX_SYS_nanosleep, on_accepted_noop },
    { LINUX_SYS_ioctl, on_ioctl },
};
_Static_assert(sizeof lucas_syscalls / sizeof lucas_syscalls[0] == LUCAS_SYSCALL_COUNT,
               "LucAs atiende exactamente 17 llamadas: agregar una es una decision de alcance, no un detalle");

static bool dispatch(void)
{
    n_syscalls++;
    for (unsigned i = 0; i < LUCAS_SYSCALL_COUNT; i++) {
        if (lucas_syscalls[i].nr == guest_syscall_number(&regs)) return lucas_syscalls[i].serve();
    }
    n_enosys++;
    last_enosys = (int)guest_syscall_number(&regs);
    child_return(-LINUX_ENOSYS);
    return true;
}

/* Llegó algo de Mercury: si el invitado estaba bloqueado, se reintenta la
 * misma llamada con los mismos registros. */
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
        conn_close(conns[i].state != CONN_FREE ? &conns[i] : NULL);
    }
    memset(fds, 0, sizeof fds);
    fds[0].kind = fds[1].kind = fds[2].kind = FD_CONSOLE;
    waiting = WAIT_NONE;
}

/* El programa que va a correr: el que se cargó desde sotDB, si hay uno, o el del sistema. */
static const uint8_t *program(size_t *len, uint32_t *version)
{
#ifdef SLOT_IMAGE_NUMBER
    const uint8_t *from_store = image_ready(&loaded, len, version);
    if (from_store) return from_store;
#endif
    *len = (size_t)(guest_image_end - guest_image);
    *version = 0;
    return guest_image;
}

static int slot_start(void)
{
    size_t image_len;
    const uint8_t *image = program(&image_len, &image_version);
    int rc = guest_load(&mem, image, image_len, SLOT_GUEST_NAME, &start);
    if (rc != GUEST_LOAD_OK) {
        console_note("[LucAs] la imagen del invitado no se pudo cargar\n");
        return rc;
    }
    slot_reset_io();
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
    if (state == SLOT_RUNNING && waiting != WAIT_NONE) say(" (bloqueado esperando a Mercury)");
    say("\nsyscalls atendidas "); say_u(n_syscalls); say(" | no soportadas "); say_u(n_enosys);
    if (last_enosys >= 0) { say(" (ultima: nr "); say_u((uint64_t)last_enosys); say(")"); }
    say("\ncapsulas verificadas "); say_u(n_capsules_ok); say(" | rechazadas "); say_u(n_capsules_bad);
    if (n_capsules_bad) {
        say(" (ultimo motivo "); say_u((uint64_t)last_capsule_error); say(")");
    }
    say(" | huerfanas "); say_u(n_capsules_orphan);
    say("\nheap "); say_u((brk_now - start.brk_start) / 1024); say(" KiB");
    if (image_version) { say(" | imagen de sotDB, version "); say_u(image_version); }
}

/* Avisa a quien controla el slot que el proceso dejó de correr por su cuenta. */
static void control_announce(void)
{
    resp.op = SOT_CTL_EVENT; resp.seq = 0; resp.status = (uint16_t)state; resp.len = 0;
    say(state == SLOT_FAULTED ? "el proceso falto" : "el proceso termino");
    sot_ring_put_rec(&ctl.tx, &resp, SOT_CTL_RESP_HDR + resp.len);
    microkit_notify(CH_ORCH);
}

/* Arranca de nuevo, con el programa que corresponda. */
static void control_start(void)
{
    if (state == SLOT_RUNNING) microkit_pd_stop(CHILD);
    if (slot_start() == GUEST_LOAD_OK) {
        say(SLOT_LABEL " iniciado");
        return;
    }
    state = SLOT_STOPPED;
    resp.status = SOT_CTL_EINVAL;
    say("la imagen no se pudo cargar");
}

#ifdef SLOT_IMAGE_NUMBER
/* Un trozo de una imagen, o el pedido de olvidar la que hay. Hasta que la imagen entera
 * verifica, el programa que corre no se toca. */
static void control_image(uint32_t at, uint32_t total, const uint8_t *chunk, uint32_t len)
{
    if (total == 0) {
        image_forget(&loaded);
        say(SLOT_LABEL " vuelve a la imagen del sistema: ");
        control_start();
        return;
    }
    image_status_t status = image_receive(&loaded, at, total, chunk, len);
    if (status == IMAGE_MORE) return;
    if (status == IMAGE_OK) {
        say("firma y SHA-256 verificados: ");
        control_start();
        say(", version "); say_u(image_version);
        sddf_dprintf("" SLOT_LABEL ": imagen de sotDB version %u, firma y SHA-256 verificados\n", image_version);
        return;
    }
    resp.status = SOT_CTL_EINVAL;
    say(image_why(status));
    sddf_dprintf("" SLOT_LABEL ": imagen de sotDB rechazada: %s\n", image_why(status));
}
#endif

static void control_receive(void)
{
    static struct { sot_ctl_req_t head; uint8_t extra[SLOT_CTL_EXTRA]; } rec;
    int n;
    while ((n = sot_ring_get_rec(&ctl.rx, &rec, sizeof rec)) != 0) {
        const sot_ctl_req_t q = rec.head;
        if (n < (int)sizeof q || (n != (int)sizeof q && q.op != SLOT_CTL_WITH_EXTRA)) continue;
        resp.op = q.op; resp.seq = q.seq; resp.status = SOT_CTL_OK; resp.len = 0;
        switch (q.op) {
        case SOT_CTL_PING:
            say("servidor LucAs de " SLOT_LABEL " vivo");
            break;
        case SOT_CTL_STATUS:
            say_status();
            break;
        case SOT_CTL_SLOT_STOP:
            slot_stop();
            say(SLOT_LABEL " detenido");
            break;
        case SOT_CTL_SLOT_START:
            control_start();
            break;
#ifdef SLOT_IMAGE_NUMBER
        case SOT_CTL_SLOT_IMAGE:
            control_image(q.arg[0], q.arg[1], rec.extra, (uint32_t)n - (uint32_t)sizeof q);
            break;
#endif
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
    console_redraw();
}

void init(void)
{
    mem = (guest_mem_t){ (uint8_t *)guest_vaddr, L_GUEST_BASE, SLOT_GUEST_SIZE };
    sot_duplex_open(&gate, (void *)gate_vaddr, L_STREAM_RING, 1);
    sot_duplex_open(&ctl, (void *)ctl_vaddr, L_CTL_RING, 1);
    mc_node_id(SLOT_NODE_NAME, capsule_rx.self_id);
    mc_node_id(SLOT_PEER_NAME, capsule_rx.peer_id);
    memcpy(capsule_rx.grammar_hash, SLOT_CONTRACT_HASH, 32);
    capsule_rx.link_public = MC_LINK_PUBLIC;      /* este PD no tiene ninguna clave privada */
#ifdef SLOT_IMAGE_NUMBER
    image_init(&loaded, SLOT_IMAGE_NUMBER, mc_images_public);
#endif
    vt_init(&console, 78, 20);
    console.cursor_on = false;
    has_window = wl_ctrl_vaddr != 0;
    if (has_window) {
        wlc_init(&window, (void *)wl_ctrl_vaddr, L_WL_RING, (void *)wl_shm_vaddr, 0x400000, CH_COMPOSITOR,
                 SLOT_GUEST_NAME, "lucas-console");
        wlc_attach_z(&window, (void *)z_surf_vaddr, (const void *)z_done_vaddr);
    }
    slot_start();
    flush_outputs();
}

void notified(microkit_channel ch)
{
    if (ch == CH_GATE) {
        gate_receive();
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
        /* El PC informado puede ser el de la instrucción de llamada o el de la
         * siguiente; se mira la instrucción para no adivinar. */
        guest_skip_syscall_insn(&regs, guest_ptr(&mem, guest_pc(&regs), 4));
        dispatch();
    } else {
        state = SLOT_FAULTED;
        console_note("\n[LucAs] el proceso falto (acceso invalido o instruccion ilegal)\n");
        sddf_dprintf("lucas: falta %lu del invitado, pc=0x%lx\n", label, guest_pc(&regs));
        control_announce();
    }
    flush_outputs();
    /* Nunca se responde la falta por IPC: el hilo se reanuda, si corresponde,
     * escribiéndole los registros (child_return). */
    return seL4_False;
}
