/*
 * sotOs · LUCAS L1 state.
 *
 * One instance per Linux client. Holds caps to the client (TCB / vspace /
 * fault EP) and Linux process state. For L1, the sotKernel environment (vka,
 * vspace, simple) is borrowed from the root task; the L3 refactor that
 * extracts LUCAS into its own process will let it own its environment.
 *
 * No malloc · all bounded (LUCAS_MAX_FDS, etc).
 */

#ifndef SOTOS_LUCAS_STATE_H
#define SOTOS_LUCAS_STATE_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <lucas/pledge.h>
#include <lucas/unveil.h>
#include <lucas/functor.h>
#include <lucas/linux_abi.h>   /* struct lx_termios / lx_winsize (per-session tty state) */
#include <sot/types.h>
#include <lucas/vma_table.h>
#include <lucas/gmtypes.h>
#include <lucas/vfs.h>

/* Forward declaration so lucas_fd_t can hold a pipe pointer without
 * requiring pipe.h to be included here. */
struct lucas_pipe;
struct tcp_conn;
struct sotbox_arena;

/* L3b-T2/T4: sotBox state machine. */
typedef enum {
    SOTBOX_STATE_RUNNING                = 0,
    SOTBOX_STATE_WAITING_FOR_CHILD      = 1,
    SOTBOX_STATE_WAITING_FOR_PIPE_READ  = 2,
    SOTBOX_STATE_WAITING_FOR_PIPE_WRITE = 3,
    SOTBOX_STATE_EXITED                 = 4,
    /* LUCAS-surface batch · pre-scaffolded by coordinator · used by U1/U2/U3 workers. */
    SOTBOX_STATE_WAITING_FOR_FUTEX      = 5,  /* U2 · futex(FUTEX_WAIT) */
    SOTBOX_STATE_WAITING_FOR_EPOLL      = 6,  /* U3 · epoll_wait blocking */
    SOTBOX_STATE_WAITING_FOR_SIGNAL     = 7,  /* U1 · sigsuspend / rt_sigtimedwait */
    SOTBOX_STATE_WAITING_FOR_RECV       = 8,  /* sotNet · blocking recvfrom (BG2) */
    SOTBOX_STATE_WAITING_FOR_ACCEPT     = 9,  /* sottrace v1 · blocking accept (mirrors RECV) */
    SOTBOX_STATE_WAITING_FOR_CONSOLE    = 10, /* interactive shell · blocking read(fd0) on serial */
    SOTBOX_STATE_WAITING_FOR_VFORK      = 11, /* WINE-M1 · parent parked in clone(CLONE_VM|CLONE_VFORK)
                                               * until the vfork child execve()s or _exit()s (Linux
                                               * vfork semantics: caller blocks, sharing its address
                                               * space, until the child stops borrowing it). */
    SOTBOX_STATE_WAITING_FOR_UNIX       = 12, /* WINE-M1 · blocked read/recv on an empty AF_UNIX
                                               * stream channel (wineserver IPC); woken when the peer
                                               * writes or closes (g_unix_channels). */
    SOTBOX_STATE_WAITING_FOR_POLL       = 13, /* apt arc · blocking poll() whose sole readable interest
                                               * is a not-ready pipe-read fd; woken from pipe.c on
                                               * data-or-HUP (iomux_check_poll_waiters). */
    SOTBOX_STATE_WAITING_FOR_SELECT     = 14, /* apt arc · blocking (p)select() whose sole readable
                                               * interest is a not-ready pipe-read fd (apt's http method
                                               * handshake uses pselect6); woken from pipe.c on data-or-HUP
                                               * (iomux_check_select_waiters). */
    SOTBOX_STATE_REAPING                = 15, /* teardown entered; resources are being reclaimed. */
    SOTBOX_STATE_REAPED                 = 16, /* teardown completed; slot will be freed. */
    SOTBOX_STATE_FAILED                 = 17, /* spawn/teardown failed before normal lifecycle completion. */
    /* nanosleep/clock_nanosleep · parked until timer_deadline_ms.  Same park
     * machinery as WAITING_FOR_CONSOLE: SaveCaller into the reusable reply
     * cslot, return LUCAS_WAIT4_DEFERRED, and let the fault loop's idle branch
     * wake it.  Before this the handler returned 0 immediately -- `sleep 10`
     * came back instantly, which is a first-order tell: `time sleep 5` reads it
     * without any tooling at all. */
    SOTBOX_STATE_WAITING_FOR_TIMER      = 18,
    /* read(2) bloqueante sobre un timerfd / signalfd / inotify sin nada que
     * entregar.  Lo despierta timers.c / signals.c / inotify.c con los bytes
     * ya copiados; con O_NONBLOCK no se llega aca (EAGAIN). */
    SOTBOX_STATE_WAITING_FOR_FDEVENT    = 19,
    /* Parada por SIGSTOP/SIGTSTP/SIGTTIN/SIGTTOU (src/lucas/jobctl.c): todos sus
     * hilos suspendidos en el kernel y sus esperas canceladas (al continuar, cada
     * hilo reejecuta la syscall en la que estaba).  La saca SIGCONT o SIGKILL. */
    SOTBOX_STATE_STOPPED                = 20,
} sotbox_state_t;

/* console_wait_kind discriminator (Task 5) · a box parked in
 * SOTBOX_STATE_WAITING_FOR_CONSOLE is either waiting on read(fd0) (deliver 1
 * byte) or on a blocking poll(stdin,-1) (re-scan + deliver revents+ready-count). */
#define LUCAS_CONSOLE_WAIT_READ 0
#define LUCAS_CONSOLE_WAIT_POLL 1
#define LUCAS_CONSOLE_WAIT_SELECT 2   /* blocking select/pselect on the console (GNU bash readline) */

/* SSH canary shell (Phase B) · console byte source (console_src field). */
#define LUCAS_CONSOLE_SRC_SERIAL   0   /* UART (bbsh / operator) */
#define LUCAS_CONSOLE_SRC_SSH_RING 1   /* SHELL_IN/OUT bytepipe (decrypted SSH) */

/* WINE-M1 · 16 → 64.  wineserver opens many persistent fds (master AF_UNIX
 * socket + epoll + lock + dup2'd stdio + one self-pipe PER handled signal +
 * per-client sockets); 16 overflowed during init_signals (4th signal pipe hit
 * EMFILE → "failed to initialize signal handlers").  64 covers wineserver + a
 * wine client comfortably; lucas_fd_t is ~1 KiB so the per-sotbox table grows
 * ~48 KiB (acceptable across the slot pool). */
/* 1024 · the Linux default soft RLIMIT_NOFILE, and what getrlimit reports.
 *
 * This was 64, and 64 is what killed ~4% of honey SSH sessions: busybox ash
 * walks its saved-descriptor allocation up to whatever ceiling this table has,
 * asks for one past it, gets EMFILE and dies with exit 1 -- silently, no fork,
 * no message.  Measured over 150 sessions each: 64 -> 6 failures, 128 -> 2,
 * 256 -> 1.  The guest always asked for exactly the table size, because it was
 * discovering our real limit rather than the one we advertised.
 *
 * The ceiling was low because lucas_fd_t carried 872 bytes of Wayland scratch
 * on EVERY descriptor, making this array the bulk of lucas_state_t.  That
 * scratch now lives in a four-slot pool (lucas_wl_scratch_t), so a descriptor
 * costs 560 bytes instead of 1432 and a Linux-shaped table is affordable. */
#define LUCAS_MAX_FDS         1024

/* ── LOS LIMITES DE execve · UNA SOLA DEFINICION ──────────────────────────
 *
 * El mismo hecho —cuanto argv y cuanto entorno entra en un execve— estaba
 * decidido en TRES lugares, con tres numeros distintos:
 *
 *   · execve leia 16 argumentos y 1 KB de texto, y al pasarse devolvia EFAULT
 *   · el entorno: 16 arriba y 64 redefinido en linea (el warning de
 *     «LUCAS_EXEC_ENVP_MAX redefined» que salia en cada build), y al pasarse
 *     se DESCARTABA entero en silencio
 *   · el armado del stack del proceso nuevo cortaba en argc/envc > 32
 *
 * Linux admite ~2 MB combinados (ARG_MAX) y al pasarse devuelve E2BIG.  Lo que
 * lo destapo fue un `ls` sobre un glob de 145 archivos: «Bad address».  Con
 * esto tampoco andaban `ls *.c` en un directorio con 17 archivos, ni
 * `gcc a.c b.c …`, ni `tar czf x.tgz dir/[a-z]*`.
 *
 * NO son los 2 MB de Linux, y es a proposito.  Cada byte estatico del orch lo
 * respalda un frame fisico al arrancar, y el arranque corre con un margen
 * minimo (ver src/root/bootstrap.c y KernelRootCNodeSizeBits en
 * settings.cmake): la primera version usaba 128+64 KB y, sumada a los pools de
 * handles, dejo la caja SIN ARRANCAR.  64 KB / 4096 argumentos cubren un `ls`
 * sobre un directorio de miles de archivos y un `$(seq 1 3000)`.  Al pasarse:
 * E2BIG, como Linux, en vez del EFAULT de antes. */
#define LUCAS_EXEC_ARGV_MAX    4096
#define LUCAS_EXEC_ENVP_MAX    256
#define LUCAS_EXEC_ARGV_BYTES  (64u * 1024u)
#define LUCAS_EXEC_ENVP_BYTES  (16u * 1024u)
/* Defence in depth only — NOT the fix for anything observed.
 *
 * sotutils marks a reserved-but-unbacked page with RESERVED (UINTPTR_MAX).  I
 * believed vspace_get_cap could return that marker and that invoking it was the
 * source of
 *
 *   seL4 [handleInvocation]: Invocation of invalid cap #18446744073709551615
 *
 * because the number IS UINTPTR_MAX.  It is not: sotutils_get_cap maps RESERVED
 * to 0 before returning (libsotutils/src/vspace/vspace.c), so every caller
 * already sees 0 for a reserved page and this predicate can never fire.  The
 * matching value was a coincidence I read as evidence, and the bug it was
 * supposed to explain is still open.
 *
 * Kept because it costs nothing and states the invariant explicitly if the
 * library's behaviour ever changes — but it fixes nothing today, and the commit
 * that claimed otherwise is corrected in docs/gvisor-oracle-findings.md. */
static inline int lucas_is_real_frame(sot_cap_t cap)
{
    return cap != 0 && cap != (sot_cap_t)UINTPTR_MAX;
}

/* LIMITE CONOCIDO · el PATH_MAX de Linux son 4096, este son 256.
 *
 * No se cierra con una constante: fd_path vive DENTRO de lucas_fd_t, asi que
 * subirlo multiplica el BSS por cada descriptor de cada caja (256 fds x N
 * cajas).  Cerrarlo de verdad pide sacar el camino del struct y ponerlo en
 * una tabla aparte.
 *
 * Lo que SI esta cerrado es el borde: un camino mas largo se contesta con
 * ENAMETOOLONG en vez de truncarse en silencio, porque un camino truncado
 * NOMBRA OTRO ARCHIVO y la llamada tendria exito sobre el equivocado.
 * (gVisor: StatTest.LstatELOOPPath construye un camino de ~4000 bytes.) */
#define LUCAS_PATH_MAX        256
/* Concurrent threads per sotbox · see thread_list[] below for why it is 64. */
#define LUCAS_MAX_THREADS     64

/* Parks simultaneos por sotbox · ver parks[] y su comentario.  Un hilo puede
 * tener a lo sumo un park a la vez (esta bloqueado), asi que el techo real es
 * LUCAS_MAX_THREADS; 16 cubre todo lo que este arbol ejercita y mantiene la
 * tabla chica.  Si se llena, el park cae al camino compartido de siempre y lo
 * dice en el log — degradar es preferible a fallar callado. */
#define LUCAS_PARKS_MAX       16

#define LUCAS_PARK_NONE       0
#define LUCAS_PARK_CONSOLE    1
#define LUCAS_PARK_EPOLL      2
#define LUCAS_PARK_POLL       3
#define LUCAS_PARK_SELECT     4
#define LUCAS_PARK_ACCEPT     5
#define LUCAS_PARK_RECV       6
#define LUCAS_PARK_UNIX       7
#define LUCAS_PARK_CHILD      8
#define LUCAS_PARK_VFORK      9
#define LUCAS_PARK_SIGNAL     10   /* rt_sigsuspend / pause · lo despierta una señal con handler */
#define LUCAS_PARK_TIMERFD    11   /* read() bloqueante sobre un timerfd sin expiraciones */
#define LUCAS_PARK_SIGNALFD   12   /* read() bloqueante sobre un signalfd sin señal en la mascara */
#define LUCAS_PARK_INOTIFY    13   /* read() bloqueante sobre un inotify sin eventos */
#define LUCAS_PARK_EVENTFD    14   /* read() bloqueante sobre un eventfd en cero (lo sirve el write, en la caja que sea) */
#define LUCAS_PARK_CONNECT    15   /* connect() bloqueante hacia internet · lo completa la rama ociosa */
#define LUCAS_PARK_USEND      16   /* send() bloqueante sobre un canal unix/loopback lleno */
#include "lucas/fault_inject.h"
#define LUCAS_INITIAL_STACK   (64 * 1024)
#define LUCAS_MMAP_BASE       0x40000000UL  /* where MAP_ANONYMOUS lives */
/* ── VENTANA DE MAP_32BIT ─────────────────────────────────────────────────
 *
 * Linux atiende MAP_32BIT desde una ventana baja propia.  Aca va justo debajo
 * de LUCAS_MMAP_BASE para no pelearse con el asignador general, con su propio
 * puntero incremental (mmap32_high_water): mezclarlos arrastraria uno de los
 * dos fuera de su rango.  ~1 GiB, de sobra para lo que pide este flag. */
#define LUCAS_MMAP32_BASE     0x10000000UL
#define LUCAS_MMAP32_TOP      0x3F000000UL
/* L13 · wl_shm pool guest vaddr window. Chosen clear of LUCAS_MMAP_BASE (0x40000000
 * anon high-water) and the D3/N3 lazy file-backed spans (PIE 0x100000000,
 * ld-musl 0x140000000). */
#define LUCAS_SHM_POOL_BASE   0x200000000UL

/* vDSO arc · Task 4 · guest vaddr where the [vvar][vdso] pair is mapped.
 *
 * Layout (contiguous, fixed −4096 vvar→vdso offset so the in-guest vDSO code
 * can find its data page at ehdr-0x1000):
 *   SOTOS_VDSO_BASE          .. +0x1000   [vvar]  r--  (sotos_vvar page)
 *   SOTOS_VDSO_BASE + 0x1000 .. +N*0x1000 [vdso]  r-x  (the vdso.so ELF blob)
 * AT_SYSINFO_EHDR (auxv type 33) = SOTOS_VDSO_EHDR = the vdso ELF header addr.
 *
 * Collision argument — this base collides with NONE of the guest regions:
 *   - static TEXT/DATA      [0x00400000, ~0x01300000)   (24 MiB window)
 *   - initial stack         ~[0x0fff0000, 0x10000000)   (256 MiB region)
 *   - MAP_ANONYMOUS         [0x40000000, …)             grows UP from 1 GiB
 *   - wl_shm pool window     0x200000000  (8 GiB)
 *   - dynamic PIE base       0x100000000  (4 GiB)
 *   - ld-musl interp base    0x140000000  (5 GiB)
 *   - dynamic brk/heap       0x180000000+ (6 GiB, grows UP)
 *
 * Address choice: must be in x86_64 PML4 entry 0-254 (below 0x7f8000000000).
 * sotutils pre-marks top-level entry 255+ as RESERVED in every fresh client
 * vspace (common_init_post_bootstrap, KERNEL_RESERVED_START = sot_UserTop =
 * 0x7ffffffff000 → PML4 entry 255), so any address ≥ 0x7f8000000000 causes
 * vspace_reserve_range_at to fail.  0x7f5000000000 (PML4 entry 254) is far
 * above all user regions and looks like a plausible shared-library address.
 */
#define SOTOS_VDSO_BASE       0x7f5000000000UL
#define SOTOS_VDSO_EHDR       (SOTOS_VDSO_BASE + 0x1000UL)

/* L3b-T4: fd kind discriminant. */
typedef enum {
    LUCAS_FD_INVALID    = 0,
    LUCAS_FD_STDIO      = 1,
    LUCAS_FD_VFS        = 2,
    LUCAS_FD_PIPE_READ  = 3,
    LUCAS_FD_PIPE_WRITE = 4,
    LUCAS_FD_SOCKET     = 5,   /* sotNet- · stub socket fd (spec §12.8.4) */
    LUCAS_FD_EPOLL      = 6,   /* U3 · epoll instance fd */
    LUCAS_FD_FB         = 7,   /* Doom · /dev/fb0 present sink */
    LUCAS_FD_DOOMKBD    = 8,   /* Doom · /dev/doomkbd raw-key source (virtio-keyboard) */
    LUCAS_FD_DOOMMOUSE  = 9,   /* Doom · /dev/doommouse relative-motion source (virtio-tablet) */
    LUCAS_FD_NULL       = 10,  /* /dev/null · reads EOF, writes discarded */
    LUCAS_FD_URANDOM    = 11,  /* /dev/urandom · reads = CSPRNG bytes (real software: git) */
    /* eventfd2 · a real counter object, not a parked fd.  The 64-bit COUNTER
     * lives in the shared open file description (lucas_fd_cursor), which is
     * how Linux models it too — the counter belongs to the file, so a dup'd
     * eventfd shares it and reading through either drains the same value.
     * That slot holds a file OFFSET for every other kind; for this one it is
     * the counter, and nothing seeks an eventfd (it answers ESPIPE). */
    LUCAS_FD_EVENTFD    = 12,
    LUCAS_FD_ZERO       = 13,  /* /dev/zero · reads return zeros, writes discarded */
    LUCAS_FD_SIGNALFD   = 14,  /* signalfd4(2) · señales entregadas como lecturas */
    /* timerfd_create(2) · el cursor compartido guarda (indice en ptimers[] + 1); la
     * cuenta de expiraciones vive en la entrada del timer (timers.c). */
    LUCAS_FD_TIMERFD    = 15,
    /* pidfd_open(2) · el cursor guarda el pid TAL COMO LO VE EL INVITADO; legible
     * en poll cuando ese proceso ya salio (handlers_misc.c). */
    LUCAS_FD_PIDFD      = 16,
    /* inotify_init1(2) · el cursor guarda (indice en inotify[] + 1) (inotify.c). */
    LUCAS_FD_INOTIFY    = 17,
} lucas_fd_kind_t;

/* signalfd4 flags (include/uapi/linux/signalfd.h) · mismos bits que eventfd2 */
#define LX_SFD_NONBLOCK   0x00000800
#define LX_SFD_CLOEXEC    0x00080000

/* eventfd2 flags (include/uapi/linux/eventfd.h) */
#define LX_EFD_SEMAPHORE  0x00000001
#define LX_EFD_NONBLOCK   0x00000800
#define LX_EFD_CLOEXEC    0x00080000

/* Per-open-fd entry for the companion's fd table. */
/* Wayland protocol scratch, kept OUT of lucas_fd_t.
 *
 * These three buffers are 872 of the 1432 bytes a descriptor used to cost, and
 * lucas_fd_t[LUCAS_MAX_FDS] is the bulk of lucas_state_t -- so every shell that
 * only ever touches fds 0,1,2 was still paying for a compositor's reassembly
 * buffers on all of them.  That is what held the fd table at 64, and the table
 * being 64 is what killed ~4% of honey SSH sessions (see LUCAS_MAX_FDS).
 *
 * A box holds one Wayland connection in practice; the pool is sized for four.
 * Attached at the single point a wayland fd is born and released when it dies,
 * so `e->wl` is non-NULL exactly while `e->wayland_connected` is. */
typedef struct lucas_wl_scratch {
    uint8_t   rx[256];       /* compositor reply staged for the next read()      */
    uint16_t  rx_len;
    uint16_t  rx_cursor;
    uint8_t   txacc[512];    /* partial client request held across write() calls */
    uint16_t  txacc_len;
    /* Synthesized wl_pointer events live in their OWN buffer (not rx) so a
     * compositor reply (which overwrites rx on any client request) can never
     * clobber staged input; the reader drains this only after rx is fully
     * consumed, never spliced mid-reply. */
    uint8_t   in[96];
    uint16_t  in_len, in_cursor;
} lucas_wl_scratch_t;

#define LUCAS_WL_SCRATCH_SLOTS 4

/* Un timer POSIX (timer_create) o el motor de un timerfd · src/lucas/timers.c.
 * El plazo esta en nanosegundos del reloj REALTIME de la caja (lucas_now_realtime),
 * el mismo que mira alarm/setitimer, para que un solo tick (lucas_timers_tick) los
 * venza a todos; un plazo MONOTONIC/BOOTTIME se rebasa al armar, como hace
 * nanosleep_park con TIMER_ABSTIME. */
#define LUCAS_PTIMERS_MAX 8
#define LUCAS_PTIMER_NOTIFY_SIGNAL    0   /* SIGEV_SIGNAL */
#define LUCAS_PTIMER_NOTIFY_NONE      1   /* SIGEV_NONE */
#define LUCAS_PTIMER_NOTIFY_THREAD_ID 4   /* SIGEV_THREAD_ID (glibc lo usa para SIGEV_THREAD) */
#define LUCAS_PTIMER_NOTIFY_TIMERFD   0x80
typedef struct lucas_ptimer {
    uint8_t  in_use;
    uint8_t  notify;        /* LUCAS_PTIMER_NOTIFY_* */
    uint8_t  clockid;       /* CLOCK_* con el que se creo */
    uint8_t  cancel_on_set; /* TFD_TIMER_CANCEL_ON_SET · aceptado, sin efecto (el reloj no salta) */
    uint8_t  cpu_clock;     /* CLOCK_PROCESS/THREAD_CPUTIME_ID · el plazo es en ns de CPU de la caja (lucas_cpu_ns) */
    int32_t  signo;         /* sigev_signo */
    int32_t  tid;           /* sigev_notify_thread_id */
    uint64_t value;         /* sigev_value.sival_ptr */
    int64_t  deadline_ns;   /* 0 = desarmado */
    int64_t  interval_ns;   /* 0 = de un solo disparo */
    uint32_t overrun;       /* timer_getoverrun · expiraciones perdidas del ULTIMO disparo */
    uint64_t expirations;   /* timerfd · las que read() todavia no entrego */
} lucas_ptimer_t;

/* Una instancia de inotify · src/lucas/inotify.c.  Rutas ABSOLUTAS normalizadas
 * (las mismas que fd_path), eventos encolados como los lee el invitado
 * (struct inotify_event + nombre, alineado a 16).  Las instancias son GLOBALES
 * (g_inot, como los timerfd): el cursor compartido del fd las nombra. */
#define LUCAS_INOTIFY_MAX        16
#define LUCAS_INOTIFY_WATCHES    12
#define LUCAS_INOTIFY_QUEUE      1024
typedef struct lucas_inotify {
    uint8_t  in_use;
    int32_t  next_wd;
    struct { int32_t wd; uint32_t mask; char path[LUCAS_PATH_MAX]; } w[LUCAS_INOTIFY_WATCHES];
    uint32_t group;                  /* de que sesion o arbol es: el numero de su vista, si la tiene (0 = del operador) */
    uint16_t q_len;
    uint8_t  q[LUCAS_INOTIFY_QUEUE];
} lucas_inotify_t;
struct lucas_state;
/* Los avisos · `st` es quien hizo el cambio; ver «A quien le llega» en inotify.c. */
void lucas_inotify_event(const struct lucas_state *st, const char *path, uint32_t mask, uint32_t cookie);
void lucas_inotify_modified(const struct lucas_state *st, const char *path);
void lucas_inotify_attrib(const struct lucas_state *st, const char *path);
void lucas_inotify_accessed(const struct lucas_state *st, const char *path);
void lucas_inotify_created(const struct lucas_state *st, const char *path);
void lucas_inotify_opened(const struct lucas_state *st, const char *path, int created, int isdir);
void lucas_inotify_closed(const struct lucas_state *st, const char *path, int was_writable);
void lucas_inotify_created_dir(const struct lucas_state *st, const char *path);
void lucas_inotify_deleted(const struct lucas_state *st, const char *path, int isdir);
void lucas_inotify_renamed(const struct lucas_state *st, const char *oldp, const char *newp, int isdir);
uint32_t lucas_inotify_pending(const struct lucas_state *st, int fd);


typedef struct lucas_fd {
    lucas_fd_kind_t    kind;     /* discriminant · replaces ad-hoc is_std test */
    /* VFS fields: */
    const vfs_mount_t *mount;
    void              *handle;
    /* PRIVATE file offset · used only while this fd has no open file
     * description (ofd < 0).  Read and written through lucas_fd_cursor(),
     * never directly: a dup'd fd shares the OFFSET, not a copy of it. */
    int64_t            cursor;
    /* 1-BASED index into lucas_state_t.ofd_cursor[]; 0 = no shared description.
     * dup/dup2/dup3 copy this so both descriptors move ONE offset — POSIX calls
     * the shared thing the open file description, and a dup duplicates the
     * descriptor while both keep referring to it.
     *
     * An INDEX and not a pointer, because fork() copies lucas_state_t wholesale
     * and a pointer would leave the child's fds aiming into the parent's struct.
     * ONE-BASED and not zero-based, because this codebase memsets fd entries in
     * several places: with a 0-based index a zeroed entry would silently claim
     * description 0 and alias every such fd to one offset. */
    uint16_t           ofd1;
    int                flags;
    /* Socket address-family + type, packed (family<<16)|(type&0xFFFF), set at
     * socket()/accept() time.  Kept SEPARATE from `flags` because `flags` holds
     * the fd's open-flags (O_NONBLOCK/O_CLOEXEC) which fcntl(F_SETFL/F_SETFD)
     * overwrites — that previously clobbered the socket type, so a TCP socket
     * apt made non-blocking was misread as UDP and connect() sent no SYN. */
    int                sock_typefam;
    uint8_t            sock_protocol;  /* IP protocol from socket(2) · 1=ICMP 6=TCP 17=UDP */
    bool               is_std;  /* kept for backward compat · true when kind==STDIO */
    uint8_t            is_console_tty; /* /dev/tty alias of the interactive console:
                                        * read/poll route to the console like fd0 (GNU
                                        * bash's readline does all I/O via /dev/tty). */
    /* Pipe fields (non-NULL only when kind == PIPE_READ or PIPE_WRITE): */
    struct lucas_pipe *pipe;
    /* TIER1-REVOKE-GATES · set to 1 by lucas_set_tier() at the moment the
     * sotbox is promoted to Tier-1 (Silenced).  When set, all writable ops
     * (write / sendto / etc.) on this fd return -EACCES instead of the
     * legacy synthetic-success silenced rollback.  Stdio is never locked. */
    uint8_t            writes_denied;
    /* N-SYNTH · one-shot guard for synth-redirected recv reply.
     * Set to 1 after the first synthesized HTTP 200 reply is delivered on
     * a Tier-2 socket; subsequent recvfrom/recv calls return 0 (EOF) so
     * Python's recv-loop terminates cleanly.  Cleared by close() via the
     * existing memset-on-free path. */
    uint8_t            synth_recv_consumed;
    /* Gate 0 · egress sinkhole · set by connect() when a GUARDED real-wire
     * session targets a non-allowlisted third party: NO real socket is opened,
     * recv() returns the canned synth reply + send() is dropped, so the attacker
     * believes egress works while no packet leaves the host.  Cleared on close
     * via the whole-fd memset. */
    uint8_t            synth_sinkhole;
    /* -3--2b · p2c byte-pipe EOF latch.  Set when recvfrom_deliver's p2c
     * stream path returns 0 (EOF) after its spin-with-yield window.  Subsequent
     * recv() calls return 0 IMMEDIATELY without re-entering the 1M-yield spin
     * loop — prevents the 18× "p2c idle after spin · EOF" spam that burns CPU
     * and floods the serial console.  Cleared on close() via the whole-fd
     * memset, matching synth_recv_consumed. */
    uint8_t            p2c_eof_seen;
    /* L12-beta · narrow AF_UNIX route state for /run/user/1000/wayland-0.
     * General AF_UNIX stays out of scope; this records only the compositor
     * path and route cap captured by orch bootstrap. */
    uint8_t            wayland_connected;
    sot_cap_t          wayland_route_ep;
    char               unix_path[108];
    /* WINE-M1 · Phase 4 · general AF_UNIX rendezvous (wineserver IPC).  A
     * socket fd is EITHER a listener (unix_listener_idx1>0 → g_unix_listeners)
     * OR a connected stream endpoint (unix_chan_idx1>0 → g_unix_channels, with
     * unix_server_end selecting which ring half it reads vs writes).  Indices
     * are 1-based so the whole-fd memset on close clears them to 0 = "none". */
    int                unix_listener_idx1;
    int                unix_chan_idx1;
    uint8_t            unix_server_end;
    /* L12-gamma · compositor reply bytes buffered by a wayland write(),
     * drained by the following read(s).  Tiny control frames only; the
     * whole fd struct is memset on close, so this clears automatically. */
    /* Wayland scratch · attached from st->wl_pool while wayland_connected. */
    struct lucas_wl_scratch *wl;
    /* v2.x · TX reassembly · libwayland can split a wl request across sendmsg/
     * iov boundaries (real apps like gtk3-demo do; gtkspike never did).  The
     * forwarder buffers a trailing PARTIAL message here and prepends it to the
     * next sendmsg so messages are reassembled before forwarding (a single wl
     * message is <= LUCAS_WL_MAX_WORDS*4 = 256B, so 512 is ample).  Cleared on
     * close via the whole-fd memset. */

    /* sotNet γ-3-γ-2b · connected-socket peer cached at connect() time, so a
     * connected send()/recv() (no per-call address) routes over the byte-pipe.
     * Network byte order · 0 = not connected. */
    uint32_t           connect_peer_ip_be;
    uint16_t           bound_port_be;   /* bind(AF_INET) · el puerto que listen() abre (0 = sin bind) */
    uint32_t           connect_peer_port_be;
    /* N1 · -2 · the real TCP connection bound to this fd by connect() once it
     * reaches ESTABLISHED.  NULL unless a real (non-synth) TCP connect
     * succeeded; write()/read() then drive tcp_send_data / conn->rx_buf. */
    struct tcp_conn   *tcp_conn;
    /* SOCKET DEMUX · when non-NULL this fd's OUTBOUND connection rides the lwIP
     * egress stack (orch_lwip_egress_*) instead of the  stack — opaque handle
     * (oeg_session_t*) so state.h needn't pull in lwIP headers.  Set by connect()
     * for egress; send/recv/close route to lwIP when set.  Cleared on close. */
    void              *lwip_sess;
    /* N3/D3 · set when this fd backs a lazy file-backed mmap region.  The
     * region pins the VFS handle, so close() must NOT op_close it (lazy faults
     * read through the handle after the guest closes the .so fd). */
    bool               lazy_pinned;
    /* L13 · wl_shm pool fd: memfd_create -> ftruncate sizes/allocs the pool -> mmap maps it. */
    int       is_memfd;        /* 1 if this fd was memfd_create'd */
    int       shm_pool_id;     /* orch_shm_pool id, or -1 */
    uint64_t  shm_pool_size;   /* ftruncate size */
    uint64_t  shm_guest_vaddr; /* set by mmap (Task B2), else 0 */
    uint32_t  wl_shm_obj_id;   /* L13-B3 · bound wl_shm object id (0 = not yet bound) */
    uint32_t  wl_capture_obj_id; /* L14a-C1 · bound sotos_capture object id (0 = not yet bound) */
    uint32_t  wl_seat_obj_id;  /* L14b · bound wl_seat object id (0 = not yet bound) */
    /* v2.7 live pointer input · ids sniffed off the HONEST client's forwarded
     * requests so LUCAS can synthesize real wl_pointer events into wl->rx from the
     * virtio-tablet cursor (the sync transport has no async push, so events ride
     * the client's next poll/read of the wayland fd · see lucas_wl_try_stage_input). */
    uint32_t  wl_xdg_obj_id;        /* bound xdg_wm_base (registry name=5) */
    uint32_t  wl_pointer_obj_id;    /* wl_seat.get_pointer new_id (0 = none) */
    uint32_t  wl_surface_obj_id;    /* the xdg toplevel's wl_surface (enter target · NOT the cursor surface) */
    uint32_t  wl_pool_obj_id;       /* wl_shm.create_pool new_id (to sniff create_buffer dims) */
    uint16_t  wl_win_w, wl_win_h;   /* committed buffer dims (for centered-scanout coord map) */
    uint8_t   wl_ptr_entered;       /* 1 once wl_pointer.enter was delivered */
    int16_t   wl_ptr_x, wl_ptr_y;   /* last-delivered surface-local cursor (px) */
    uint8_t   wl_ptr_btn;           /* last-delivered left-button state (0/1) */

    /* dir-fd support · the absolute, normalized path this fd was opened with.
     * Lets the *at family (openat/newfstatat/statx/unlinkat/getdents-by-fd …)
     * resolve a RELATIVE pathname against a real directory fd — what os.scandir
     * / os.walk (and the in-process wheel build) need.  Empty string = unknown
     * (dev nodes, sockets, pipes · those are never dir fds anyway). */
    char      fd_path[LUCAS_PATH_MAX];
    /* apt-T7 · AF_NETLINK(NETLINK_ROUTE) socket state.  glibc getaddrinfo's
     * AI_ADDRCONFIG probe opens a netlink route socket and dumps RTM_GETADDR to
     * enumerate interfaces; we synthesize one IPv4 RTM_NEWADDR (10.0.2.15) so it
     * sees a usable IPv4 iface and proceeds to query A records.  is_netlink set
     * at socket(); netlink_dump_pending+netlink_seq recorded by the RTM_GETADDR
     * send, consumed by the next recvmsg.  Cleared by the whole-fd memset on close. */
    uint8_t   is_netlink;
    uint8_t   tcp_gone;    /* la conexion TCP de este fd murio sin close (RST del par, retx): lee EOF */
    uint8_t   tcp_connecting; /* connect() en curso (SYN enviado, sin respuesta todavia) */
    uint8_t   tcp_err;     /* errno pendiente del connect (ECONNREFUSED/ETIMEDOUT) · lo lee SO_ERROR */
    uint8_t   netlink_dump_pending;
    uint8_t   netlink_dump_type;  /* RTM_GETADDR(22) or RTM_GETLINK(18) · phase-1 reply shape */
    uint32_t  netlink_seq;
    uint32_t  netlink_pid;   /* the request's nlmsg_pid · echoed in the reply (glibc skips a pid mismatch) */
    /* NETLINK_SOCK_DIAG · lo que `ss` pidio: que familia y que estados.  Es
     * otro protocolo que el de rutas (ver handlers_net.c), por eso son campos
     * propios y no se reusan los de arriba. */
    uint8_t   netlink_diag_family;
    uint32_t  netlink_diag_states;

    /* F_SETOWN / F_SETOWN_EX / F_SETSIG · who is notified when this descriptor
     * becomes ready, and with which signal.  sotOs does not deliver SIGIO yet,
     * so nothing reads these at signal time — but fcntl(2) is a GETTER as well
     * as a setter, and a kernel that accepts a value and then reports a
     * different one back is not a stub, it is a lie the caller cannot detect.
     * Storing them makes get/set agree, which is the whole observable contract
     * until async I/O exists.  owner_type is F_OWNER_TID/PID/PGRP (0/1/2). */
    int32_t   owner_pid;     /* signed · a NEGATIVE value names a process group */
    uint8_t   owner_type;    /* F_OWNER_TID=0, F_OWNER_PID=1, F_OWNER_PGRP=2 */
    uint8_t   owner_set;     /* has F_SETOWN_EX ever been used on this fd? */
    int32_t   io_signal;     /* F_SETSIG · 0 means "the default", i.e. SIGIO */
} lucas_fd_t;

/* N3/D3 · lazy file-backed mmap region.  A large .so is mapped by reserving its
 * span WITHOUT frames; pages are backed on first-touch by the VMFault handler,
 * which reads file bytes via the pinned VFS mount+handle (the guest closes the
 * .so fd right after mmap, so we cannot use the fd at fault time). */
/* One lazy region per file-backed mmap that stays live for on-demand faulting —
 * i.e. one per shared library ld-musl maps.  A small static-musl app needs a
 * handful; the SDL2 closure ~7.  But a real GTK3 app drags a 57-lib closure
 * (glib/gobject/cairo/pango/harfbuzz/fontconfig/...) + runtime anon/font mmaps,
 * so 8 overflowed ("region table full · -ENOMEM" → ld-musl "Out of memory"
 * loading libharfbuzz).  256 covers GTK with headroom (and bigger toolkits to
 * come).  Per-sotbox cost: 256 * sizeof(lucas_lazy_region_t) ≈ 18 KiB of BSS. */
#define LUCAS_MAX_LAZY_REGIONS 256
typedef struct lucas_lazy_region {
    bool             in_use;
    uintptr_t        vstart;     /* page-aligned span start */
    uintptr_t        vend;       /* page-aligned span end (exclusive) */
    uint64_t         file_off;   /* file offset mapped at vstart */
    uint64_t         file_len;   /* bytes of real file content (rest = zero) */
    sot_CapRights_t rights;     /* rights to map backed pages with */
    gm_res_t    res;        /* the span reservation (for new_pages) */
    const void      *mount;      /* pinned vfs_mount_t* (survives fd close) */
    void            *handle;     /* pinned backend handle */
    /* QUIEN CREO LA REGION · un `fork` copia esta tabla entera, asi que el hijo
     * queda ALIASANDO los handles del padre.  Sin dueño explicito, «liberar mis
     * regiones» significa en realidad «liberar tambien las del padre», y eso es
     * un uso despues de liberar del otro lado.  Medido: `rpm -qa` pasaba de dar
     * un error honesto a matar la sesion. */
    int              owner_slot;
} lucas_lazy_region_t;

/* ── ABI de la caja ────────────────────────────────────────────────────────
 * El discriminante que el documento compartido (§1.1) pide leer en la RAIZ del
 * despacho.  Una caja daVE entra por el MISMO bucle de faults y sale a la
 * tabla Nt* en vez de a lucas_dispatch.
 *
 * LINUX vale 0 a proposito: un lucas_state_t recien puesto a cero sigue siendo
 * una caja Linux, asi que nada de lo que ya funcionaba cambia de significado
 * por existir este campo. */
#define LUCAS_ABI_LINUX  0
#define LUCAS_ABI_NT     1
/* …y la MISMA caja NT, pero de 32 bits · daVE Hito 7.
 *
 * Es un ABI aparte y no una bandera dentro de NT porque cambia el MODO del
 * procesador, no una convencion: el CS, el DS y el SS son otros, la puerta de
 * syscall es `int 0x2E` en vez de `syscall`, y los argumentos vienen de la
 * pila de cuatro en cuatro.  Todo lo demas —la tabla Nt*, los handles, el
 * espacio de nombres— es EL MISMO, que es la restriccion del goal. */
#define LUCAS_ABI_NT32   2
/* «¿es una caja de daVE?» · UNA pregunta, un solo sitio.
 *
 * Agregar LUCAS_ABI_NT32 como un valor mas convirtio cada `abi == LUCAS_ABI_NT`
 * repartido por el arbol en un «y ademas de 64 bits» que nadie escribio.  Las
 * comparaciones sueltas son el defecto de siempre en su forma mas barata: el
 * mismo hecho preguntado en nueve sitios, y al crecer el enum ocho de ellos
 * dejan de ser ciertos en silencio. */
#define LUCAS_ABI_IS_NT(a)  ((a) == LUCAS_ABI_NT || (a) == LUCAS_ABI_NT32)

/* NT · como arranca un hilo que NO reanuda al que lo creo.
 *
 * `lucas_thread_clone` acepta esto en vez de tener una segunda copia de si
 * misma: el TCB, el buffer de IPC privado, el Configure y la prioridad son
 * IDENTICOS, y lo unico que cambia son los registros iniciales.  Dos
 * funciones se separarian, y la que se separe es la que nadie ejercita. */
typedef struct {
    uint64_t entry;       /* donde empieza */
    uint64_t arg;         /* rcx · el parametro de LPTHREAD_START_ROUTINE */
    /* rdx · EL SEGUNDO ARGUMENTO, que existe porque el hilo NO empieza en la
     * rutina del programa.  NT lo hace entrar por `RtlUserThreadStart(rutina,
     * parametro)`, que llama a la rutina y DESPUES la termina.  Sin ese
     * intermedio, un `return` de la rutina salta a la direccion que haya
     * debajo del tope de la pila —cero— y el fallo aparece cuando el hilo ya
     * hizo su trabajo, o sea en el sitio mas lejano de la causa. */
    uint64_t arg2;
    uint64_t stack_top;   /* el TOPE · se alinea aqui dentro */
    uint64_t gs_base;     /* su TEB · uno por hilo */
    /* BANDERAS DE TCB QUE SE PONEN ANTES DE REANUDAR.
     *
     * `sot_TCBFlag_compat32` (daVE Hito 7) cambia el MODO del procesador, y
     * ponerlo despues de `sot_TCB_Resume` seria una carrera que gana el
     * hilo: correria sus primeras instrucciones decodificadas con el ancho
     * equivocado, y el fallo no pareceria un fallo — pareceria codigo que
     * hace otra cosa.  Por eso viaja con el arranque y no despues. */
    uint32_t tcb_flags;
} lucas_thread_start_t;
/* PROTPRES · ranges whose mapping rights are NOT the default sot_ReadWrite.
 *
 * fork() copies the parent's pages into a fresh child vspace, and it had no way
 * to know what the guest had asked for: src/orch/fork.c reserved every region
 * with sot_ReadWrite unconditionally, so a PROT_NONE page came back readable
 * in the child and a read-only one came back WRITABLE. Any mprotect hardening
 * was bypassable by forking, in two lines from the guest. Measured with
 * src/test/sotOs-protnone: a child that maps its own PROT_NONE page dies
 * (VMFault, exit 139), while a child reading a page fork copied survives.
 *
 * This is an EXCEPTION table, not a VMA tree. Almost every page is ReadWrite,
 * so only the departures are recorded and a lookup that misses means "the
 * default" -- which keeps it small enough to copy wholesale into the child on
 * every fork. A real VMA tree is the right long-term answer (it would also give
 * /proc/self/maps its permissions from truth rather than from a guess); this is
 * the part of it that the fork defect actually needs.
 *
 * 64 entries · a guest that hardens more spans than that gets a loud line
 * rather than a silently unprotected child. */
#define LUCAS_MAX_PROT_RANGES 64
typedef struct lucas_prot_range {
    bool             in_use;
    uintptr_t        vstart;     /* page-aligned span start */
    uintptr_t        vend;       /* page-aligned span end (exclusive) */
    sot_CapRights_t rights;     /* what the guest asked for, as caprights */
} lucas_prot_range_t;

typedef struct lucas_state {
    /* Borrowed from root's environment · NOT freed by lucas. */

    /* Client-specific caps and address space (owned by lucas). */
    sot_cap_t   client_tcb;
    /* SONDEO DEL ENTORNO · lo ultimo que se le leyo al hilo por SOT_OBJ_TCB_PROBES.  Los contadores del kernel son
     * ACUMULATIVOS, asi que esto es lo ya reportado y la diferencia es lo nuevo: muestrear de a saltos no pierde
     * ninguna pregunta, solo demora cuando se entera.  Ver orch_probe_sample en src/orch/fault_loop.c. */
    uint32_t    probe_rdtsc_seen, probe_cpuid_seen;
    uint32_t    probe_tick;        /* faltas de ESTA celda desde el ultimo muestreo · ver orch_probe_sample */
    sot_cap_t   client_vspace;
    sot_cap_t   client_cnode;
    sot_cap_t   fault_ep;
    sot_cap_t   client_ipc_buffer_frame;

    /* P2a · the untyped arena this sotbox allocates from; revoked wholesale at
     * reap.  NULL for sotboxes not yet arena-backed (fork children · slots>=1). */
    struct sotbox_arena *arena;

    /* ── daVE ──────────────────────────────────────────────────────────── */
    int         abi;                /* LUCAS_ABI_LINUX | _NT | _NT32 */
    void       *dave;               /* struct dave_box * · NULL si no es NT */
    /* Andamio declarado del Hito 1a: daVE deja el HANDLE de la consola en rcx
     * al arrancar la caja, porque NtCreateFile sobre \Device\ConDrv es Hito 2.
     * Esta escrito aqui Y en tools/dave-make-hello-pe.py · un andamio que solo
     * esta en un lado es el que nadie quita. */
    uintptr_t   dave_entry_rcx;
    /* Base de GS · en x64 Windows el TEB vive en `gs:0`, no en fs como en
     * Linux.  sotKernel lo expone en sot_UserContext.gs_base, asi que hay que
     * escribir el contexto COMPLETO (20 palabras) y no las 18 de siempre. */
    uintptr_t   dave_gs_base;
    /* …y la de FS · el TEB de 32 bits vive ahi.  Son DOS campos y no uno con
     * un significado segun el ABI: un hilo de 64 bits usa gs y uno de 32 usa
     * fs, y en WoW64 de verdad los dos conviven en el mismo hilo. */
    uintptr_t   dave_fs_base;

    /* Linux process state */
    uintptr_t   entry_point;        /* RIP at start */
    /* N3/D1 · dynamic ELF loading.  When is_dynamic, the binary is a PIE
     * loaded at bin_base and its interpreter (ld-musl) at interp_base; the
     * client RIP is the interpreter's entry, and the auxv carries the binary's
     * program-header / entry addresses so ld-musl can relocate + hand off. */
    bool        is_dynamic;         /* binary has PT_INTERP */
    /* Fin (alineado a pagina) del PT_LOAD mas alto de la imagen ESTATICA.
     *
     * Existe porque fork.c propagaba la imagen con dos ventanas hardcodeadas de
     * 2 MiB (0x400000 y 0x600000): 4 MiB en total.  Un estatico mas grande --
     * CPython lo es -- dejaba al hijo sin su parte de arriba, y el hijo moria en
     * instruction-fetch apenas volvia de la syscall del fork.  Ver
     * docs/known-gaps.md 9n.  0 = desconocido (el fork cae al comportamiento
     * viejo). */
    uintptr_t   image_end;
    uintptr_t   bin_base;           /* load base of the main PIE */
    uintptr_t   interp_base;        /* load base of ld-musl */
    uintptr_t   bin_phdr_vaddr;     /* AT_PHDR: bin_base + e_phoff */
    uint16_t    bin_phnum;          /* AT_PHNUM */
    uint16_t    bin_phent;          /* AT_PHENT */
    uintptr_t   bin_entry_vaddr;    /* AT_ENTRY: bin_base + binary e_entry */
    /* N3/D1 · dynamic-load base addresses (client vspace, 2 MiB-aligned),
     * shared by the loader (lucas_l1.c) and the MSYSCALL text-range check
     * (fault_loop.c).  The whole [BIN_BASE, BRK_BASE) window is legitimate
     * program text+data for a dynamic sotbox (the PIE + ld-musl). */
    #define LUCAS_DYN_BIN_BASE     0x100000000UL   /* 4 GiB · main PIE */
    #define LUCAS_DYN_INTERP_BASE  0x140000000UL   /* 5 GiB · ld-musl */
    #define LUCAS_DYN_BRK_BASE     0x180000000UL   /* 6 GiB · dynamic brk */
    /* N3/D3 · lazy file-backed mmap regions (the .so spans · backed on-fault). */
    lucas_lazy_region_t lazy_regions[LUCAS_MAX_LAZY_REGIONS];
    /* PROTPRES · spans whose rights differ from sot_ReadWrite · consulted by
     * fork so the child inherits the guest's protections instead of RW. */
    lucas_prot_range_t  prot_ranges[LUCAS_MAX_PROT_RANGES];
    unsigned            prot_overflow;   /* spans we could not record (honest) */
    /* Wine-prep · address-space RESERVATIONS (frame-less).  A large PROT_NONE
     * anonymous mmap (the wine-preloader reserves the Windows low ranges: the DOS
     * area + ~1.7 GiB low + a high top-down window, all PROT_NONE, BEFORE the PE
     * loader runs so Win32 images land where they expect) records a LOGICAL span
     * here with NO vspace reservation or frames — committing 1.7 GiB of bookkeeping
     * would explode the arena.  A later MAP_FIXED mmap into the span commits only
     * the touched sub-range; the high-water allocator skips these spans so a
     * non-fixed mmap never lands inside a reserved-but-uncommitted Windows range. */
    /* Ranges the client has explicitly made INACCESSIBLE with mprotect(PROT_NONE).
     *
     * sotKernel maps those pages with sot_NoRights, which stops the CLIENT — but
     * orch reaches a frame through its OWN mapping (sotutils_dup_and_map), so
     * lucas_copy_to_client wrote straight through a PROT_NONE page as if it were
     * writable.  Linux's copy_to_user would return EFAULT.
     *
     * The consequence is not academic.  A guard page is how a program bounds a
     * buffer it hands the kernel, and probing whether the kernel honours one is
     * a standard sandbox-detection trick.  Found by gVisor's
     * GetdentsTest.PartialBuffer, which LIES about its buffer size (claims a
     * page, guards all but 256 bytes): sotOs filled the whole page, reported
     * that length, and the guest's own dirent walk then read into its guard page
     * and faulted forever.
     *
     * Only PROT_NONE is tracked, not every read-only range: this is the case
     * that is both load-bearing and unambiguous, and keeping the scope narrow
     * means no existing write path changes meaning. */
    #define LUCAS_MAX_NOACCESS_REGIONS 16
    struct lucas_noaccess_region {
        bool      in_use;
        uintptr_t vstart;
        uintptr_t vend;
    } noaccess_regions[LUCAS_MAX_NOACCESS_REGIONS];

    /* 16 -> 256 · con una medicion detras.
     *
     * 16 alcanzaba cuando solo los mapeos PROT_NONE GRANDES se registraban:
     * eran un puñado, el caso de wine reservando rangos de Windows.  Desde que
     * toda PROT_NONE es frame-less, cada una consume una entrada — y los tests
     * que hacen Map(..., PROT_NONE, ...) sin desmapear despues las acumulan.
     *
     * Medido en fr39, con el serial preservado:
     *
     *     [mmap] RESERVE · resv table full · -ENOMEM        (16 veces)
     *     MMapTest.ProtectProtWrite · Map(0, kPageSize, 0x0, ...) -> ENOMEM
     *
     * munmap ya suelta las suyas (lucas_resv_release), asi que esto no tapa una
     * fuga: cubre el conjunto de trabajo real de un proceso que mapea muchas
     * regiones PROT_NONE y las conserva.  256 entradas son ~6 KB por sotBox. */
    #define LUCAS_MAX_RESV_REGIONS 256
    /* Una reserva recuerda su rango Y SU ACCESO.
     *
     * Septima instancia de la familia en esta sesion.  Antes guardaba solo
     * [vstart, vend), y el manejador de faults la comprometia inventando el
     * acceso (src/lucas/fault_loop.c:789):
     *
     *     lucas_mmap_commit_reserved(st, mr1, LX_PROT_READ | LX_PROT_WRITE)
     *
     * o sea: cualquier fault dentro de una reserva se respalda con RW, sea
     * cual sea el prot con el que el guest la pidio.  Una reserva PROT_NONE
     * quedaba legible y escribible al primer toque, en silencio.
     *
     * El comentario de ese sitio ya confesaba el trueque — "trades one class
     * of loud failure for a quiet recovery" — pero le faltaba el dato que
     * hacia falta para no equivocarse: CON QUE ACCESO se reservo. */
    struct lucas_resv_region {
        uint64_t prot;        /* el prot del mmap que la creo · 0 = PROT_NONE */
        bool      in_use;
        uintptr_t vstart;   /* page-aligned span start          */
        uintptr_t vend;     /* page-aligned span end (exclusive) */
    } resv_regions[LUCAS_MAX_RESV_REGIONS];
    uintptr_t   stack_top;          /* RSP at start (final value after content setup) */
    uintptr_t   stack_region_top;   /* Top of the allocated stack region (highest vaddr) */
    uintptr_t   brk_base;
    uintptr_t   brk_top;
    /* DOS HECHOS DISTINTOS.
     *
     * `brk_top` es DONDE ESTA EL BREAK del programa — lo que brk(0) contesta y
     * lo que malloc mueve para arriba y para abajo.  `brk_mapped_top` es HASTA
     * DONDE HAY MEMORIA RESERVADA de verdad, y solo sube.
     *
     * Vivian en el mismo campo, y el defecto es que brk SI anotaba los
     * achiques aunque no los ejecutara ("shrink not supported"): malloc libera
     * la cola del heap, brk_top baja, la reserva del vspace sigue donde
     * estaba, y el proximo crecimiento intenta reservar un rango QUE YA ES
     * SUYO.  sotutils contesta "Range not available" y brk devuelve ENOMEM
     * para siempre — un heap que se murio de exito.
     *
     * Se vio en MMapTest.NoExceedLimitData, que pide UN BYTE con el limite en
     * infinito y se lo comieron con ENOMEM.  El test se llama "NoExceedLimit"
     * y el motivo del fallo no tenia nada que ver con el limite. */
    uintptr_t   brk_mapped_top;
    uintptr_t   mmap_high_water;
    uintptr_t mmap32_high_water;   /* MAP_32BIT · ver LUCAS_MMAP32_BASE */
    /* vDSO arc · Task 4 · actual [vvar][vdso] mapping recorded by lucas_map_vdso
     * so /proc/self/maps emits the REAL span.  vvar_base == SOTOS_VDSO_BASE,
     * vdso_base == SOTOS_VDSO_EHDR, vdso_code_pages == ceil(blob/4096).
     * Zero until mapped. */
    /* The image's REAL load span (lowest PT_LOAD vaddr .. highest
     * vaddr+memsz, page-aligned), recorded at load time.  fork() used to copy
     * a hardcoded 0x400000..0x800000 window, which fits busybox and every
     * fixture written before; a 5 MiB static C++ binary has .data/.bss past
     * 0x900000, so its forked child ran with unmapped globals and VMFaulted on
     * the first one it touched.  0 = unknown (caller did not record it). */
    uintptr_t   img_lo;
    uintptr_t   img_hi;
    /* Donde empieza la mitad ESCRIBIBLE de la imagen (el PT_LOAD mas bajo con
     * PF_W: .data/.bss).  fork comparte en solo lectura lo que esta por debajo
     * y copia lo que esta por encima.  Antes partia a 2 MiB del inicio por
     * costumbre de busybox (.data en 0x711fe0): un binario estatico chico, con
     * .bss en 0x4098e0, quedaba ENTERO compartido en RO y el hijo moria con
     * SIGSEGV al escribir su primera variable global (la sonda abi_probe).
     * 0 = no se sabe (se usa el corte historico). */
    uintptr_t   img_rw_lo;

    uintptr_t   vvar_base;
    uintptr_t   vdso_base;
    uint32_t    vdso_code_pages;
    /* Determinism fingerprint · folded on every dispatched syscall and printed
     * at exit_group.  Two digests on purpose:
     *   seq  — syscall NUMBERS only · the control flow the program took
     *   full — numbers + args + returns · the data it saw as well
     * Matching seq with differing full means the divergence is in values (a
     * timestamp, an address) and not in the path, which is the difference
     * between "not reproducible" and "not yet reproducible". */
    /* Fault-injection hit counters · one pair per rule (fault_inject.h).
     * Per PROCESS: "the third open" means the third THIS process made. */
    uint16_t    fault_seen[LUCAS_FAULT_RULES_MAX];
    uint16_t    fault_fired[LUCAS_FAULT_RULES_MAX];
    uint64_t    dtrace_seq;
    uint64_t    dtrace_full;
    uint64_t    dtrace_n;
    lucas_fd_t  fds[LUCAS_MAX_FDS];
    /* Open file descriptions.  At most one per fd (a dup adds a reference, not
     * a description), so the fd count is also the ceiling here. */
    int64_t     ofd_cursor[LUCAS_MAX_FDS];
    /* Identidad GLOBAL de cada descripcion de archivo abierta · ver
     * lucas_ofd_next_id().  El indice de ofd_cursor[] solo distingue
     * descripciones DENTRO de un proceso; un lock OFD tiene que distinguirlas
     * entre procesos, y despues de un fork padre e hijo comparten la misma
     * descripcion — que es justo lo que pasa cuando fork copia este arreglo. */
    uint64_t    ofd_id[LUCAS_MAX_FDS];
    uint16_t    ofd_refs[LUCAS_MAX_FDS];
    /* Indice (1-based) en la tabla GLOBAL de descripciones (src/lucas/ofd.c), donde
     * vive el offset de verdad: fork copia este arreglo y el hijo comparte el
     * MISMO offset que el padre, que es lo que POSIX pide.  ofd_cursor[] arriba
     * solo guarda el valor inicial con que se creo la descripcion. */
    uint16_t    ofd_gidx[LUCAS_MAX_FDS];

    /* Wayland scratch pool · see lucas_wl_scratch_t.  Attached to a descriptor
     * for as long as it is a live wayland connection, so the 872 bytes are paid
     * once per connection instead of once per descriptor. */
    lucas_wl_scratch_t wl_scratch_pool[LUCAS_WL_SCRATCH_SLOTS];
    uint8_t            wl_scratch_used[LUCAS_WL_SCRATCH_SLOTS];

    int         synthetic_pid;
    uint32_t    display_pid;  /* OBSD-ζ · random uint32_t returned by getpid/gettid */
    uint32_t    proc_id;      /* 9w · identidad de proceso · monotonica · la asigna sotbox_alloc_slot */
    uint32_t    testimony_root;  /* proc_id de la caja que arranco este arbol · la heredan los hijos (testimony_tap.h) */
    int         exited;
    int         exit_code;
    /* Un proceso que ESPERA a que este box termine, para salir con su codigo
     * · ver lucas_pool_waiter_release (handlers_proc.c).  pid 0 = nadie. */
    int         pool_waiter_slot;
    int         pool_waiter_pid;

    /* C2 #3 (v2) · per-sotbox stdout/stderr line buffer.  write_serial
     * accumulates the guest's own output here and flushes WHOLE lines with a
     * "│guest:<pid>│ " prefix, so guest output is correctly attributed and can
     * never interleave mid-line with the system "[subsystem]" trace on the
     * shared serial (the v0.39.0 global-flag attempt mis-attributed · reverted
     * in v0.39.1).  Flushed on newline, on overflow, and at exit_group. */
    char        guest_line[256];
    uint16_t    guest_line_len;

    /* L3a-T7: which slot we occupy in the orchestrator's sotbox_table.
     * Stored so the fault loop can recover state from the badge. */
    int         slot_index;

    /* procd PR 6/7 · procd-side slot index assigned by OP_SPAWN / OP_FORK.
     * Distinct from slot_index because procd allocates monotonically
     * (zombies/dead slots never reuse) while orch's sotbox table
     * recycles slot 0 across processes via sotbox_reset_primary.  0
     * means "no procd slot bound yet" (e.g. spawn announce failed at
     * runtime · safe sentinel because procd's slot 0 is the "no parent"
     * reservation).  PR 7 removed the PROCD_TAKEOVER_SPAWN cmake gate ·
     * announce is now unconditional, so the 0-sentinel path is only
     * taken on a true runtime failure. */
    uint32_t    procd_slot;

    /* L3a-T12: set by sotbox_fork() BEFORE the nested child fault loop
     * so the outer fault loop uses sot_Send(saved_reply_cap) instead
     * of sot_Reply() (the nested Recvs clobber the reply slot). */
    int         reply_already_sent;
    sot_cap_t   saved_reply_cap;    /* slot to sot_Send the reply to */

    /* L3b-T2: blocking wait4 state machine. */
    volatile sotbox_state_t state;          /* RUNNING by default */
    sot_cap_t               waiting_reply_cap;    /* 0 when not waiting (shared by wait4 + pipe) */
    /* The THREAD parked on waiting_reply_cap.  Paired with it, because the
     * pair is what a wake needs and keeping them apart is how a worker's
     * return value ends up in the main thread's registers.  0 falls back to
     * client_tcb, which is correct in a single-threaded box and was the only
     * thing fourteen of the sixteen waking paths ever used. */
    sot_cap_t               waiting_parked_tcb;
    int                     waiting_for_pid;      /* -1 = any; >0 = specific */
    /* Monotonic milliseconds at which a WAITING_FOR_TIMER box becomes runnable. */
    uint64_t                timer_deadline_ms;
    /* The timer park's OWN reusable reply cslot.  It borrowed
     * console_reply_cslot at first, which was wrong in a way that only a
     * multi-threaded box shows: that slot belongs to the three console parks,
     * the park sequence CNode_Deletes it before SaveCaller, and so a sleep
     * issued while another thread sat blocked on read(fd0) destroyed the
     * console waiter's saved reply cap -- that thread could then never be
     * woken, and the cap was gone rather than leaked. One slot per waiting
     * PRIMITIVE, not one per sotbox. */
    sot_cap_t               timer_reply_cslot;
    /* The TCB that called nanosleep.  NOT client_tcb: a multi-threaded box parks
     * DIFFERENT threads on DIFFERENT primitives at once, and resuming
     * client_tcb would write the sleeper's return value and stepped rip into
     * whichever thread happens to be the main one -- corrupting that thread and
     * leaving the sleeper parked forever.  Python's time.sleep() reaches here
     * through clock_nanosleep, so a threaded script is enough to hit it.  The
     * futex path learned this first (see cur_fault_tcb below and the dpkg-deb
     * note further down); this mirrors it. */
    sot_cap_t               timer_parked_tcb;
    uint64_t                waiting_status_vaddr; /* client vaddr for wstatus, or 0 */

    /* L3b-T4: pipe-blocking fields. */
    struct lucas_pipe      *waiting_pipe;       /* pipe being awaited */
    uintptr_t               waiting_pipe_buf;   /* client vaddr of the I/O buffer */
    size_t                  waiting_pipe_count; /* requested byte count */
    /* Install-arc · DEDICATED pipe-waiter tracking, independent of the shared
     * `state` + `waiting_reply_cap` (which wait4 AND futex also use).  A
     * MULTI-THREADED process (e.g. dpkg-deb's liblzma decompressor: a main I/O
     * thread + a worker thread) parks DIFFERENT threads on DIFFERENT primitives
     * at once: the main thread blocks on a pipe write while the worker blocks on
     * a futex.  Both threads belong to ONE lucas_state_t (slot), so the worker's
     * futex park overwrote `state` (WAITING_FOR_PIPE_WRITE → WAITING_FOR_FUTEX)
     * and a futex wake zeroed `waiting_reply_cap` — so lucas_pipe_wake_writers
     * could no longer match the parked writer and tar deadlocked.  These fields
     * are touched ONLY by pipe.c, so a sibling thread's futex/wait4 can't lose
     * the pipe wait.  pipe_wait_kind: 0=none, 1=read, 2=write. */
    sot_cap_t               pipe_reply_cap;    /* SaveCaller cap for the pipe-parked thread */
    sot_cap_t               pipe_parked_tcb;   /* the thread parked on pipe_reply_cap */
    uint8_t                 pipe_wait_kind;     /* 0 none · 1 read · 2 write */

    /* TEOREMA 1e-1f · la generalizacion de los dos campos de arriba.
     *
     * El arreglo de pipe fue correcto y quedo a medias: le dio campos propios
     * a UN primitivo de cinco.  Consola, poll/select/epoll, accept/recv/unix y
     * wait4 siguieron compartiendo `state` + `waiting_reply_cap`, con el mismo
     * modo de falla que tumbo a tar.  formal/tla/CSpaceLifecycle.tla lo
     * encontro con dos contraejemplos de cuatro estados:
     *
     *   Clone -> ConsolePark -> FutexWait
     *     El hilo 2 pisa `state` (handlers_python.c:147, sin condicion) y
     *     lucas_console_resume_parked, guardado por
     *     state != WAITING_FOR_CONSOLE, no despierta mas al lector de stdin.
     *
     *   Clone -> IomuxPark -> ConsolePark
     *     El park de consola pisa `waiting_reply_cap` sin liberar el cslot que
     *     el park de poll() habia puesto ahi.  Queda huerfano: fuga hacia
     *     `cspace exhausted` mas un hilo que nadie despierta.
     *
     * Un park es un hecho POR HILO.  Esta tabla lo guarda como tal: quien
     * parkeo, en que, y con que cap se lo despierta.  `state` y
     * `waiting_reply_cap` siguen existiendo (los lee medio arbol) pero dejan
     * de ser la fuente de verdad de los caminos que migraron.
     *
     * owns_cslot distingue las dos disciplinas de propiedad que el campo
     * compartido mezclaba: 1 = cslot pedido a vka, hay que liberarlo · 0 =
     * slot permanente reusado para siempre (console_reply_cslot), liberarlo
     * seria un error. */
    struct {
        sot_cap_t tcb;          /* el HILO que parkeo · 0 = entrada libre */
        sot_cap_t reply_cap;    /* su reply cap guardada con SaveCaller */
        uint8_t   kind;         /* LUCAS_PARK_* · 0 = libre */
        uint8_t   owns_cslot;   /* 1 = liberar al despertar · 0 = permanente */
        /* poll/ppoll/epoll_wait/(p)select con timeout FINITO · plazo en ms del
         * reloj monotonico; 0 = sin plazo.  iomux_park_timeout_scan (iomux.c)
         * despierta con 0 ("no hay nada listo") al vencer.  Antes un timeout de
         * 100 ms sin evento parkeaba para siempre. */
        uint64_t  deadline_ms;
    } parks[LUCAS_PARKS_MAX];

    /* BG2 · recvfrom-blocking fields (valid when state == WAITING_FOR_RECV).
     * Stash the caller's recvfrom args so the wake-up path can copy out the
     * payload + src sockaddr_in into the parked sotbox's vspace, then Send
     * to the saved reply cap.  All vaddrs are 0 when unused. */
    int                     waiting_recv_fd;          /* socket fd */
    uintptr_t               waiting_recv_buf_vaddr;   /* user buf · 0 = ignore */
    size_t                  waiting_recv_buf_size;    /* user buf capacity */
    int                     waiting_connect_fd;       /* fd del connect() estacionado (LUCAS_PARK_CONNECT) */
    int                     waiting_usend_fd;         /* fd del send() estacionado (LUCAS_PARK_USEND) */
    uintptr_t               waiting_usend_buf;
    uint64_t                waiting_usend_len;
    uint8_t                 waiting_recv_tcp;         /* el park de RECV es un read() de TCP real (lucas_tcp_recv) */
    uintptr_t               waiting_recv_addr_vaddr;  /* user sockaddr · 0 = ignore */
    uintptr_t               waiting_recv_addrlen_vaddr;

    /* sottrace v1 · accept-blocking fields (valid when state == WAITING_FOR_ACCEPT).
     * Stash the caller's accept args so the wake-up path can dequeue the
     * completed conn, alloc a fresh fd, copy out the peer sockaddr_in, then
     * Send to the saved reply cap (reuses waiting_reply_cap). */
    int                     waiting_accept_fd;            /* listening socket fd */
    uintptr_t               waiting_accept_addr_vaddr;    /* user sockaddr · 0 = ignore */
    uintptr_t               waiting_accept_addrlen_vaddr;

    /* WINE-M1 · Phase 4 · AF_UNIX blocking-read park (state==WAITING_FOR_UNIX).
     * Stash the channel + caller's read args so lucas_unix_wake_reader can drain
     * the ring into the parked sotbox's buffer and Send to waiting_reply_cap. */
    int                     waiting_unix_chan1;        /* 1-based g_unix_channels idx; 0=none */
    uint8_t                 waiting_unix_server_end;   /* which end is reading */
    uintptr_t               waiting_unix_buf_vaddr;    /* user dst buffer */
    size_t                  waiting_unix_count;        /* requested byte count */
    /* WINE-M1 · recvmsg park · so the wake can also deliver SCM_RIGHTS fds into
     * the client msghdr (0 = a plain read() park, no control message). */
    uintptr_t               waiting_unix_msg_vaddr;    /* client struct msghdr * */
    uintptr_t               waiting_unix_msgctl;       /* msghdr.msg_control vaddr */
    size_t                  waiting_unix_msgctllen;    /* msghdr.msg_controllen */

    /* interactive console · read(fd0) park/resume (valid when state ==
     * WAITING_FOR_CONSOLE).  Mirrors the recv stash: the client dst vaddr for
     * the one byte the UART RX wake delivers. */
    uint64_t                console_buf_vaddr;   /* valid when state==WAITING_FOR_CONSOLE: client dst for the byte */
    uint8_t                 console_interactive; /* 1 = stdout flushes per-write (no line buffer); set by bbsh spawn */
    uint8_t                 no_onlcr;            /* 1 = emit raw '\n' (NO ONLCR): a non-PTY exec
                                                  * session (`ssh host cmd`) is a pipe not a tty —
                                                  * a real sshd returns LF, so CRLF here is a tell */
    /* SSH canary shell (Phase B) · console byte source selector.  SERIAL = the
     * UART (the bbsh / operator path); SSH_RING = the SHELL_IN/SHELL_OUT
     * bytepipes (decrypted SSH stream · set by orch_ssh_shell_run). */
    uint8_t                 console_src;         /* LUCAS_CONSOLE_SRC_{SERIAL,SSH_RING} */
    /* Which SSH shell ring PAIR this box's stdio rides · see
     * BYTEPIPE_SHELL_SLOTS in include/sotnet/bytepipe.h.  0 for everything that
     * is not an SSH honey session, and also the only slot that existed before
     * concurrent sessions, so the default is the old behaviour. */
    uint8_t                 ssh_ring_slot;
    /* The SHELL_IN read cursor is NOT here: it is one per SSH session (ring slot), shared by
     * every process of the session -- see lucas_shell_in_rd_slot().  A per-process cursor made
     * a child that consumed input (the pivot shell) leave the parent's cursor behind, so the
     * parent re-read and re-executed it. */
    /* TUI · per-sotbox terminal state for the ring-backed stdio (console_src==SSH_RING).
     * tty_init=0 → lazily seeded to the cooked default on first tty ioctl. */
    struct lx_termios       cur_termios;
    struct lx_winsize       ws;
    uint8_t                 tty_init;
    sot_cap_t               console_reply_cslot; /* 0 = unallocated · ONE reusable reply cslot for console read-park.
                                                  * The arena vka's cspace_free is a NO-OP (reclaimed wholesale by
                                                  * revoke), so a fresh cslot per read-park would exhaust the 768-slot
                                                  * arena on an interactive shell (one read per keystroke). Allocate
                                                  * once, SaveCaller into it each park, reuse forever. */

    /* interactive console · poll(stdin,-1) blocking park (Task 5).  Both the
     * read-park and the poll-park share console_reply_cslot + the
     * SOTBOX_STATE_WAITING_FOR_CONSOLE state and the same idle-pump UART wake;
     * console_wait_kind discriminates what the resume delivers (1 byte vs poll
     * revents+ready-count). */
    uint8_t                 console_wait_kind;       /* LUCAS_CONSOLE_WAIT_{READ,POLL,SELECT} */
    uint64_t                console_poll_fds_vaddr;  /* poll-park: client pollfds array vaddr · select-park: rfds */
    uint32_t                console_poll_nfds;       /* poll/select-park: nfds */
    uint64_t                console_sel_wfds_vaddr;  /* select-park: client wfds set vaddr (0 if none) */
    uint64_t                console_sel_efds_vaddr;  /* select-park: client efds set vaddr (0 if none) */
    /* ANSI DSR responder · busybox ash lineedit writes ESC[6n (cursor-position
     * request) then READS the reply; without one it eats the next typed command
     * as the (malformed) reply. dsr_scan matches ESC[6n in the output stream;
     * dsr_emit counts the bytes of "\x1b[1;1R" left to inject into read(fd0). */
    uint8_t                 dsr_scan;
    uint8_t                 dsr_emit;

    /* Fidelity · per-sotbox current working directory (canary-shell `cd`/`ls`).
     * Empty string == "/" (the default · avoids touching every spawn path).
     * chdir/fchdir set it; relative + "."/".." client paths resolve against it
     * (lucas_resolve_path); inherited by fork via *child=*parent; execve keeps
     * it. Stays "/" for non-shell sotboxes so existing absolute-path callers are
     * unaffected. */
    char                    cwd[LUCAS_PATH_MAX];

    /* L6: Tier (0 = pass-through, 1 = silenced mode).  Set at spawn time from
     * orch_spawn_msg_t.initial_tier; never visible to the Linux client. */
    int                    tier;     /* legacy · still read by call sites */
    /* SP1 · operator-trusted sotbox (the in-OS C compiler).  When set,
     * lucas_set_tier refuses promotion: the monitor still scores + logs
     * this sotbox (observability) but it stays pinned at Tier 0.  Set at
     * spawn from orch_spawn_msg_t.trusted; never visible to the client. */
    bool        trusted;
    /* The CPU a program in this box sees.  0: the machine as it is -- under KVM, a KVM guest (CPUID says hypervisor and "KVMKVMKVM",
     * RDTSC is the real clock): what the Linux personas claim to be (cpuinfo "hypervisor", dmesg "Hypervisor detected: KVM", a virtio
     * disk).  1: a machine with no hypervisor (CPUID hides it, RDTSC/CPUID show a virtual clock that does not pay for the emulation):
     * what the daVE boxes present.  One flag per box, applied to every thread of it (gm_thread_create, gt_set_space): the surfaces of a
     * persona must tell ONE story, and CPUID is one of them.  Inherited by fork; the first step of the per-box CPU profile. */
    uint8_t     hide_vm;
    /* apt arc · euid-elevation for a `sudo …` subtree in an untrusted Tier-2
     * honey session.  The honey shell is a compromised NON-root user (uid 1000,
     * sudo group); `sudo apt install` must run dpkg as root (geteuid()==0 or dpkg
     * refuses "requires superuser privilege").  Set on the sudo'd apt pool, copied
     * to its forked dpkg via fork's `*child=*parent`.  Affects ONLY the reported
     * uid/gid — containment stays VFS-session-based (uid-independent), so the
     * Tier-2 overlay still contains every write. */
    uint8_t     euid_root;
    /* Package-manager box (apk/apt pool) · its install legitimately does mass file
     * ops (extract → many creates/renames) that would trip the Forman-Ricci
     * RANSOMWARE/LATERAL curvature heuristics.  Set by orch_spawn_apk/apt_pool so
     * sotfs_curvature_exempt() skips the false alert for this box. */
    uint8_t     pkg_install;
    const lucas_functor_t *functor;  /* sotFS- · new · Phase 2 reads this */
    int         silenced_write_count;  /* writes contained or swallowed in Tier 1 */
    int         canary_read_count;      /* this process's reads; zero at fork/vfork */
    int         doom_frame;            /* Doom · presented-frame counter (/dev/fb0) */

    /* Phase C · per-session COW-lite overlay key.  Set to the SSH conn_id on the
     * SSH-shell sotbox at spawn; 0 means no overlay (Tier-0 / non-SSH).  Copied
     * verbatim to fork children (sotbox_fork does `*child = *parent`), so the
     * vim child inherits the session and its `:w` edits read back within the
     * session while the base canary file stays pristine. */
    uint32_t    cow_session;
    /* La vista de archivos de una caja SIN sesion que cayo de Tier 0, o la de su arbol
     * (lucas/file_view.h); 0 = ve y escribe la verdad.  fork la hereda con el resto. */
    uint32_t    cow_group;
    /* lateral pivot · set when `ssh <neighbour>` swapped this session's persona
     * for a decoy host, so exiting the remote shell comes back to the first one.
     * Profile+tier only: the full persona is re-looked-up, which keeps this
     * header free of the persona struct. */
    uint8_t     pivot_restore_valid;
    uint8_t     pivot_prev_profile;
    uint8_t     pivot_prev_tier;
    /* The pid that performed the pivot.  Without this, a forked CHILD inherits
     * pivot_restore_valid and its exit restores the persona — busybox forks one
     * child per command, so the very first command undid the pivot before the
     * attacker could see anything, five times over. */
    uint32_t    pivot_owner_pid;
    /* ITIMER_REAL / alarm(2) · expiry in lucas_now_realtime() nanoseconds, 0 = disarmed.
     * Per PROCESS: `fork` copies the whole struct (`*child = *parent`) and MUST reset
     * these, or a child fires an alarm its parent armed. */
    int64_t     alarm_deadline_ns;
    int64_t     alarm_interval_ns;   /* 0 = one-shot */
    /* Timers POSIX (timer_create) · src/lucas/timers.c.  Por PROCESO: fork los
     * borra (como Linux) y execve tambien.  Un timerfd NO vive aca: es un
     * descriptor, y la descripcion se comparte por fork y por dup, asi que su
     * objeto esta en la tabla global de timers.c y el cursor del fd lo nombra. */
    lucas_ptimer_t ptimers[LUCAS_PTIMERS_MAX];
    /* setitimer(ITIMER_VIRTUAL=0 / ITIMER_PROF=1) · plazos en ns de CPU de la caja
     * (ver cpu_ns); vencen SIGVTALRM / SIGPROF.  No se heredan por fork. */
    int64_t     itimer_cpu_deadline_ns[2];
    int64_t     itimer_cpu_interval_ns[2];
    /* CPU consumida por la caja (src/lucas/jobctl.c), en dos cuentas como las de Linux:
     *   USUARIO · la lleva el KERNEL por hilo (sched_switch cierra los ciclos de cada
     *             hilo al sacarlo de la CPU; SOT_OBJ_TCB_CPUTIME los lee).  Es exacta:
     *             no cuenta a orch ni a otra caja que corriera mientras.  Un hilo que
     *             sale se lleva su cuenta, asi que se suma aca antes de retirarlo.
     *   SISTEMA · lo que orch tarda en servir SUS faltas (de lucas_fault_begin a
     *             lucas_fault_end); cpu_sys_since_ns != 0 mientras se sirve una.
     * times(), getrusage(), clock_gettime(PROCESS/THREAD_CPUTIME_ID), /proc/pid/stat,
     * los timers sobre relojes de CPU e ITIMER_VIRTUAL (usuario) / ITIMER_PROF (ambas)
     * salen de estas dos.  Lo que un hijo consumio se suma al padre al cosecharlo. */
    int64_t     cpu_dead_user_ns;       /* usuario de los hilos que ya salieron */
    int64_t     cpu_sys_ns;             /* sistema del proceso entero */
    int64_t     cpu_sys_main_ns;        /* ...la parte del hilo principal (los demas la llevan en thread_list[].cpu_sys_ns) */
    int64_t     cpu_sys_since_ns;
    int64_t     cpu_children_ns;        /* getrusage(RUSAGE_CHILDREN) · usuario de los hijos cosechados */
    int64_t     cpu_children_sys_ns;    /* ...y su sistema */
    /* Un plazo que SIGSTOP interrumpio y que la syscall reejecutada al continuar tiene
     * que RETOMAR, no recomenzar: nanosleep (kind 1) y poll/select con timeout (su
     * LUCAS_PARK_*).  Lo guarda cancel_all_waits (jobctl.c) con el hilo y el rip de la
     * syscall; lo consume la syscall al volver a parkear si hilo y rip coinciden, y una
     * entrada cuyo hilo hizo otra cosa se tira.  Linux lo hace con restart_block. */
    struct { sot_cap_t tcb; uint64_t rip; uint64_t deadline_ms; uint8_t kind; } stop_restart[LUCAS_PARKS_MAX];
    /* rip de la syscall que se esta despachando (sobre la instruccion `syscall`), al
     * lado de cur_fault_tcb; lo compara stop_restart. */
    uint64_t    cur_fault_rip;
    /* Control de trabajos (jobctl.c).  stopped_sig: la señal que paro la caja (0 =
     * corre).  *_unreported: un wait4(WUNTRACED/WCONTINUED) todavia no informo la
     * parada / la continuacion.  waiting_options: las opciones del wait4 parkeado. */
    uint8_t     stopped_sig;
    /* Decision 4 del ADR 0013 (lucas/tier_hold.h).  tier_held: detenida hasta que procd registre su paso a
     * tier_wanted; tier_frozen: sus hilos ya estan suspendidos por eso.  tier_unrecorded: nacio en Tier 1 o 2 y
     * todavia no se comprobo que procd lo sepa.  tier_slot: su ranura en procd SOLO para el registro, si no tiene
     * procd_slot.  tier_leaked: faltas que llegaron estando detenida (tiene que ser 0). */
    bool        tier_held;
    bool        tier_frozen;
    bool        tier_unrecorded;
    int         tier_wanted;
    uint32_t    tier_slot;
    uint32_t    tier_tries;
    uint32_t    tier_leaked;
    uint8_t     stop_unreported;
    uint8_t     cont_unreported;
    int32_t     waiting_options;
    /* wait4(…, rusage) · a donde escribir el struct rusage del hijo cosechado (0 = NULL).
     * last_child_*: la CPU del ULTIMO hijo que paso al padre (lucas_cpu_child_reaped); es
     * lo que `time` de busybox muestra como user/sys (antes leia basura: horas). */
    uint64_t    waiting_rusage_vaddr;
    int64_t     last_child_user_ns;
    int64_t     last_child_sys_ns;
    /* rt_sigsuspend/pause · la mascara que el handler tiene que dejar puesta al
     * retornar: Linux la guarda aparte (saved_sigmask) y sigreturn la restaura.
     * Un park por caja: una segunda sigsuspend concurrente en otro hilo pisa esto. */
    uint64_t    suspend_saved_mask;
    uint8_t     suspend_restore;
    /* nanosleep · donde escribir el resto si una señal lo interrumpe (0 = NULL) */
    uint64_t    timer_rem_vaddr;
    /* waitid · el siginfo_t de salida (0 = es un wait4 clasico).  waitid lo fija
     * alrededor de su llamada a lucas_sys_wait4; el park lo copia a waiting_*. */
    uint64_t    waitid_infop_vaddr;
    uint64_t    waiting_infop_vaddr;
    uint8_t     waiting_waitid;
    /* read() bloqueante sobre timerfd/signalfd/inotify/eventfd · a donde copiar al despertar.
     * fdevent_wait_seq: numero de orden del park (global, creciente): cuando dos cajas
     * esperan el MISMO objeto, lo sirve la que parkeo primero, como la cola FIFO de Linux. */
    uint64_t    fdevent_wait_buf_vaddr;
    uint64_t    fdevent_wait_count;
    int32_t     fdevent_wait_fd;
    sot_cap_t   fdevent_wait_tcb;
    uint64_t    fdevent_wait_seq;
    /* (inotify_init1 · las instancias son GLOBALES en inotify.c, como los timerfd: el
     *  cursor compartido del fd las nombra y fork/dup/pidfd_getfd las comparten) */
    /* getpriority/setpriority y personality (handlers_misc.c) · por PROCESO y heredados por fork, como en Linux (fork copia el
     * struct y estos SI se heredan, a diferencia de la alarma) */
    int8_t      nice;                /* -20..19 */
    uint32_t    personality;         /* PER_LINUX = 0 + banderas (ADDR_NO_RANDOMIZE de `setarch -R`) */

    /* TIER1-REVOKE-GATES · operator-visible counter incremented every
     * time the Tier-1 gates actively deny an escape attempt: a write on
     * a writes_denied fd, an open(O_WRONLY|O_RDWR|O_CREAT|O_TRUNC), a
     * new socket() / connect(), or a sendto() drop.  Separate from
     * silenced_write_count which counts silent-success writes. */
    uint32_t    cap_revoke_count;

    /* A3 · anomaly write-rate rule counters. */
    uint32_t    write_count;         /* total successful writes on this sotbox */
    uint32_t    anomaly_triggers;   /* count of rules that fired on this sotbox */

    /* CURVATURE-AUTOPROMOTE · per-sotbox curvature-alert counter.  Incremented
     * by the strong override of sotfs_graph_curvature_anomaly_notify() in
     * backends_sotfs.c each time a Forman-Ricci rule (RANSOMWARE / LATERAL)
     * fires attributed to this sotbox's synthetic_pid. */
    uint32_t    curvature_alerts;

    /* obsd-: pledge template bitmask + violation counter. */
    uint64_t    pledge;              /* PLEDGE_ALL = unrestricted (default) */

    /* Linux capability sets (capget/capset · syscalls 125/126).
     * Lazily initialised from the persona at first use: a uid-0 guest starts
     * with the full permitted+effective set, an unprivileged one with none —
     * which is what Linux reports and what gVisor's capability helpers read
     * before deciding whether a test applies.  Stored per sotbox so capset()
     * is observable by a later capget(), as the ABI requires. */
    /* RLIMIT_NOFILE soft limit this process set on ITSELF (0 = never set).
     * prlimit64 reports a plausible Alpine-sized number by default — a
     * deliberate deception choice, left alone — but a program that LOWERS its
     * own limit has that honoured, because ignoring a self-imposed bound is
     * both wrong and the opposite of what a containment host should do. */
    uint32_t    rlim_nofile_cur;
    /* RLIMIT_DATA · cuanto puede crecer el heap (brk).  0 = sin limite.
     * Guardado y APLICADO: un limite que el proceso se pone a si mismo y el
     * kernel ignora es peor que no tener setrlimit. */
    uint64_t    rlim_data_cur;
    uint8_t     rlim_data_set;   /* 1 = el proceso lo fijo alguna vez */
    /* RLIMIT_FSIZE · tamaño maximo de archivo que este proceso puede crear.
     * Igual que RLIMIT_DATA: el bit dice si hay limite, el valor es el valor —
     * un limite de CERO es un limite. */
    uint64_t    rlim_fsize_cur;
    uint8_t     rlim_fsize_set;

    bool        caps_init;
    uint64_t    cap_effective;
    uint64_t    cap_permitted;
    uint64_t    cap_inheritable;
    uint32_t    pledge_violations;   /* counter for sotinfo / diagnostics */
    /* Census · the OR of every pledge category this process has actually
     * exercised, accumulated whether or not a mask is armed.  Arming needs
     * measurement, not guesswork: this is what proves a candidate mask would
     * not have tripped on ordinary session traffic. Zero at fork/vfork,
     * retained across exec, reported at exit; not a process-tree aggregate. */
    uint64_t    pledge_observed;

    /* UNVEIL-CORE · OpenBSD-style per-path access table.  Default-permit
     * until first lucas_sys_unveil() call flips initialized=1. */
    lucas_unveil_state_t unveil;

    /* VFS · L2 mount table (populated by vfs_install_defaults). */
#define LUCAS_MAX_MOUNTS 16   /* install-arc · +/var (+/usr union, /etc) · +3 rutas de
                               * CA: cada distro instala el bundle en otro sitio y sin
                               * la suya no hay HTTPS (ver backends_cacert.c). */
    vfs_mount_t mount_table[LUCAS_MAX_MOUNTS];

    /* === LUCAS-surface batch · pre-scaffolded sentinels ===
     * Each U-numbered worker inserts its struct fields under its named sentinel.
     * Do NOT insert outside your anomaly.  Do NOT reorder existing fields.
     * Anomalys stay after merge as ownership markers for future readers. */

    /* === U1 · signals · owned by signals-real worker === */
    uint64_t signal_handlers[64];  /* handler ptr per signal · 0 = SIG_DFL */
    uint64_t signal_flags[64];     /* sa_flags per signal · SA_RESTORER etc */
    uint64_t signal_restorers[64]; /* sa_restorer ptr per signal (trampoline) */
    uint64_t signal_sa_mask[64];   /* sa_mask per signal · applied during delivery */
    /* Mascara del HILO PRINCIPAL.  Los hilos creados con clone tienen la
     * suya en thread_list[].signal_mask · ver el comentario de esa tabla.
     * Usar lucas_thread_sigmask(st) en vez de este campo directamente: el
     * helper devuelve la del hilo que esta faultando. */
    /* "Ya desperte al padre que estaba en wait4" · NO es lo mismo que
     * "esta caja esta muerta".
     *
     * El camino de reap de orch (src/orch/fault_loop.c) se salteaba el
     * wakeup con `if (!st->exited)`, leyendo `exited` como "exit_group ya
     * corrio y ya desperto al waiter".  Pero `exited` tambien lo pone el
     * camino que MATA a la caja por exceso de VM-faults
     * (src/lucas/fault_loop.c:1095, exit_code 139), donde exit_group nunca
     * corrio y nadie desperto a nadie.  Resultado: un hijo que muere por
     * SIGSEGV deja al padre colgado en wait4 para siempre.
     *
     * Medido, con el instrumento puesto en vez de deducirlo:
     *   [lucas] wait4 PARKED · pid=1 waiting_for=2      (linea 986)
     *   [orch] sotBox pid=2 exited code=139 · reaping   (linea 1190)
     *   [wake?] reap forzado pid=2 exited=1 · NO llama al wakeup
     *
     * Es el muro de MMapTest.MprotectProtNone, que es un death test: forkea,
     * el hijo escribe en una pagina PROT_NONE y tiene que morir con SIGSEGV.
     * sotOs lo mata bien — code=139 es correcto — y despues nadie avisa.
     *
     * Un campo con dos significados otra vez.  El flag dice ahora UNA cosa y
     * lo pone SOLO quien realmente desperto al padre. */
    /* "Murio POR LA SEÑAL N" · 0 = salio normalmente.
     *
     * Sexta instancia de la familia en esta sesion: `exit_code` conflacionaba
     * dos cosas — el estado que devolvio exit(2) y "lo mato la señal N",
     * codificado con el convenio 128+N — y wstatus se armaba SIEMPRE como
     *
     *     wstatus = (exit_code & 0xff) << 8;      // WIFEXITED
     *
     * asi que un hijo matado por SIGSEGV se le reportaba al padre como que
     * salio normalmente con estado 139.  gtest pregunta
     * WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV, que da falso, y por
     * eso TODO death test fallaba — sin importar si la señal era la correcta.
     *
     * No se infiere del 128+N: un programa puede hacer exit(139) y eso NO es
     * una muerte por señal.  Inferirlo seria reintroducir la conflacion desde
     * el otro lado. */
    /* Que proteccion tiene cada rango · ver include/lucas/vma_table.h.
     *
     * Existe porque fork() copiaba cada region al hijo con sot_ReadWrite
     * INCONDICIONAL (src/orch/fork.c:102 y :176), sin mirar el prot del padre:
     * despues de un fork toda la proteccion de memoria del proceso
     * desaparecia — W^X, paginas de guarda y mapeos de solo lectura volvian a
     * ser RW en el hijo, en silencio.
     *
     * Lo encontro MMapTest.ReadOnlyDeath, que es un death test: el padre tenia
     * el mapeo bien (medido por cuatro caminos distintos) y la escritura la
     * hacia el HIJO. */
    vma_table_t vmas;

    /* RLIMIT_AS · 0 = sin limite.
     *
     * prlimit64 descartaba new_lim por completo ((void)new_lim), asi que
     * setrlimit no hacia nada.  MMapTest.ExceedLimitAS pone un limite y espera
     * que el mmap siguiente falle; pasaba por accidente, porque el camino
     * eager fallaba por el tope del arena — el resultado correcto por la razon
     * equivocada.  Al volverse PROT_NONE una reserva sin frames esa razon dejo
     * de aplicar y el hueco quedo a la vista. */
    uint64_t rlim_as_cur;

    uint8_t  exit_signal;

    uint8_t  waiter_woken;

    uint64_t signal_mask;          /* current sigprocmask · bits 0-63 = sig 1-64 */
    uint8_t  pending_signals[8];   /* small queue · signal numbers */
    int      n_pending;            /* count of valid entries in pending_signals */

    /* siginfo_t que acompaña a cada señal pendiente · MISMO indice que
     * pending_signals[].
     *
     * Antes no existia: signals.c entregaba el handler con rsi = 0 y el
     * comentario "arg 2 · siginfo (NULL · SA_SIGINFO TBD)".  Un handler
     * instalado con SA_SIGINFO dereferencia ese puntero, asi que cualquier
     * programa que use SA_SIGINFO — y son casi todos los que les importa de
     * donde vino la señal — recibia NULL donde Linux le da una estructura.
     * Es detectable en una linea y por eso cuenta como huella de sandbox,
     * ademas de romper los 14 casos de FcntlSignalTest.
     *
     * `present = 0` significa "el contenido del siginfo es indefinido", que
     * es exactamente lo que Linux garantiza para un SIGIO sin F_SETSIG
     * explicito (y lo que el test SetSigUnregisterStillGetsSigio dice con
     * todas las letras).  En ese caso se entrega un siginfo en cero con
     * si_signo puesto, no un NULL. */
    struct {
        int32_t  code;      /* si_code  · POLL_IN / SI_USER / ... */
        int32_t  fd;        /* si_fd    · solo para POLL_*        */
        int64_t  band;      /* si_band  · solo para POLL_*        */
        /* si_addr · la direccion que fallo, solo para SIGSEGV/SIGBUS/SIGILL/
         * SIGFPE.  Campo PROPIO y no reusando si_band aunque en el siginfo_t
         * real compartan offset (son una union): si_band responde "que evento
         * de I/O" y si_addr "que direccion", y meterlos en el mismo campo es
         * exactamente el defecto que se viene arreglando caso por caso.  El
         * offset compartido lo resuelve siginfo_build, que es quien serializa. */
        uint64_t addr;
        /* kill/sigqueue/SIGCHLD/SI_TIMER (signals.c siginfo_build):
         *   si_pid@16 si_uid@20            · SI_USER, SI_QUEUE, SI_TKILL
         *   si_pid@16 si_uid@20 si_status@24 · SIGCHLD (CLD_EXITED/CLD_KILLED)
         *   si_tid@16 si_overrun@20 si_value@24 · SI_TIMER (pid = tid)
         *   si_value@24                     · SI_QUEUE */
        int32_t  pid;
        int32_t  uid;
        int32_t  status;
        int32_t  overrun;
        uint64_t value;
        uint8_t  present;   /* 0 = sin payload · siginfo indefinido */
    } pending_info[8];
    uint64_t sigaltstack_sp;       /* alt stack pointer (0 if not set) */
    size_t   sigaltstack_size;
    int      in_signal_handler;    /* nonzero while running a handler · prevents re-entry storms */

    /* === U2 · threading · owned by futex+clone worker ===
     *
     * 8 -> 16 · GTK/GLib's thread pool spawns 9 threads (at 8, the 9th create
     * EAGAIN'd and the SP-match stale-slot path produced a garbage-register
     * child thread → #GP).
     *
     * 16 -> 64 · a test that holds 40 threads live at once
     * (FcntlTest.SetFlSetOwnSetSigDoNotRace: 10 iterations x 4 workers, kept in
     * a std::list until scope end) hit the 16 ceiling and abort()ed.  Nothing
     * about 16 was principled — it was the last number a workload needed.  Each
     * slot costs one page of IPC buffer and ~32 bytes of table, so 64 is 256 KiB
     * of address space per sotbox and ~2 KiB of state; the real bound on
     * concurrent threads remains the arena, which is measured and enforced.
     *
     * PR 13 promoted thread_list[] from a bare cap array to a struct array
     * so each cloned thread carries:
     *   - tcb           · the sotKernel TCB cap (was the only field pre-PR-13)
     *   - procd_tid     · procd-assigned synthetic_tid from the OP_CLONE reply ·
     *                     needed by OP_THREAD_EXIT + OP_SET_ROBUST so the
     *                     announce addresses the same thread_t entry that
     *                     was minted at clone-announce time.
     *   - robust_list_head · per-thread head pointer published by
     *                     set_robust_list(2) · walked on thread exit to
     *                     mark owned robust mutexes with FUTEX_OWNER_DIED.
     *   - clear_tid_ptr · userspace address the kernel zeroes on thread
     *                     exit + wakes via futex(addr, 1).  Mirror of the
     *                     procd-side thread_t.clear_tid_ptr · plumbed
     *                     locally for per-thread exit path. */
    struct {
        sot_cap_t  tcb;                 /* 0 = empty slot */
        uint32_t   procd_tid;           /* tid assigned by procd at clone announce · 0 if not announced */
        int64_t    cpu_sys_ns;          /* tiempo de SISTEMA de este hilo (sus faltas) · jobctl.c; el de usuario lo tiene el kernel */
        uint64_t   robust_list_head;    /* per-thread robust list head ptr · 0 = none registered */
        uint64_t   clear_tid_ptr;       /* per-thread clear_child_tid · 0 = none registered */
        /* sigprocmask(2) es POR HILO.  El campo st->signal_mask de mas abajo
         * era uno solo por sotBox, y con eso glibc rompe la entrega de
         * señales sin hacer nada raro: bloquea todas las señales alrededor de
         * pthread_create y las restaura DESPUES, en el hilo que las bloqueo.
         * Con una mascara compartida ese bloqueo temporal de un hilo tapa a
         * todos los demas, y una señal dirigida al proceso no tiene a quien
         * ir.  Medido:
         *
         *   [signals] rt_sigprocmask pid=1 how=0 mask=0xfffffffffffbfeff
         *   13 [fasync] notify · 3 [signals] queue · 0 [signals] deliver
         *
         * Tercera instancia de la misma familia que parks[]: un hecho por
         * hilo guardado por caja.  st->signal_mask se conserva y pasa a ser
         * la mascara del HILO PRINCIPAL, que no vive en esta tabla. */
        uint64_t   signal_mask;         /* sigprocmask de ESTE hilo */
        uint8_t    mask_valid;          /* 0 = heredar del creador al registrarse */
    } thread_list[LUCAS_MAX_THREADS];
    int       n_threads;
    /* L8-set_tid · Linux clear_child_tid: address in the calling thread's
     * user space that the kernel zeroes on thread exit (futex wake target
     * for joiners).  Stored verbatim from set_tid_address(tidptr) so a
     * future on-exit path can honour the contract.  Currently unused on
     * the exit side; set_tid_address still returns synthetic_pid unchanged. */
    uint64_t  clear_child_tid;
    struct {
        uint64_t  addr;             /* userspace address being waited on */
        sot_cap_t reply_cap;        /* saved reply for blocked sotbox */
        int       owner_slot;       /* sotbox slot of waiter */
        int       in_use;
        uint32_t  bitset;           /* PR 12 · WAIT_BITSET filter (default ~0u) */
        sot_cap_t parked_tcb;       /* the THREAD that called FUTEX_WAIT (NOT
                                     * necessarily client_tcb in a multi-thread
                                     * box) · the wake fixup restores ITS regs */
        uint64_t  deadline_ms;      /* monotonic ms at which this wait expires ·
                                     * 0 = no timeout (wait forever).  Before
                                     * this existed the handler did
                                     * `(void)timeout;` and every timed wait
                                     * parked permanently: pthread_cond_timedwait
                                     * never returned, which is worse than the
                                     * nanosleep stub it resembled -- that one at
                                     * least came back early. */
    } futex_waiters[32];
    int       n_futex_waiters;
    /* The TCB that issued the syscall currently being dispatched.  Set by
     * lucas_handle_one_fault (the SP-matched faulting thread) before
     * lucas_dispatch_call so a parking syscall (FUTEX_WAIT) can record WHICH
     * thread to restore at wake.  In a single-thread box this == client_tcb. */
    sot_cap_t cur_fault_tcb;
    int       next_tid;             /* monotonic per-state thread id allocator */

    /* === U3 · epoll · owned by io-mux worker === */
    struct {
        int      in_use;
        int      epfd;             /* LUCAS fd allocated by epoll_create1 */
        struct {
            int      fd;
            uint32_t events;       /* EPOLLIN, EPOLLOUT, etc. */
            uint64_t user_data;    /* opaque from epoll_event.data */
        } entries[16];
        int      n_entries;
    } epoll_table[8];
    int n_epoll_instances;
    /* When blocked in epoll_wait: which slot we're waiting on. */
    int epoll_wait_slot;           /* -1 when not waiting */
    /* Saved args for resumption from blocking epoll_wait. */
    uintptr_t epoll_wait_events_vaddr;
    int       epoll_wait_maxevents;
    /* apt arc · saved args for resumption from a blocking poll() parked on a
     * not-ready pipe-read fd (SOTBOX_STATE_WAITING_FOR_POLL). */
    uintptr_t    poll_wait_fds_vaddr;
    unsigned int poll_wait_nfds;
    /* apt arc · saved args for resumption from a blocking (p)select() parked on
     * a not-ready pipe-read fd (SOTBOX_STATE_WAITING_FOR_SELECT).  We also keep
     * a COPY of the ORIGINAL read-set bitmap because iomux_select_scan
     * destructively overwrites the client's rfds with the result on each scan;
     * the wake re-scan restores this copy into the client set first.  (LUCAS_MAX
     * _FDS=64 → exactly one 64-bit word.) */
    int          sel_wait_nfds;
    uintptr_t    sel_wait_rfds_vaddr;
    uintptr_t    sel_wait_wfds_vaddr;
    uintptr_t    sel_wait_efds_vaddr;
    uint64_t     sel_wait_rfds_orig[(LUCAS_MAX_FDS + 63) / 64];

    /* === U4 · shmem · owned by shmem worker === */

    /* === U5 · mprotect · owned by mprotect worker === */

    /* === U6 · small-stubs · owned by small-stubs worker === */
    uint64_t robust_list_head;
    size_t   robust_list_len;
    uint64_t rseq_addr;
    int      rseq_registered;
    uint64_t eventfd_counters[8];  /* indexed by fd slot · sized matching LUCAS_MAX_FDS / 2 */
    int      n_eventfds;

    /* === U7 · fcntl/openat · owned by fs-extensions worker === */

    /* MS-M3 scaffold · interpreter path captured by elf_loader when
     * PT_INTERP is present.  Populated by future dynamic-loader work. */
    char interp_path[128];

    /* Wine M1 · the program's own absolute path (argv[0] at spawn/execve), for
     * /proc/self/exe.  Wine's launcher reads /proc/self/exe to derive the install
     * dir (→ the preloader + loader paths).  Set from an ABSOLUTE argv[0] in
     * lucas_stack_setup; /proc/self/exe returns it for TRUSTED guests, falling
     * back to the /bin/busybox deception default for untrusted attacker shells. */
    char exe_path[128];

    /* OBSD- MSYSCALL · per-sotbox count of UnknownSyscall faults whose
     * syscall-site RIP fell outside the legitimate ELF .text range.
     * Incremented in lucas_handle_one_fault and used by the anomaly to
     * auto-promote the offending sotbox to Tier-2 (STAR deception · the
     * malware "feels like" its exploit worked but ends up in the
     * synth layer).  Placed at end of struct to avoid disturbing any
     * implicit field offsets used elsewhere. */
    uint32_t    msyscall_violations;

    /*  · PR 3 · pending SOTFS hint bits (SOTFS_HINT_* in wal_ipc.h).
     * Producer (PR 4 · lucas write/openat F_persistence detector) sets
     * this just before invoking the sotfs VFS op; the sotfs backend
     * (backends_sotfs.c · op_open create branch + op_write) inspects it
     * after resolving/allocating the target inode and stamps
     * inode->functor_persistence.  Cleared by the backend after apply
     * so a single hint never bleeds across distinct ops. */
    uint32_t    pending_sotfs_hint;

    /* P2a · zero-leak teardown ownership flags.
     * sot_objects_owned == 1 once sotbox_init / sotbox_fork has fully built
     * the client's sotKernel objects (vspace + TCB + CNode + IPC frame + fault EP)
     * and resumed the child.  sotbox_destroy() is a no-op unless this is set,
     * so spawn-FAILURE paths (which return before the flag is set) and sibling
     * slots stay safe no-ops.  forked == 1 marks a child built by sotbox_fork:
     * its TEXT frames are cap-COPIES of the LIVE parent's frames, so its vspace
     * must be torn down WITHOUT freeing the shared frame objects (B2). */
    int         sot_objects_owned;
    int         forked;

    /* P2b · anti-DoS fork-bomb containment. */
    uint32_t fork_attempts;     /* cumulative fork+clone calls (success OR -EAGAIN) */
    uint32_t mmap_calls, munmap_calls;   /* 9x · sonda del costo de fork */
    int      marked_for_teardown;            /* 1 = flagged for teardown (quarantined hostile cell/subtree) */
    int      parent_slot;       /* fork parent's slot_index; -1 for the primary / non-forked */
    uint32_t parent_proc_id;    /* parent's stable identity; never inherit a reused slot */
    int      child_storage_idx; /* fork.c child_storage[] index, or -1; freed on reap */

    /* v1.0-rc1 lifetime fix · slot whose per-sotbox ARENA owns the TEXT+RODATA
     * frame OBJECTS this sotbox executes from.  A forked child's 0x400000 text
     * is RO cap-COPIES of the parent's arena frames (share_region_ro); revoking
     * the parent arena deletes those frame objects, so a still-runnable child
     * would ifetch-fault at its ELF entry.  INVARIANT: before sotbox_destroy()
     * revokes an owner's arena, every live sotbox with
     * forked && text_owner_slot == owner_slot must first be suspended+destroyed.
     * -1 = self-owned (primary spawn, no shared text). */
    int      text_owner_slot;
    /* El tramo [ro_shared_lo, ro_shared_hi) de este espacio son caps DERIVADAS SIN
     * ESCRITURA (el texto que fork comparte con el padre).  Ningun camino del orch
     * escribe ahi; sotbox_fork_text_detach lo recorre cuando el dueño se va.
     * 0/0 = nada compartido. */
    uintptr_t ro_shared_lo, ro_shared_hi;

    /* WINE-M1 · TRUE vfork bookkeeping (clone(CLONE_VM|CLONE_VFORK, !CLONE_THREAD)).
     * A vfork child SHARES the parent's vspace (no copy-fork) and runs on the
     * live shared stack while the parent is parked in WAITING_FOR_VFORK; the
     * parent is resumed (rax=child_pid) only once the child execve()s into its
     * own fresh vspace or _exit()s.  This is what posix_spawn / glibc's
     * vfork-based exec helper needs — copy-fork hands the child a FROZEN stack
     * snapshot, so its vfork-continuation epilogue pops stale bytes and #GPs.
     *
     * Sentinels chosen so a memset(0) at spawn means "not a vfork participant":
     *   vfork_parent_slot1 : 1-based parent slot on the CHILD (0 = not a vfork child).
     *   vfork_child_pid    : on the PARENT, the pid to return when resumed.
     *   vfork_parent_tcb   : on the PARENT, the faulting TCB to write rax/rip into. */
    int       vfork_parent_slot1;
    int       vfork_child_pid;
    sot_cap_t vfork_parent_tcb;
} lucas_state_t;

/* --- registro de parks POR HILO (src/lucas/parks.c) ----------------------
 * Ver el comentario de parks[] mas arriba y formal/tla/CSpaceLifecycle.tla.
 * `state` y `waiting_reply_cap` siguen existiendo para los caminos que no
 * migraron; estas funciones son la fuente de verdad para los que si. */
int  lucas_park_record(lucas_state_t *st, sot_cap_t tcb, sot_cap_t reply_cap,
                       int kind, int owns_cslot);
int  lucas_park_find(lucas_state_t *st, int kind);
void lucas_park_clear(lucas_state_t *st, int idx);
int  lucas_park_wake(lucas_state_t *st, int kind);
void lucas_parks_release_all(lucas_state_t *st);
void lucas_parks_forget_cap(lucas_state_t *st, sot_cap_t cap);

/* --- mascara de señales POR HILO (src/lucas/signals.c) -------------------
 * Devuelve la mascara del hilo que esta faultando: la entrada de
 * thread_list[] que coincide con cur_fault_tcb, o st->signal_mask si es el
 * hilo principal.  Puntero y no copia: leer, escribir y restaurar en
 * rt_sigreturn tienen que tocar la misma. */
uint64_t *lucas_thread_sigmask(lucas_state_t *st);
/* Attach scratch to a descriptor becoming a wayland connection · NULL if the
 * pool is full (a box holds one connection in practice).  Detach is idempotent
 * and MUST run before a descriptor is recycled, or the slot leaks.
 * Declared after the structs are complete: a prototype naming `struct
 * lucas_state` ahead of its definition mints a NEW incomplete type and every
 * call site then "conflicts" with the definition. */
lucas_wl_scratch_t *lucas_wl_scratch_attach(lucas_state_t *st, lucas_fd_t *e);
void                lucas_wl_scratch_detach(lucas_state_t *st, lucas_fd_t *e);

/* L8: current-caller accessor — set in handlers_fs.c before every VFS read
 * so that static_vfs op_read can attribute canary access to the right sotBox. */
extern lucas_state_t *g_current_caller_st;
void  lucas_set_current_caller(lucas_state_t *st);
lucas_state_t *lucas_get_current_caller(void);

/* vDSO arc · Task 4 · map [vvar][vdso] into st->client_vspace_abs at
 * SOTOS_VDSO_BASE and fill the vvar page (lucas_vvar_fill).  Defined in
 * src/orch/vdso_map.c — resolved at orch link time (the vdso.so blob is
 * embedded in the orchestrator), like sotbox_alloc_slot.  Returns 0 on
 * success, -1 on failure (non-fatal: guest libc falls back to syscalls). */
int lucas_map_vdso(lucas_state_t *st);

/* Fidelity · cwd-aware path resolution (defined in handlers_fs.c). */
void    lucas_resolve_path(lucas_state_t *st, const char *in, char *out, size_t outsz);
/* chdir core: resolve `in` against cwd, verify it's a directory in the VFS, and
 * store it as the new cwd. Returns 0 or a negative Linux errno. */
int64_t lucas_chdir_resolve(lucas_state_t *st, const char *in);


/* ------------------------------------------------------------------ *
 * File offsets · lucas_fd_cursor
 *
 * Returns the offset THIS descriptor shares.  Allocated lazily so nothing in
 * the open paths had to change: an fd that never gets dup'd keeps using its
 * private field and behaves exactly as before.
 *
 * Why this exists: dup'd descriptors used to get a copy of the offset, so
 * seeking one left the other behind.  POSIX says a dup duplicates the
 * DESCRIPTOR and both keep referring to one open file description — offset
 * included.  gVisor's LseekTest.EtcPasswdDup is the oracle: seek fd1 to 1000,
 * read fd2, expect 1000.  sotOs answered 0.  That is not a test-only nicety —
 * shell redirection (`>>`, `2>&1`), posix_spawn file actions and every library
 * that hands a duplicated handle to a child assume the shared offset.
 * ------------------------------------------------------------------ */
/* ── direccion y modo de un descriptor ─────────────────────────────────────
 *
 * Viven en el header y no en handlers_fs.c porque mmap hace exactamente las
 * mismas preguntas que read/write y fcntl: un mapeo de archivo exige que el fd
 * sea LEGIBLE (Linux contesta EACCES si no), y un fd O_PATH no sirve para
 * nada de eso.  Dos copias de la misma regla es como empiezan las dos
 * respuestas distintas para el mismo hecho.
 * ------------------------------------------------------------------------ */
/* True for a descriptor opened O_PATH.  Kept as one predicate so every refusal
 * below reads the same and a new content operation is easy to gate. */
static inline int fd_is_opath(const lucas_fd_t *e) {
    return (e->flags & LX_O_PATH) != 0;
}

/* Access-mode predicates.  Linux answers EBADF — not EACCES — when a
 * descriptor is used in a direction it was not opened for, and sotOs answered
 * neither: it just did the I/O.  Scoped to VFS fds because pipes, sockets,
 * stdio and eventfds carry their own conventions in this flags word.
 *
 * Access mode 3 is the odd one.  O_WRONLY|O_RDWR is 3, which is O_ACCMODE
 * itself and names NEITHER direction: Linux accepts the open and then refuses
 * both read and write with EBADF.  sotOs allowed both, because each predicate
 * tested for its own single value and 3 is neither of them.  A caller passing
 * O_WRONLY|O_RDWR is usually confused, and the kernel's answer is to hand it a
 * descriptor that can do nothing rather than to guess which it meant.
 * (gVisor: OpenTest.OpenWithStrangeFlags.) */
static inline int fd_not_readable(const lucas_fd_t *e) {
    if (e->kind != LUCAS_FD_VFS) return 0;
    int acc = e->flags & 3;
    return acc == 1 /* O_WRONLY */ || acc == 3 /* neither */;
}
static inline int fd_not_writable(const lucas_fd_t *e) {
    if (e->kind != LUCAS_FD_VFS) return 0;
    int acc = e->flags & 3;
    return acc == 0 /* O_RDONLY */ || acc == 3 /* neither */;
}

/* Direccion efectiva de un descriptor, resuelta DONDE CADA CLASE LA GUARDA.
 *
 * `flags & 3` solo dice la verdad para un fd de VFS.  Un extremo de pipe lleva
 * en `flags` lo que se le paso a pipe2() — O_NONBLOCK, O_CLOEXEC — y su
 * direccion esta en `kind`.  Leer el modo de acceso de `flags` para un pipe es
 * el mismo error de siempre: un hecho de un nivel buscado en el campo de otro.
 * (Se vio: F_RDLCK sobre el extremo de lectura de un pipe debe conceder, y con
 *  `flags & 3` daba 0 = O_RDONLY por casualidad o EBADF por O_NONBLOCK.) */
static inline int fd_dir_readable(const lucas_fd_t *e) {
    if (fd_is_opath(e)) return 0;          /* O_PATH no tiene ninguna direccion */
    switch (e->kind) {
    case LUCAS_FD_PIPE_READ:  return 1;
    case LUCAS_FD_PIPE_WRITE: return 0;
    case LUCAS_FD_VFS:        return !fd_not_readable(e);
    default:                  return 1;    /* stdio, socket, eventfd: ambas */
    }
}
static inline int fd_dir_writable(const lucas_fd_t *e) {
    if (fd_is_opath(e)) return 0;
    switch (e->kind) {
    case LUCAS_FD_PIPE_READ:  return 0;
    case LUCAS_FD_PIPE_WRITE: return 1;
    case LUCAS_FD_VFS:        return !fd_not_writable(e);
    default:                  return 1;
    }
}

/* RLIMIT_FSIZE · ¿escribir hasta `end` pasaria del limite que el proceso se
 * puso?  Devuelve 1 si hay que negarse.  Cero es un limite valido, asi que la
 * pregunta "¿hay limite?" vive en su propio bit (ver rlim_fsize_set). */
static inline int lucas_fsize_would_exceed(const lucas_state_t *st, uint64_t end)
{
    if (!st || !st->rlim_fsize_set) return 0;
    return end > st->rlim_fsize_cur;
}

/* Highest fd this process may allocate.  The table is the hard ceiling; a
 * self-imposed RLIMIT_NOFILE lowers it further. */
static inline int lucas_fd_limit(const lucas_state_t *st)
{
    if (!st || st->rlim_nofile_cur == 0) return LUCAS_MAX_FDS;
    return (st->rlim_nofile_cur < (uint32_t)LUCAS_MAX_FDS)
         ? (int)st->rlim_nofile_cur : LUCAS_MAX_FDS;
}

int64_t *lucas_ofd_global_cursor(uint16_t gidx1);          /* ofd.c */
uint16_t lucas_ofd_global_new(uint64_t id, int64_t initial);
void     lucas_ofd_global_addref(uint16_t gidx1);
void     lucas_ofd_global_release(uint16_t gidx1);

/* El offset de `e` SIN crear una descripcion: para las consultas de readiness
 * (poll/epoll preguntan todo el tiempo) y para los descriptores de eventos que
 * guardan ahi su identidad.  Nunca NULL. */
static inline const int64_t *lucas_fd_cursor_peek(const lucas_state_t *st, const lucas_fd_t *e)
{
    if (st && e && e->ofd1 != 0 && e->ofd1 <= LUCAS_MAX_FDS) {
        const int64_t *g = lucas_ofd_global_cursor(st->ofd_gidx[e->ofd1 - 1]);
        if (g) return g;
        return &st->ofd_cursor[e->ofd1 - 1];
    }
    return &e->cursor;
}

static inline int64_t *lucas_fd_cursor(lucas_state_t *st, lucas_fd_t *e)
{
    if (!st || !e) return e ? &e->cursor : NULL;
    if (e->ofd1 != 0) {
        if (e->ofd1 <= LUCAS_MAX_FDS) {
            int64_t *g = lucas_ofd_global_cursor(st->ofd_gidx[e->ofd1 - 1]);
            return g ? g : &st->ofd_cursor[e->ofd1 - 1];   /* sin entrada global · privado a la caja */
        }
        return &e->cursor;              /* 0xFFFF · known-private, no re-scan */
    }
    for (int i = 0; i < LUCAS_MAX_FDS; ++i) {
        if (st->ofd_refs[i] == 0) {
            extern uint64_t lucas_ofd_next_id(void);
            st->ofd_refs[i]   = 1;
            st->ofd_cursor[i] = e->cursor;   /* carry the offset it already had */
            st->ofd_id[i]     = lucas_ofd_next_id();
            st->ofd_gidx[i]   = lucas_ofd_global_new(st->ofd_id[i], e->cursor);
            e->ofd1 = (uint16_t)(i + 1);
            int64_t *g = lucas_ofd_global_cursor(st->ofd_gidx[i]);
            return g ? g : &st->ofd_cursor[i];
        }
    }
    /* Table full · degrade to the private field.  Marked so the next access on
     * this fd does NOT re-scan all 64 slots: this sits on the read/write path,
     * and a full-table scan per byte-moving syscall is a real slowdown, not a
     * theoretical one.  0xFFFF is out of range, so lucas_fd_cursor's first
     * test sends it straight here. */
    e->ofd1 = 0xFFFF;
    return &e->cursor;
}

/* Make `dst` share `src`'s open file description (dup/dup2/dup3). */
static inline void lucas_fd_share_cursor(lucas_state_t *st, lucas_fd_t *src,
                                         lucas_fd_t *dst)
{
    if (!st || !src || !dst) return;
    (void)lucas_fd_cursor(st, src);          /* force src to own a description */
    if (src->ofd1 != 0 && src->ofd1 <= LUCAS_MAX_FDS) {
        dst->ofd1 = src->ofd1;
        st->ofd_refs[src->ofd1 - 1]++;
    } else {
        dst->ofd1   = 0;                     /* table was full · private copy */
        dst->cursor = src->cursor;
    }
}

/* Drop this fd's reference (close).  The description dies with its last fd. */
static inline void lucas_fd_release_cursor(lucas_state_t *st, lucas_fd_t *e)
{
    if (!st || !e) return;
    if (e->ofd1 != 0 && e->ofd1 <= LUCAS_MAX_FDS &&
        st->ofd_refs[e->ofd1 - 1] > 0) {
        const int i = e->ofd1 - 1;
        if (--st->ofd_refs[i] == 0 && st->ofd_id[i] != 0) {
            /* Un lock OFD vive lo que vive la DESCRIPCION, no el descriptor:
             * cerrar uno de varios fds duplicados no lo suelta, cerrar el
             * ultimo si.  (gVisor: TestOFDNoUnlockOnClose vs
             * TestOFDUnlocksOnLastClose — dos tests que solo se distinguen en
             * esto.)  Y la descripcion puede seguir viva en OTRA caja (fork):
             * la tabla global decide cuando es realmente la ultima. */
            if (st->ofd_gidx[i]) lucas_ofd_global_release(st->ofd_gidx[i]);
            else { extern void lucas_reclock_release_ofd(uint64_t ofd_id); lucas_reclock_release_ofd(st->ofd_id[i]); }
            st->ofd_id[i] = 0;
            st->ofd_gidx[i] = 0;
        }
    }
    e->ofd1 = 0;   /* a reused slot starts fresh, not stuck on the private path */
}

/* La identidad global de la descripcion detras de `e`, creandola si hace
 * falta.  0 solo si la tabla de descripciones se lleno (el llamador degrada). */
static inline uint64_t lucas_fd_ofd_id(lucas_state_t *st, lucas_fd_t *e)
{
    if (!st || !e) return 0;
    (void)lucas_fd_cursor(st, e);            /* fuerza a que tenga una */
    if (e->ofd1 == 0 || e->ofd1 > LUCAS_MAX_FDS) return 0;
    return st->ofd_id[e->ofd1 - 1];
}

/* Shared per-session SHELL_IN cursor + the backpressure cursor net-synth reads. */
uint32_t *lucas_shell_in_rd_slot(unsigned slot);
void      lucas_shell_in_publish(unsigned slot);

#endif /* SOTOS_LUCAS_STATE_H */
