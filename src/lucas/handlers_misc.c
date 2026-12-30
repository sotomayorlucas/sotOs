/* lucAs · las syscalls chicas que faltaban · cada una con la semantica de Linux, no un «return 0» generico
 *
 * Estaban fuera de la tabla de despacho (169 de las 385 de x86_64 no tenian caso).  En las corridas medidas ninguna llego a pedirse
 * —el contador de cobertura de fault_loop.c no anoto un solo ENOSYS—, pero son las que usa una herramienta comun en cuanto se sale
 * del camino de una shell: `nice`/`renice` (getpriority/setpriority), `setarch -R` (personality), `time` y `ps` (times), `sync`,
 * `sort` y `cp` (fadvise64, que era un no-op que aceptaba un fd cerrado), una base de datos que bloquea toda su memoria (mlockall),
 * y un programa viejo que todavia llama `eventfd` y no `eventfd2`.  Un ENOSYS en cualquiera de ellas es una maquina que no es Linux.
 *
 * Lo que NO esta aca, a proposito: timerfd, signalfd, inotify, splice/tee, pidfd y mincore piden un modelo (un descriptor nuevo, una
 * cola de eventos, memoria por pagina) y un exito vacio seria peor que el ENOSYS — el programa esperaria eventos que nunca llegan.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "state.h"
#include <orch/sotbox.h>   /* SOTBOX_MAX_SLOTS real: sin esto la copia de respaldo de 8 ganaba y los recorridos de cajas no veian las demas */
#include <lucas/file_view.h>
#include <lucas/linux_abi.h>
#include <lucas/clock.h>
#include <lucas/truth.h>

#define LX_ESRCH 3

int lucas_persona_uid0(lucas_state_t *st);
int lucas_copy_to_client(lucas_state_t *st, uintptr_t dst, const void *src, size_t n);
int64_t lucas_sys_eventfd2(lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);

/* ¿«who» nombra a ESTE proceso (o a su grupo / su usuario)?  lucAs no expone los demas procesos de la caja a esta syscall: otro pid
 * es ESRCH, que es lo que contesta Linux por un pid que no existe — y no es mentira, porque la caja no tiene permiso sobre los demas. */
static int prio_target_is_self(lucas_state_t *st, uint64_t which, uint64_t who)
{
    if (which > 2) return -1;                                  /* PRIO_PROCESS 0 · PRIO_PGRP 1 · PRIO_USER 2 */
    if (who == 0) return 1;
    if (which == 0 || which == 1) return (int64_t)who == (int64_t)st->synthetic_pid;
    extern uint32_t lucas_persona_guest_uid(lucas_state_t *);
    return (int64_t)who == (int64_t)lucas_persona_guest_uid(st);
}

/* getpriority(which, who) · el ABI del NUCLEO devuelve 20 - nice (1..40) para que un valor negativo no se confunda con un error;
 * glibc deshace la cuenta.  Devolver el nice crudo haria que `nice` imprima 20 en un proceso con nice 0. */
int64_t lucas_sys_getpriority(lucas_state_t *st, uint64_t which, uint64_t who,
                              uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_2; (void)_3; (void)_4; (void)_5;
    int t = prio_target_is_self(st, which, who);
    if (t < 0) return -(int64_t)LX_EINVAL;
    if (!t) return -(int64_t)LX_ESRCH;
    return 20 - (int64_t)st->nice;
}

/* setpriority(which, who, prio) · se recorta a [-20, 19] como Linux; BAJAR el nice (subir la prioridad) pide CAP_SYS_NICE: un usuario
 * comun recibe EACCES, root no. */
int64_t lucas_sys_setpriority(lucas_state_t *st, uint64_t which, uint64_t who, uint64_t prio,
                              uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_3; (void)_4; (void)_5;
    int t = prio_target_is_self(st, which, who);
    if (t < 0) return -(int64_t)LX_EINVAL;
    if (!t) return -(int64_t)LX_ESRCH;
    int64_t n = (int64_t)(int32_t)prio;
    if (n < -20) n = -20;
    if (n > 19) n = 19;
    if (n < st->nice && !lucas_persona_uid0(st)) return -(int64_t)LX_EACCES;
    st->nice = (int8_t)n;
    return 0;
}

/* personality(persona) · 0xffffffff es la CONSULTA; cualquier otro valor la fija y devuelve la anterior.  Linux NO valida el valor
 * (kernel/exec_domain.c: set_personality y listo), asi que aca tampoco: un EINVAL por un dominio raro seria una diferencia medible.
 * ADDR_NO_RANDOMIZE es la de `setarch -R`, que es como un atacante desactiva ASLR para su exploit: queda guardada, no se ignora. */
int64_t lucas_sys_personality(lucas_state_t *st, uint64_t persona,
                              uint64_t _1, uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_1; (void)_2; (void)_3; (void)_4; (void)_5;
    uint32_t prev = st->personality, p = (uint32_t)persona;
    if (p != 0xffffffffu) st->personality = p;
    return (int64_t)prev;
}

/* times(buf) · tms_utime es la CPU consumida por la caja (jobctl.c; tms_stime queda en cero: no se separa usuario de sistema),
 * tms_cutime la de los hijos cosechados —getrusage y clock_gettime(CPUTIME) leen la MISMA cuenta— y el valor de retorno son
 * ticks de reloj (USER_HZ = 100) del MISMO uptime que /proc/uptime y sysinfo (truth_core.c): `ps` y `time` restan los dos. */
int64_t lucas_sys_times(lucas_state_t *st, uint64_t buf,
                        uint64_t _1, uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_1; (void)_2; (void)_3; (void)_4; (void)_5;
    if (buf) {
        extern int64_t lucas_cpu_user_ns(const lucas_state_t *), lucas_cpu_sys_ns(const lucas_state_t *);
        int64_t tms[4] = { lucas_cpu_user_ns(st) / 10000000LL, lucas_cpu_sys_ns(st) / 10000000LL,
                           st->cpu_children_ns / 10000000LL, st->cpu_children_sys_ns / 10000000LL };
        if (lucas_copy_to_client(st, (uintptr_t)buf, tms, sizeof(tms))) return -(int64_t)LX_EFAULT;
    }
    struct truth_machine m;
    truth_get_machine(st, &m);
    int64_t s = 0, ns = 0;
    lucas_now_monotonic(&s, &ns);
    return (int64_t)m.uptime_sec * 100 + ns / 10000000;
}

/* el fd existe · lo que sync/fadvise/readahead miran antes de no hacer nada */
static int fd_open(const lucas_state_t *st, uint64_t fd)
{   /* la MISMA regla que sys_fsync (dispatch.c): los std pueden tener kind INVALID y estar abiertos */
    return (int64_t)fd >= 0 && fd < LUCAS_MAX_FDS && (st->fds[fd].kind != LUCAS_FD_INVALID || st->fds[fd].is_std);
}

/* sync() / syncfs(fd) · el almacen de la caja no tiene un cache sucio que bajar: lo escrito ya esta.  syncfs mira el fd. */
int64_t lucas_sys_sync(lucas_state_t *st, uint64_t _0, uint64_t _1, uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)st; (void)_0; (void)_1; (void)_2; (void)_3; (void)_4; (void)_5;
    return 0;
}
int64_t lucas_sys_syncfs(lucas_state_t *st, uint64_t fd, uint64_t _1, uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_1; (void)_2; (void)_3; (void)_4; (void)_5;
    return fd_open(st, fd) ? 0 : -(int64_t)LX_EBADF;
}

/* fadvise64(fd, off, len, advice) · un consejo: no cambia lo que se lee.  Pero Linux valida: EBADF por el fd, ESPIPE sobre un pipe,
 * EINVAL por un consejo que no existe (0..5) o un largo negativo. */
int64_t lucas_sys_fadvise64(lucas_state_t *st, uint64_t fd, uint64_t off, uint64_t len, uint64_t advice,
                            uint64_t _4, uint64_t _5)
{
    (void)off; (void)_4; (void)_5;
    if (!fd_open(st, fd)) return -(int64_t)LX_EBADF;
    lucas_fd_kind_t k = st->fds[fd].kind;
    if (k == LUCAS_FD_PIPE_READ || k == LUCAS_FD_PIPE_WRITE) return -(int64_t)LX_ESPIPE;
    if (advice > 5 || (int64_t)len < 0) return -(int64_t)LX_EINVAL;
    return 0;
}

/* readahead(fd, off, count) · como fadvise(WILLNEED), pero solo sobre un archivo: EINVAL sobre lo que no lo es */
int64_t lucas_sys_readahead(lucas_state_t *st, uint64_t fd, uint64_t off, uint64_t count,
                            uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)off; (void)count; (void)_3; (void)_4; (void)_5;
    if (!fd_open(st, fd)) return -(int64_t)LX_EBADF;
    return st->fds[fd].kind == LUCAS_FD_VFS ? 0 : -(int64_t)LX_EINVAL;
}

/* mlockall/munlockall/mlock2 · la memoria de la caja no se pagina a disco, asi que ya esta «bloqueada»: exito (mlock y munlock ya
 * estaban, como no-op en la tabla safe_noop de dispatch.c).  Las banderas se validan como en Linux (mlockall: MCL_CURRENT 1 |
 * MCL_FUTURE 2 | MCL_ONFAULT 4, y ONFAULT solo no vale; mlock2: MLOCK_ONFAULT 1); la direccion de mlock2 no se comprueba contra el
 * mapa — Linux daria ENOMEM por un rango sin mapear. */
int64_t lucas_sys_mlock2(lucas_state_t *st, uint64_t addr, uint64_t len, uint64_t flags, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)st; (void)addr; (void)len; (void)_3; (void)_4; (void)_5;
    return (flags & ~1ull) ? -(int64_t)LX_EINVAL : 0;
}
int64_t lucas_sys_mlockall(lucas_state_t *st, uint64_t flags, uint64_t _1, uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)st; (void)_1; (void)_2; (void)_3; (void)_4; (void)_5;
    if (!flags || (flags & ~7ull) || flags == 4) return -(int64_t)LX_EINVAL;
    return 0;
}
int64_t lucas_sys_munlockall(lucas_state_t *st, uint64_t _0, uint64_t _1, uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)st; (void)_0; (void)_1; (void)_2; (void)_3; (void)_4; (void)_5;
    return 0;
}

/* eventfd(initval) · la forma vieja, sin banderas: es eventfd2(initval, 0) en el nucleo tambien */
int64_t lucas_sys_eventfd(lucas_state_t *st, uint64_t initval, uint64_t _1, uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_1; (void)_2;
    return lucas_sys_eventfd2(st, initval, 0, 0, _3, _4, _5);
}

/* ======================================================================
 * Segunda tanda · lo que un runtime moderno pide y no estaba
 *
 *   waitid            · Go, systemd, Python os.waitid; P_PIDFD con pidfd
 *   pidfd_open/send_signal/getfd · Go >= 1.23 arranca procesos con pidfd (y cae
 *                       a kill si recibe ENOSYS, dejando el ENOSYS en el log);
 *                       Python os.pidfd_open; systemd
 *   process_vm_readv/writev · sobre uno mismo, y sobre otro si es root o su antepasado
 *   preadv2/pwritev2  · con banderas RWF_*; posicion -1 = la del descriptor
 *   sync_file_range   · como fsync: el fd se valida, el resto es un no-op honesto
 *   epoll_pwait2      · epoll_pwait con timespec (libuv, Node)
 * ====================================================================== */
#include <lucas/syscalls.h>

#define LX_ECHILD_   10
#define LX_EPERM_     1
#define LX_EMFILE_   24

extern int64_t lucas_sys_wait4(lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
extern int64_t lucas_sys_kill (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
extern int64_t lucas_sys_preadv (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
extern int64_t lucas_sys_pwritev(lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
extern int64_t lucas_sys_readv  (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
extern int64_t lucas_sys_writev (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
extern int64_t iomux_epoll_wait(lucas_state_t *st, int epfd, uintptr_t events_vaddr, int maxevents, int timeout);
int lucas_copy_from_client(lucas_state_t *st, uintptr_t src, void *dst, size_t n);
extern int64_t sotbox_pid_arg_to_key(int64_t pid);
extern int64_t sotbox_pid_arg_to_synthetic(int64_t pid);
extern bool    sotbox_pid_exists(int pid);
extern int     pid_beyond_view(const lucas_state_t *st, int64_t guest_pid);   /* handlers_proc.c */
extern lucas_state_t *sotbox_get_slot(int i);
extern uint32_t sotbox_pid_display_for(lucas_state_t *);

/* siginfo_t de SIGCHLD para waitid: si_signo=17, si_code CLD_EXITED(1)/CLD_KILLED(2)/
 * CLD_STOPPED(5)/CLD_CONTINUED(6), si_pid@16, si_uid@20, si_status@24 (codigo de salida
 * o señal).  El wstatus es el de wait4: 0x7f|sig<<8 parado, 0xffff continuado. */
int lucas_waitid_write_info(lucas_state_t *st, uint64_t infop, int pid, int wstatus)
{
    uint8_t si[128]; memset(si, 0, sizeof si);
    int32_t v, code, status;
    if (wstatus == 0xffff)             { code = 6; status = 18; }
    else if ((wstatus & 0xff) == 0x7f) { code = 5; status = (wstatus >> 8) & 0xff; }
    else if (wstatus & 0x7f)           { code = 2; status = wstatus & 0x7f; }
    else                               { code = 1; status = (wstatus >> 8) & 0xff; }
    v = 17;                                        memcpy(si + 0,  &v, 4);
    v = code;                                      memcpy(si + 8,  &v, 4);
    v = pid;                                       memcpy(si + 16, &v, 4);
    v = 0;                                         memcpy(si + 20, &v, 4);
    v = status;                                    memcpy(si + 24, &v, 4);
    return lucas_copy_to_client(st, (uintptr_t)infop, si, sizeof si);
}

/* waitid(idtype, id, infop, options, rusage) · encima de wait4: el mismo reap, otro
 * formato de salida (siginfo_t) y otro valor de retorno (0, no el pid).
 *   P_ALL 0 · P_PID 1 · P_PGID 2 (se espera a cualquiera: la caja no agrupa hijos por
 *   pgid para esto) · P_PIDFD 3.
 * options: WNOHANG 1 · WSTOPPED 2 · WEXITED 4 · WCONTINUED 8 · WNOWAIT 0x1000000.
 * WSTOPPED/WCONTINUED tienen los mismos bits que WUNTRACED/WCONTINUED de wait4 y pasan
 * tal cual (jobctl.c).  Un wait sin WEXITED tambien cosecha una salida (dicho: wait4 no
 * sabe no mirar los zombis).  WNOWAIT deja el zombi en Linux; aca lo cosecha. */
int64_t lucas_sys_waitid(lucas_state_t *st, uint64_t idtype, uint64_t id, uint64_t infop, uint64_t options,
                         uint64_t rusage, uint64_t _5)
{
    (void)rusage; (void)_5;
    if (options & ~(uint64_t)(1 | 2 | 4 | 8 | 0x1000000 | 0x80000000 /*__WNOTHREAD*/)) return -(int64_t)LX_EINVAL;
    if (!(options & (2 | 4 | 8))) return -(int64_t)LX_EINVAL;
    int64_t pid;
    switch (idtype) {
        case 0: pid = -1; break;
        case 1: pid = (int64_t)(int32_t)id; if (pid <= 0) return -(int64_t)LX_EINVAL; break;
        case 2: pid = -1; break;
        case 3: {
            if ((int64_t)id < 0 || id >= LUCAS_MAX_FDS || st->fds[id].kind != LUCAS_FD_PIDFD) return -(int64_t)LX_EBADF;
            pid = *lucas_fd_cursor(st, &st->fds[id]);
            break;
        }
        default: return -(int64_t)LX_EINVAL;
    }
    st->waitid_infop_vaddr = infop;
    int64_t rc = lucas_sys_wait4(st, (uint64_t)pid, 0, options & (1 | 2 | 8) /*WNOHANG|WSTOPPED|WCONTINUED*/, 0, 0, 0);
    st->waitid_infop_vaddr = 0;
    if (rc == LUCAS_WAIT4_DEFERRED) return rc;        /* el park ya copio infop a waiting_* */
    if (rc < 0) return rc;
    if (rc == 0 && infop) {                          /* WNOHANG sin nadie: siginfo en cero (si_pid = 0) */
        uint8_t z[128]; memset(z, 0, sizeof z);
        if (lucas_copy_to_client(st, (uintptr_t)infop, z, sizeof z) != 0) return -(int64_t)LX_EFAULT;
    }
    return 0;
}

/* pidfd_open(pid, flags) · un descriptor que nombra un proceso.  El cursor guarda el
 * pid como lo ve el invitado; poll lo da legible cuando ese proceso ya salio.  Solo
 * PIDFD_NONBLOCK (0x800) como bandera. */
int64_t lucas_sys_pidfd_open(lucas_state_t *st, uint64_t pid, uint64_t flags, uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_2; (void)_3; (void)_4; (void)_5;
    int64_t p = (int64_t)(int32_t)pid;
    if (p <= 0) return -(int64_t)LX_EINVAL;
    if (flags & ~(uint64_t)0x800) return -(int64_t)LX_EINVAL;
    int64_t key = sotbox_pid_arg_to_key(p);
    extern bool sotbox_key_exists(int64_t key);
    if (!sotbox_key_exists(key) || pid_beyond_view(st, p)) return -(int64_t)LX_ESRCH;   /* vivo o zombi: los dos valen (Linux) */
    int fd = -1;
    for (int i = 0; i < lucas_fd_limit(st); ++i)
        if (st->fds[i].kind == LUCAS_FD_INVALID && !st->fds[i].is_std) { fd = i; break; }
    if (fd < 0) return -(int64_t)LX_EMFILE_;
    lucas_fd_t *e = &st->fds[fd];
    memset(e, 0, sizeof(*e));
    e->kind  = LUCAS_FD_PIDFD;
    e->flags = 02000000 /*O_CLOEXEC · siempre, como Linux*/ | ((flags & 0x800) ? 04000 : 0);
    *lucas_fd_cursor(st, e) = p;
    printf("[pidfd] pid=%d pidfd_open(%ld) → fd=%d\n", st->synthetic_pid, (long)p, fd);
    return (int64_t)fd;
}

/* Legible para poll/epoll cuando el proceso nombrado ya no corre (zombi o cosechado). */
int lucas_pidfd_readable(const lucas_state_t *st, int fd)
{
    if (!st || fd < 0 || fd >= LUCAS_MAX_FDS || st->fds[fd].kind != LUCAS_FD_PIDFD) return 0;
    const lucas_fd_t *e = &st->fds[fd];
    int64_t p = *lucas_fd_cursor_peek(st, e);
    int64_t key = sotbox_pid_arg_to_key(p);
    for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i) {
        lucas_state_t *o = sotbox_get_slot(i);
        if (o && (int64_t)o->proc_id == key) return o->exited ? 1 : 0;
    }
    return 1;   /* ya no hay caja con esa identidad · salio */
}

/* pidfd_send_signal(pidfd, sig, info, flags) · kill sobre el proceso del descriptor.
 * info != NULL con si_code >= 0 hacia otro proceso es EPERM, como rt_sigqueueinfo. */
int64_t lucas_sys_pidfd_send_signal(lucas_state_t *st, uint64_t pidfd, uint64_t sig, uint64_t info, uint64_t flags,
                                    uint64_t _4, uint64_t _5)
{
    (void)_4; (void)_5;
    if (flags != 0) return -(int64_t)LX_EINVAL;
    if ((int64_t)pidfd < 0 || pidfd >= LUCAS_MAX_FDS || (st->fds[pidfd].kind == LUCAS_FD_INVALID && !st->fds[pidfd].is_std))
        return -(int64_t)LX_EBADF;
    if (st->fds[pidfd].kind != LUCAS_FD_PIDFD) return -(int64_t)LX_EBADF;
    int64_t p = *lucas_fd_cursor(st, &st->fds[pidfd]);
    if (info) {
        extern int64_t lucas_sys_rt_sigqueueinfo(lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
        return lucas_sys_rt_sigqueueinfo(st, (uint64_t)p, sig, info, 0, 0, 0);
    }
    return lucas_sys_kill(st, (uint64_t)p, sig, 0, 0, 0, 0);
}

/* ¿`anc` es antepasado de `st` (o el mismo)?  Por la cadena de parent_slot. */
static int box_is_ancestor(const lucas_state_t *anc, const lucas_state_t *st)
{
    for (int hops = 0; st && hops < SOTBOX_MAX_SLOTS; ++hops) {
        if (st == anc) return 1;
        st = (st->parent_slot >= 0) ? sotbox_get_slot(st->parent_slot) : NULL;
    }
    return 0;
}

/* pidfd_getfd(pidfd, targetfd, flags) · duplicar un descriptor de OTRO proceso.  Linux
 * pide PTRACE_MODE_ATTACH_REALCREDS sobre el destino, que con ptrace_scope=1 (el valor
 * de este señuelo) vale para root (CAP_SYS_PTRACE) y para un DESCENDIENTE del que llama;
 * cualquier otro es EPERM.  Antes era EPERM siempre, tambien para root: una diferencia
 * medible (systemd y las herramientas que roban fds lo usan).
 *
 * El nuevo fd comparte la DESCRIPCION (offset, locks OFD) a traves de la tabla global
 * de ofd.c, como un dup entre dos cajas, y lleva O_CLOEXEC como en Linux.  Se duplica
 * todo lo que Linux duplica: archivos del VFS, pipes, /dev/null|zero|urandom, pidfd,
 * timerfd e inotify (objetos globales que el cursor nombra), eventfd y signalfd (el
 * contador y la mascara viven en el cursor compartido; un signalfd lee las señales
 * de QUIEN LEE, como en Linux) y sockets TCP (la conexion lleva cuenta de fds). */
int64_t lucas_sys_pidfd_getfd(lucas_state_t *st, uint64_t pidfd, uint64_t targetfd, uint64_t flags, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_3; (void)_4; (void)_5;
    if (flags != 0) return -(int64_t)LX_EINVAL;
    if ((int64_t)pidfd < 0 || pidfd >= LUCAS_MAX_FDS || st->fds[pidfd].kind != LUCAS_FD_PIDFD) return -(int64_t)LX_EBADF;
    const int64_t key = sotbox_pid_arg_to_key(*lucas_fd_cursor(st, &st->fds[pidfd]));
    lucas_state_t *t = NULL;
    for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i) {
        lucas_state_t *o = sotbox_get_slot(i);
        if (o && !o->exited && (int64_t)o->proc_id == key) { t = o; break; }
    }
    if (!t || lucas_beyond_view(st, t)) return -(int64_t)LX_ESRCH;   /* salio, o es de otra vista */
    if (!lucas_persona_uid0(st) && !box_is_ancestor(st, t)) return -(int64_t)LX_EPERM_;
    if ((int64_t)targetfd < 0 || targetfd >= LUCAS_MAX_FDS) return -(int64_t)LX_EBADF;
    lucas_fd_t *src = &t->fds[targetfd];
    if (src->kind == LUCAS_FD_INVALID && !src->is_std) return -(int64_t)LX_EBADF;
    switch (src->kind) {
        case LUCAS_FD_VFS: case LUCAS_FD_PIPE_READ: case LUCAS_FD_PIPE_WRITE: case LUCAS_FD_NULL:
        case LUCAS_FD_ZERO: case LUCAS_FD_URANDOM: case LUCAS_FD_TIMERFD: case LUCAS_FD_PIDFD:
        case LUCAS_FD_EVENTFD: case LUCAS_FD_SIGNALFD: case LUCAS_FD_INOTIFY:
            break;
        case LUCAS_FD_SOCKET:
            if (src->unix_chan_idx1 || src->unix_listener_idx1 || src->wayland_connected || src->is_netlink) {
                printf("[pidfd] pid=%d pidfd_getfd(fd=%d de pid=%d) · socket AF_UNIX/netlink/wayland: estado por caja · EPERM\n",
                       st->synthetic_pid, (int)targetfd, t->synthetic_pid);
                return -(int64_t)LX_EPERM_;
            }
            break;
        default:
            printf("[pidfd] pid=%d pidfd_getfd(fd=%d de pid=%d) · kind=%d tiene estado por caja · EPERM\n",
                   st->synthetic_pid, (int)targetfd, t->synthetic_pid, (int)src->kind);
            return -(int64_t)LX_EPERM_;
    }
    int fd = -1;
    for (int i = 0; i < lucas_fd_limit(st); ++i)
        if (st->fds[i].kind == LUCAS_FD_INVALID && !st->fds[i].is_std) { fd = i; break; }
    if (fd < 0) return -(int64_t)LX_EMFILE_;
    lucas_fd_t *dst = &st->fds[fd];
    *dst = *src;
    dst->flags |= 02000000 /*O_CLOEXEC*/;
    dst->wl = NULL;
    dst->ofd1 = 0;
    /* la misma descripcion: la entrada global de `t` se referencia desde una ranura de `st` */
    (void)lucas_fd_cursor(t, src);
    if (src->ofd1 != 0 && src->ofd1 <= LUCAS_MAX_FDS && t->ofd_gidx[src->ofd1 - 1]) {
        for (int k = 0; k < LUCAS_MAX_FDS; ++k) {
            if (st->ofd_refs[k] != 0) continue;
            extern void lucas_ofd_global_addref(uint16_t);
            st->ofd_refs[k]   = 1;
            st->ofd_id[k]     = t->ofd_id[src->ofd1 - 1];
            st->ofd_gidx[k]   = t->ofd_gidx[src->ofd1 - 1];
            st->ofd_cursor[k] = *lucas_fd_cursor(t, src);
            lucas_ofd_global_addref(st->ofd_gidx[k]);
            dst->ofd1 = (uint16_t)(k + 1);
            break;
        }
    }
    if (dst->ofd1 == 0) dst->cursor = *lucas_fd_cursor(t, src);   /* sin tabla: copia privada */
    if (src->kind == LUCAS_FD_PIPE_READ && src->pipe)  { extern void lucas_pipe_add_reader(struct lucas_pipe *); lucas_pipe_add_reader(src->pipe); }
    if (src->kind == LUCAS_FD_PIPE_WRITE && src->pipe) { extern void lucas_pipe_add_writer(struct lucas_pipe *); lucas_pipe_add_writer(src->pipe); }
    if (src->kind == LUCAS_FD_SOCKET) { extern void lucas_socket_addref(lucas_fd_t *); lucas_socket_addref(dst); }
    if (src->kind == LUCAS_FD_VFS && src->mount && src->handle && !src->lazy_pinned &&
        src->mount->ops && src->mount->ops->dup_handle) {
        void *dup = src->mount->ops->dup_handle(src->mount->backend_state, src->handle);
        if (dup) dst->handle = dup;                          /* cada caja es dueña de su handle (como fork) */
    }
    printf("[pidfd] pid=%d pidfd_getfd(fd=%d de pid=%d) → fd=%d\n", st->synthetic_pid, (int)targetfd, t->synthetic_pid, fd);
    return (int64_t)fd;
}

/* process_vm_readv/writev(pid, lvec, liovcnt, rvec, riovcnt, flags) · entre dos
 * espacios de direcciones.  Sobre uno mismo es un memcpy por iovecs (un asignador o un
 * GC lo usan asi); sobre otro vale lo mismo que para pidfd_getfd: root, o un antepasado.  Hasta el 2026-12-30 era
 * siempre EPERM, y root no lee EPERM ahi (S-041).  Inexistente o ya terminado, ESRCH. */
struct lx_iovec { uint64_t base, len; };
static int64_t pvm_rw(lucas_state_t *st, uint64_t pid, uint64_t lvec, uint64_t lcnt, uint64_t rvec, uint64_t rcnt,
                      uint64_t flags, int write_remote)
{
    if (flags != 0) return -(int64_t)LX_EINVAL;
    if (lcnt > 1024 || rcnt > 1024) return -(int64_t)LX_EINVAL;
    int64_t p = (int64_t)(int32_t)pid;
    lucas_state_t *t = st;
    if (sotbox_pid_arg_to_synthetic(p) != (int64_t)st->synthetic_pid) {
        const int64_t key = sotbox_pid_arg_to_key(p);
        t = NULL;
        for (int i = 0; i < SOTBOX_MAX_SLOTS && !t; ++i) {
            lucas_state_t *o = sotbox_get_slot(i);
            if (o && !o->exited && (int64_t)o->proc_id == key) t = o;
        }
        if (!t || lucas_beyond_view(st, t)) return -(int64_t)LX_ESRCH;
        if (!lucas_persona_uid0(st) && !box_is_ancestor(st, t)) return -(int64_t)LX_EPERM_;
    }
    if (lcnt == 0 || rcnt == 0) return 0;
    struct lx_iovec li[64], ri[64];
    if (lcnt > 64) lcnt = 64;
    if (rcnt > 64) rcnt = 64;
    if (lucas_copy_from_client(st, (uintptr_t)lvec, li, lcnt * sizeof li[0]) != 0) return -(int64_t)LX_EFAULT;
    if (lucas_copy_from_client(st, (uintptr_t)rvec, ri, rcnt * sizeof ri[0]) != 0) return -(int64_t)LX_EFAULT;
    /* src = local si escribe, remoto si lee */
    lucas_state_t *from = write_remote ? st : t, *to = write_remote ? t : st;
    struct lx_iovec *src = write_remote ? li : ri, *dst = write_remote ? ri : li;
    uint64_t ns = write_remote ? lcnt : rcnt, nd = write_remote ? rcnt : lcnt;
    uint64_t si = 0, di = 0, soff = 0, doff = 0, total = 0;
    uint8_t buf[4096];
    while (si < ns && di < nd) {
        if (soff >= src[si].len) { ++si; soff = 0; continue; }
        if (doff >= dst[di].len) { ++di; doff = 0; continue; }
        uint64_t n = src[si].len - soff;
        if (n > dst[di].len - doff) n = dst[di].len - doff;
        if (n > sizeof buf) n = sizeof buf;
        if (lucas_copy_from_client(from, (uintptr_t)(src[si].base + soff), buf, n) != 0) return total ? (int64_t)total : -(int64_t)LX_EFAULT;
        if (lucas_copy_to_client(to, (uintptr_t)(dst[di].base + doff), buf, n) != 0)   return total ? (int64_t)total : -(int64_t)LX_EFAULT;
        soff += n; doff += n; total += n;
    }
    return (int64_t)total;
}
int64_t lucas_sys_process_vm_readv(lucas_state_t *st, uint64_t pid, uint64_t lvec, uint64_t lcnt, uint64_t rvec, uint64_t rcnt, uint64_t flags)
{ return pvm_rw(st, pid, lvec, lcnt, rvec, rcnt, flags, 0); }
int64_t lucas_sys_process_vm_writev(lucas_state_t *st, uint64_t pid, uint64_t lvec, uint64_t lcnt, uint64_t rvec, uint64_t rcnt, uint64_t flags)
{ return pvm_rw(st, pid, lvec, lcnt, rvec, rcnt, flags, 1); }

/* preadv2/pwritev2(fd, iov, cnt, pos_l, pos_h, flags) · RWF_HIPRI 1 · DSYNC 2 · SYNC 4 ·
 * NOWAIT 8 · APPEND 0x10 · NOAPPEND 0x20.  Otra bandera es EOPNOTSUPP.  Posicion -1 = la
 * del descriptor (readv/writev); las de sincronia son no-op (el almacen escribe en el
 * momento), NOWAIT nunca bloquea sobre un archivo del almacen. */
static int64_t pv2(lucas_state_t *st, uint64_t fd, uint64_t iov, uint64_t cnt, uint64_t pos_l, uint64_t flags, int w)
{
    if (flags & ~(uint64_t)0x3f) return -(int64_t)LX_EOPNOTSUPP;
    if ((int64_t)pos_l == -1) return w ? lucas_sys_writev(st, fd, iov, cnt, 0, 0, 0) : lucas_sys_readv(st, fd, iov, cnt, 0, 0, 0);
    if ((int64_t)pos_l < 0) return -(int64_t)LX_EINVAL;
    return w ? lucas_sys_pwritev(st, fd, iov, cnt, pos_l, 0, 0) : lucas_sys_preadv(st, fd, iov, cnt, pos_l, 0, 0);
}
int64_t lucas_sys_preadv2(lucas_state_t *st, uint64_t fd, uint64_t iov, uint64_t cnt, uint64_t pos_l, uint64_t pos_h, uint64_t flags)
{ (void)pos_h; return pv2(st, fd, iov, cnt, pos_l, flags, 0); }
int64_t lucas_sys_pwritev2(lucas_state_t *st, uint64_t fd, uint64_t iov, uint64_t cnt, uint64_t pos_l, uint64_t pos_h, uint64_t flags)
{ (void)pos_h; return pv2(st, fd, iov, cnt, pos_l, flags, 1); }

/* sync_file_range(fd, off, n, flags) · flags <= 7, rangos no negativos, ESPIPE sobre un pipe */
int64_t lucas_sys_sync_file_range(lucas_state_t *st, uint64_t fd, uint64_t off, uint64_t n, uint64_t flags, uint64_t _4, uint64_t _5)
{
    (void)_4; (void)_5;
    if (!fd_open(st, fd)) return -(int64_t)LX_EBADF;
    if ((int64_t)off < 0 || (int64_t)n < 0 || (flags & ~(uint64_t)7)) return -(int64_t)LX_EINVAL;
    lucas_fd_kind_t k = st->fds[fd].kind;
    if (k == LUCAS_FD_PIPE_READ || k == LUCAS_FD_PIPE_WRITE) return -(int64_t)LX_ESPIPE;
    return 0;
}

/* epoll_pwait2(epfd, events, maxevents, timeout_ts, sigmask, sigsetsize) · el timeout es un timespec (NULL = infinito) */
int64_t lucas_sys_epoll_pwait2(lucas_state_t *st, uint64_t epfd, uint64_t events, uint64_t maxevents, uint64_t ts_v,
                               uint64_t sigmask, uint64_t sigsetsize)
{
    (void)sigmask; (void)sigsetsize;
    int tmo = -1;
    if (ts_v) {
        struct { int64_t s, ns; } ts;
        if (lucas_copy_from_client(st, (uintptr_t)ts_v, &ts, sizeof ts) != 0) return -(int64_t)LX_EFAULT;
        if (ts.s < 0 || ts.ns < 0 || ts.ns >= 1000000000LL) return -(int64_t)LX_EINVAL;
        int64_t ms = ts.s * 1000 + (ts.ns + 999999) / 1000000;
        tmo = ms > 0x7fffffff ? 0x7fffffff : (int)ms;
    }
    return iomux_epoll_wait(st, (int)epfd, (uintptr_t)events, (int)maxevents, tmo);
}
