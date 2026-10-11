/* lucAs · timers POSIX (timer_create y familia) y timerfd · con el modelo de Linux
 *
 * No existian: los seis numeros (222-226, 283/286/287) caian a ENOSYS.  Quien los usa es software comun, no exotico:
 *   · GNU `timeout 5 cmd` arma un timer_create(CLOCK_REALTIME) con SIGALRM y espera al hijo en waitpid; sin el, el
 *     timeout nunca vence (y el fallback a alarm() solo corre si timer_create devuelve ENOSYS, con un ENOSYS en el log);
 *   · glibc implementa SIGEV_THREAD con un hilo auxiliar y SIGEV_THREAD_ID, asi que cualquier timer de libc pasa por aca;
 *   · un timerfd es como un bucle de eventos (systemd, libuv, Rust tokio en algunos modos, Go con epoll) mide el tiempo:
 *     un descriptor legible cada vez que vence, con la cuenta de expiraciones como dato.
 *
 * Dos relojes de vencimiento:
 *   · los de pared (REALTIME, MONOTONIC, BOOTTIME y sus variantes) se guardan en nanosegundos del REALTIME de la caja
 *     (lucas_now_realtime), el mismo que alarm/setitimer (signals.c), y lucas_timers_tick los vence a todos en la misma
 *     pasada.  Un plazo absoluto MONOTONIC/BOOTTIME se rebasa al armar, como hace nanosleep_park;
 *   · CLOCK_PROCESS_CPUTIME_ID / CLOCK_THREAD_CPUTIME_ID se guardan en nanosegundos de CPU CONSUMIDA por la caja
 *     (lucas_cpu_ns, jobctl.c), la misma cuenta que times() y getrusage().  Antes eran EINVAL.
 *
 * Un timerfd es un DESCRIPTOR: la descripcion se comparte por dup y por fork, asi que el objeto vive en una tabla
 * GLOBAL (g_tfd) y el cursor compartido del fd (ofd.c) guarda su indice.  Antes vivia en la tabla por caja y el hijo
 * recibia una COPIA: un settime en uno no movia al otro.  Se libera cuando ningun fd de ninguna caja lo nombra. */
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include "state.h"
#include <orch/sotbox.h>   /* SOTBOX_MAX_SLOTS real: sin esto la copia de respaldo de 8 ganaba y los recorridos de cajas no veian las demas */
#include <lucas/linux_abi.h>
#include <lucas/clock.h>
#include <lucas/syscalls.h>

#define LX_EAGAIN_      11
#define LX_EMFILE_      24
#define LX_ENOMEM_      12
#define NS_PER_SEC      1000000000LL

#define LX_TIMER_ABSTIME_        1
#define LX_TFD_NONBLOCK          0x00000800
#define LX_TFD_CLOEXEC           0x00080000
#define LX_TFD_TIMER_ABSTIME     1
#define LX_TFD_TIMER_CANCEL_ON_SET 2
#define LX_SI_TIMER            (-2)

#define LUCAS_TFD_MAX            64      /* timerfd vivos en todo el sistema */

int lucas_copy_to_client(lucas_state_t *st, uintptr_t dst, const void *src, size_t n);
int lucas_copy_from_client(lucas_state_t *st, uintptr_t src, void *dst, size_t n);
void lucas_signals_queue_with(lucas_state_t *st, int sig, int code, int pid, int uid, int status, int overrun, uint64_t value);
void lucas_signals_wake_parked(lucas_state_t *st, int sig);
int  lucas_sig_default_is_ignore(int sig);
void lucas_proc_terminate_by_signal(lucas_state_t *target, int signo);
int64_t lucas_fdevent_park(lucas_state_t *st, int kind, int fd, uint64_t buf_vaddr, uint64_t count);
int     lucas_fdevent_resume(lucas_state_t *st, int kind, int64_t rc);
int64_t lucas_cpu_ns(const lucas_state_t *st);
extern lucas_state_t *sotbox_get_slot(int i);
struct lucas_pipe;
extern void iomux_check_epoll_waiters(struct lucas_pipe *p);
extern void iomux_check_poll_waiters(struct lucas_pipe *p);
extern void iomux_check_select_waiters(struct lucas_pipe *p);
#ifndef SOTBOX_MAX_SLOTS
#define SOTBOX_MAX_SLOTS 8
#endif

struct lx_itimerspec { int64_t iv_s, iv_ns, v_s, v_ns; };

static lucas_ptimer_t g_tfd[LUCAS_TFD_MAX];   /* los timerfd · indice+1 en el cursor del fd */

static int64_t now_rt_ns(void)   { int64_t s, n; lucas_now_realtime(&s, &n);  return s * NS_PER_SEC + n; }
/* el monotonico TAL COMO LO VE EL INVITADO: el crudo mas el uptime que declara la persona (clock_gettime y el vDSO
 * se lo suman); un plazo absoluto MONOTONIC/BOOTTIME se calculo contra este, no contra el crudo */
int64_t lucas_persona_uptime_offset(void);
static int64_t now_mono_ns(void) { int64_t s, n; lucas_now_monotonic(&s, &n); return (s + lucas_persona_uptime_offset()) * NS_PER_SEC + n; }

/* CLOCK_REALTIME 0 · MONOTONIC 1 · PROCESS_CPUTIME 2 · THREAD_CPUTIME 3 · REALTIME_COARSE 5 · MONOTONIC_COARSE 6 ·
 * BOOTTIME 7 · REALTIME_ALARM 8 · BOOTTIME_ALARM 9 */
static int clock_is_realtime(int c) { return c == 0 || c == 5 || c == 8; }
static int clock_is_cpu(int c)      { return c == 2 || c == 3; }
static int clock_ok_posix(int c)    { return c == 0 || c == 1 || c == 2 || c == 3 || c == 5 || c == 6 || c == 7 || c == 8 || c == 9; }
static int clock_ok_timerfd(int c)  { return c == 0 || c == 1 || c == 7 || c == 8 || c == 9; }

/* El «ahora» del reloj con que se armo `t`: pared (REALTIME de la caja) o CPU de `st`. */
static int64_t timer_now(const lucas_state_t *st, const lucas_ptimer_t *t)
{
    return t->cpu_clock ? lucas_cpu_ns(st) : now_rt_ns();
}

static int64_t deadline_from(const lucas_ptimer_t *t, int absolute, int64_t value_ns, int64_t now)
{
    if (!absolute) return now + value_ns;
    if (t->cpu_clock || clock_is_realtime(t->clockid)) return value_ns;
    return now + (value_ns - now_mono_ns());       /* rebase monotonico → realtime */
}

static int64_t remaining_ns(const lucas_ptimer_t *t, int64_t now)
{
    if (!t->deadline_ns) return 0;
    int64_t left = t->deadline_ns - now;
    return left > 0 ? left : 0;
}

static void itimerspec_fill(struct lx_itimerspec *o, const lucas_ptimer_t *t, int64_t now)
{
    int64_t left = remaining_ns(t, now);
    /* Un timer armado al que le queda menos de 1 ns se informa como 1 ns, no como 0 (0 = desarmado). */
    if (t->deadline_ns && left == 0) left = 1;
    o->v_s = left / NS_PER_SEC;           o->v_ns = left % NS_PER_SEC;
    o->iv_s = t->interval_ns / NS_PER_SEC; o->iv_ns = t->interval_ns % NS_PER_SEC;
}

static int itimerspec_read(lucas_state_t *st, uint64_t vaddr, struct lx_itimerspec *o)
{
    if (!vaddr || lucas_copy_from_client(st, (uintptr_t)vaddr, o, sizeof(*o)) != 0) return -(int)LX_EFAULT;
    if (o->v_s < 0 || o->iv_s < 0 || o->v_ns < 0 || o->v_ns >= NS_PER_SEC || o->iv_ns < 0 || o->iv_ns >= NS_PER_SEC)
        return -(int)LX_EINVAL;
    return 0;
}

static int slot_alloc(lucas_state_t *st)
{
    for (int i = 0; i < LUCAS_PTIMERS_MAX; ++i)
        if (!st->ptimers[i].in_use) { memset(&st->ptimers[i], 0, sizeof(st->ptimers[i])); st->ptimers[i].in_use = 1; return i; }
    return -1;
}

/* Arma o desarma; devuelve 0.  `old` recibe lo que habia. */
static int64_t settime_core(lucas_state_t *st, lucas_ptimer_t *t, int absolute, uint64_t new_v, uint64_t old_v)
{
    struct lx_itimerspec nv;
    int e = itimerspec_read(st, new_v, &nv);
    if (e) return (int64_t)e;
    const int64_t now = timer_now(st, t);
    if (old_v) {
        struct lx_itimerspec ov; itimerspec_fill(&ov, t, now);
        if (lucas_copy_to_client(st, (uintptr_t)old_v, &ov, sizeof(ov)) != 0) return -(int64_t)LX_EFAULT;
    }
    const int64_t value_ns = nv.v_s * NS_PER_SEC + nv.v_ns;
    t->interval_ns = nv.iv_s * NS_PER_SEC + nv.iv_ns;
    t->overrun     = 0;
    t->expirations = 0;      /* timerfd_settime borra la cuenta; un timer POSIX no la tiene */
    if (value_ns == 0) { t->deadline_ns = 0; t->interval_ns = 0; return 0; }
    t->deadline_ns = deadline_from(t, absolute, value_ns, now);
    if (t->deadline_ns <= 0) t->deadline_ns = 1;   /* un absoluto en el pasado vence en el proximo tick */
    return 0;
}

/* === timer_create y familia ============================================= */

static lucas_ptimer_t *posix_timer(lucas_state_t *st, uint64_t id)
{
    if ((int64_t)id < 0 || id >= LUCAS_PTIMERS_MAX) return NULL;
    lucas_ptimer_t *t = &st->ptimers[id];
    return t->in_use ? t : NULL;
}

/* timer_create(clockid, sevp, timerid) · struct sigevent: sigev_value@0 (8) sigev_signo@8 sigev_notify@12 _tid@16 */
int64_t lucas_sys_timer_create(lucas_state_t *st, uint64_t clockid, uint64_t sevp, uint64_t timerid_v,
                               uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_3; (void)_4; (void)_5;
    if (!clock_ok_posix((int)clockid)) return -(int64_t)LX_EINVAL;
    uint64_t value = 0; int32_t signo = 14 /*SIGALRM*/, notify = LUCAS_PTIMER_NOTIFY_SIGNAL, tid = 0;
    if (sevp) {
        uint8_t se[64];
        if (lucas_copy_from_client(st, (uintptr_t)sevp, se, sizeof(se)) != 0) return -(int64_t)LX_EFAULT;
        memcpy(&value, se + 0, 8); memcpy(&signo, se + 8, 4); memcpy(&notify, se + 12, 4); memcpy(&tid, se + 16, 4);
        if (notify != LUCAS_PTIMER_NOTIFY_SIGNAL && notify != LUCAS_PTIMER_NOTIFY_NONE && notify != LUCAS_PTIMER_NOTIFY_THREAD_ID)
            return -(int64_t)LX_EINVAL;       /* SIGEV_THREAD (2) nunca llega al nucleo: glibc lo traduce */
        if (notify != LUCAS_PTIMER_NOTIFY_NONE && (signo < 1 || signo > 64)) return -(int64_t)LX_EINVAL;
        if (notify == LUCAS_PTIMER_NOTIFY_THREAD_ID && tid <= 0) return -(int64_t)LX_EINVAL;
    }
    int i = slot_alloc(st);
    if (i < 0) return -(int64_t)LX_EAGAIN_;    /* Linux: EAGAIN cuando se agota la estructura del nucleo */
    lucas_ptimer_t *t = &st->ptimers[i];
    t->clockid = (uint8_t)clockid; t->notify = (uint8_t)notify; t->signo = signo; t->tid = tid;
    t->cpu_clock = (uint8_t)clock_is_cpu((int)clockid);
    t->value = sevp ? value : (uint64_t)i;    /* sin sigevent, si_value = el timerid */
    int32_t id = i;
    if (!timerid_v || lucas_copy_to_client(st, (uintptr_t)timerid_v, &id, sizeof(id)) != 0) {
        t->in_use = 0; return -(int64_t)LX_EFAULT;
    }
    printf("[timers] pid=%d timer_create clock=%d notify=%d signo=%d → id=%d%s\n",
           st->synthetic_pid, (int)clockid, notify, signo, id, t->cpu_clock ? " (reloj de CPU)" : "");
    return 0;
}

int64_t lucas_sys_timer_settime(lucas_state_t *st, uint64_t id, uint64_t flags, uint64_t new_v, uint64_t old_v,
                                uint64_t _4, uint64_t _5)
{
    (void)_4; (void)_5;
    lucas_ptimer_t *t = posix_timer(st, id);
    if (!t) return -(int64_t)LX_EINVAL;
    if (flags & ~(uint64_t)LX_TIMER_ABSTIME_) return -(int64_t)LX_EINVAL;
    return settime_core(st, t, (flags & LX_TIMER_ABSTIME_) != 0, new_v, old_v);
}

int64_t lucas_sys_timer_gettime(lucas_state_t *st, uint64_t id, uint64_t cur_v, uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_2; (void)_3; (void)_4; (void)_5;
    lucas_ptimer_t *t = posix_timer(st, id);
    if (!t) return -(int64_t)LX_EINVAL;
    struct lx_itimerspec o; itimerspec_fill(&o, t, timer_now(st, t));
    if (!cur_v || lucas_copy_to_client(st, (uintptr_t)cur_v, &o, sizeof(o)) != 0) return -(int64_t)LX_EFAULT;
    return 0;
}

int64_t lucas_sys_timer_getoverrun(lucas_state_t *st, uint64_t id, uint64_t _1, uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_1; (void)_2; (void)_3; (void)_4; (void)_5;
    lucas_ptimer_t *t = posix_timer(st, id);
    if (!t) return -(int64_t)LX_EINVAL;
    return (int64_t)t->overrun;
}

int64_t lucas_sys_timer_delete(lucas_state_t *st, uint64_t id, uint64_t _1, uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_1; (void)_2; (void)_3; (void)_4; (void)_5;
    lucas_ptimer_t *t = posix_timer(st, id);
    if (!t) return -(int64_t)LX_EINVAL;
    memset(t, 0, sizeof(*t));
    return 0;
}

/* === timerfd ============================================================ */

/* El objeto global que nombra el fd (o NULL si el fd no es un timerfd vivo). */
static lucas_ptimer_t *timerfd_of(lucas_state_t *st, uint64_t fd, lucas_fd_t **ep)
{
    if ((int64_t)fd < 0 || fd >= LUCAS_MAX_FDS) return NULL;
    lucas_fd_t *e = &st->fds[fd];
    if (e->kind != LUCAS_FD_TIMERFD) return NULL;
    int64_t idx1 = *lucas_fd_cursor(st, e);
    if (idx1 <= 0 || idx1 > LUCAS_TFD_MAX) return NULL;
    if (ep) *ep = e;
    lucas_ptimer_t *t = &g_tfd[idx1 - 1];
    return t->in_use ? t : NULL;
}

static int64_t timerfd_idx1_peek(const lucas_state_t *st, const lucas_fd_t *e)
{
    int64_t idx1 = *lucas_fd_cursor_peek(st, e);
    return (idx1 > 0 && idx1 <= LUCAS_TFD_MAX) ? idx1 : 0;
}

/* ¿Algun fd de alguna caja (salvo `except_st`/`except_fd`) nombra al objeto idx1? */
static int timerfd_named_elsewhere(int64_t idx1, const lucas_state_t *except_st, int except_fd)
{
    for (int s = 0; s < SOTBOX_MAX_SLOTS; ++s) {
        const lucas_state_t *o = sotbox_get_slot(s);
        if (!o) continue;
        for (int i = 0; i < LUCAS_MAX_FDS; ++i) {
            if (o == except_st && i == except_fd) continue;
            if (o->fds[i].kind != LUCAS_FD_TIMERFD) continue;
            if (timerfd_idx1_peek(o, &o->fds[i]) == idx1) return 1;
        }
    }
    return 0;
}

int64_t lucas_sys_timerfd_create(lucas_state_t *st, uint64_t clockid, uint64_t flags, uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_2; (void)_3; (void)_4; (void)_5;
    if (!clock_ok_timerfd((int)clockid)) return -(int64_t)LX_EINVAL;
    if (flags & ~(uint64_t)(LX_TFD_NONBLOCK | LX_TFD_CLOEXEC)) return -(int64_t)LX_EINVAL;
    int fd = -1;
    for (int i = 3; i < lucas_fd_limit(st); ++i)
        if (st->fds[i].kind == LUCAS_FD_INVALID && !st->fds[i].is_std) { fd = i; break; }
    if (fd < 0) return -(int64_t)LX_EMFILE_;
    int ti = -1;
    for (int i = 0; i < LUCAS_TFD_MAX; ++i) if (!g_tfd[i].in_use) { ti = i; break; }
    if (ti < 0) return -(int64_t)LX_ENOMEM_;
    lucas_ptimer_t *t = &g_tfd[ti];
    memset(t, 0, sizeof(*t));
    t->in_use = 1; t->clockid = (uint8_t)clockid; t->notify = LUCAS_PTIMER_NOTIFY_TIMERFD;
    lucas_fd_t *e = &st->fds[fd];
    memset(e, 0, sizeof(*e));
    e->kind  = LUCAS_FD_TIMERFD;
    e->flags = (int)(flags & LX_TFD_CLOEXEC);
    if (flags & LX_TFD_NONBLOCK) e->flags |= 04000;
    *lucas_fd_cursor(st, e) = (int64_t)ti + 1;   /* en la DESCRIPCION: dup y fork lo comparten */
    printf("[timers] pid=%d timerfd_create clock=%d → fd=%d (timerfd global %d)\n", st->synthetic_pid, (int)clockid, fd, ti);
    return (int64_t)fd;
}

int64_t lucas_sys_timerfd_settime(lucas_state_t *st, uint64_t fd, uint64_t flags, uint64_t new_v, uint64_t old_v,
                                  uint64_t _4, uint64_t _5)
{
    (void)_4; (void)_5;
    if ((int64_t)fd < 0 || fd >= LUCAS_MAX_FDS || (st->fds[fd].kind == LUCAS_FD_INVALID && !st->fds[fd].is_std))
        return -(int64_t)LX_EBADF;
    lucas_ptimer_t *t = timerfd_of(st, fd, NULL);
    if (!t) return -(int64_t)LX_EINVAL;
    if (flags & ~(uint64_t)(LX_TFD_TIMER_ABSTIME | LX_TFD_TIMER_CANCEL_ON_SET)) return -(int64_t)LX_EINVAL;
    t->cancel_on_set = (flags & LX_TFD_TIMER_CANCEL_ON_SET) != 0;
    int64_t rc = settime_core(st, t, (flags & LX_TFD_TIMER_ABSTIME) != 0, new_v, old_v);
    printf("[timers] pid=%d timerfd_settime fd=%d (global %d) deadline=%lld interval=%lld rc=%ld\n", st->synthetic_pid, (int)fd,
           (int)(t - g_tfd), (long long)t->deadline_ns, (long long)t->interval_ns, (long)rc);
    return rc;
}

int64_t lucas_sys_timerfd_gettime(lucas_state_t *st, uint64_t fd, uint64_t cur_v, uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_2; (void)_3; (void)_4; (void)_5;
    if ((int64_t)fd < 0 || fd >= LUCAS_MAX_FDS || (st->fds[fd].kind == LUCAS_FD_INVALID && !st->fds[fd].is_std))
        return -(int64_t)LX_EBADF;
    lucas_ptimer_t *t = timerfd_of(st, fd, NULL);
    if (!t) return -(int64_t)LX_EINVAL;
    struct lx_itimerspec o; itimerspec_fill(&o, t, now_rt_ns());
    if (!cur_v || lucas_copy_to_client(st, (uintptr_t)cur_v, &o, sizeof(o)) != 0) return -(int64_t)LX_EFAULT;
    return 0;
}

/* Legible para poll/epoll cuando hay expiraciones sin leer. */
int lucas_timerfd_readable(const lucas_state_t *st, int fd)
{
    if (!st || fd < 0 || fd >= LUCAS_MAX_FDS) return 0;
    const lucas_fd_t *e = &st->fds[fd];
    if (e->kind != LUCAS_FD_TIMERFD) return 0;
    int64_t idx1 = timerfd_idx1_peek(st, e);
    return idx1 && g_tfd[idx1 - 1].in_use && g_tfd[idx1 - 1].expirations != 0;
}

/* read(2) · 8 bytes con la cuenta de expiraciones desde la ultima lectura (o el ultimo settime).
 * Menos de 8 bytes de buffer es EINVAL; sin expiraciones, EAGAIN con O_NONBLOCK o un park. */
int64_t lucas_timerfd_read(lucas_state_t *st, lucas_fd_t *e, int fd, uint64_t buf_vaddr, uint64_t count)
{
    if (count < 8) return -(int64_t)LX_EINVAL;
    lucas_ptimer_t *t = timerfd_of(st, (uint64_t)fd, NULL);
    if (!t) return -(int64_t)LX_EBADF;
    if (t->expirations == 0) {
        if (e->flags & 04000) return -(int64_t)LX_EAGAIN_;
        return lucas_fdevent_park(st, LUCAS_PARK_TIMERFD, fd, buf_vaddr, count);
    }
    uint64_t v = t->expirations;
    if (lucas_copy_to_client(st, (uintptr_t)buf_vaddr, &v, sizeof(v)) != 0) return -(int64_t)LX_EFAULT;
    t->expirations = 0;
    return 8;
}

/* close(2) · el objeto se libera cuando ningun fd de ninguna caja lo nombra (dup, fork, pidfd_getfd) */
void lucas_timerfd_close(lucas_state_t *st, lucas_fd_t *e, int fd)
{
    int64_t idx1 = timerfd_idx1_peek(st, e);
    if (!idx1) return;
    if (timerfd_named_elsewhere(idx1, st, fd)) return;
    printf("[timers] pid=%d close fd=%d · timerfd global %d liberado\n", st->synthetic_pid, fd, (int)(idx1 - 1));
    memset(&g_tfd[idx1 - 1], 0, sizeof(g_tfd[0]));
}

/* desmontaje de la caja (close no corrio para sus fds) · ANTES de soltar las descripciones */
void lucas_timerfd_box_teardown(lucas_state_t *st)
{
    for (int i = 0; i < LUCAS_MAX_FDS; ++i) {
        if (st->fds[i].kind != LUCAS_FD_TIMERFD) continue;
        int64_t idx1 = timerfd_idx1_peek(st, &st->fds[i]);
        if (!idx1) continue;
        if (!timerfd_named_elsewhere(idx1, st, -1)) memset(&g_tfd[idx1 - 1], 0, sizeof(g_tfd[0]));
    }
}

/* fork(2) y execve(2): los timers POSIX no se heredan (un timerfd si: es un descriptor, y ya no vive aca). */
void lucas_ptimers_drop_posix(lucas_state_t *st)
{
    for (int i = 0; i < LUCAS_PTIMERS_MAX; ++i)
        if (st->ptimers[i].in_use) memset(&st->ptimers[i], 0, sizeof(st->ptimers[i]));
}

/* === el tick ============================================================
 * Lo llama lucas_timers_tick (signals.c) en cada vuelta del fault loop, con el
 * `now` que ya leyo si lo leyo.  Un timer vencido: cuenta las expiraciones que
 * entraron (1 + las que se perdieron si es periodico), avanza o desarma, y:
 *   SIGNAL/THREAD_ID · encola su señal con si_code=SI_TIMER (tid, overrun, value) y
 *                      despierta el park que haya; con accion por defecto TERMINAR
 *                      y sin handler, el proceso muere, como en Linux;
 *   TIMERFD          · suma a las expiraciones y sirve el read() parkeado (en la caja
 *                      que sea: el objeto es global) o avisa a poll/epoll/select. */
static uint64_t expire(lucas_ptimer_t *t, int64_t now)
{
    uint64_t n = 1;
    if (t->interval_ns > 0) {
        int64_t late = now - t->deadline_ns;
        n += (uint64_t)(late / t->interval_ns);
        t->deadline_ns += (int64_t)n * t->interval_ns;
    } else {
        t->deadline_ns = 0;
    }
    t->overrun = (uint32_t)(n - 1);
    return n;
}

void lucas_ptimers_tick(int64_t now, int have_now)
{
    /* timers POSIX · por caja */
    for (int s = 0; s < SOTBOX_MAX_SLOTS; ++s) {
        lucas_state_t *st = sotbox_get_slot(s);
        if (!st || st->exited) continue;
        int64_t cpu = -1;
        for (int i = 0; i < LUCAS_PTIMERS_MAX; ++i) {
            lucas_ptimer_t *t = &st->ptimers[i];
            if (!t->in_use || t->deadline_ns == 0) continue;
            int64_t tnow;
            if (t->cpu_clock) { if (cpu < 0) cpu = lucas_cpu_ns(st); tnow = cpu; }
            else { if (!have_now) { now = now_rt_ns(); have_now = 1; } tnow = now; }
            if (tnow < t->deadline_ns) continue;
            (void)expire(t, tnow);
            if (t->notify == LUCAS_PTIMER_NOTIFY_NONE) continue;
            const int sig = t->signo;
            uint64_t h = st->signal_handlers[sig - 1];
            if (h == 1 /*SIG_IGN*/) continue;
            if (h == 0 /*SIG_DFL*/) {
                if (lucas_sig_default_is_ignore(sig)) continue;
                printf("[timers] pid=%d timer %d vencio con sig=%d sin handler · termina\n", st->synthetic_pid, i, sig);
                lucas_proc_terminate_by_signal(st, sig);
                break;
            }
            lucas_signals_queue_with(st, sig, LX_SI_TIMER, i, (int)t->overrun, 0, (int)t->overrun, t->value);
            lucas_signals_wake_parked(st, sig);
        }
    }
    /* timerfd · globales */
    for (int k = 0; k < LUCAS_TFD_MAX; ++k) {
        lucas_ptimer_t *t = &g_tfd[k];
        if (!t->in_use || t->deadline_ns == 0) continue;
        if (!have_now) { now = now_rt_ns(); have_now = 1; }
        if (now < t->deadline_ns) continue;
        t->expirations += expire(t, now);
        /* El read() parkeado sobre este objeto que llego PRIMERO (fdevent_wait_seq) se lleva la cuenta;
         * los demas siguen esperando la proxima expiracion, como en la cola FIFO de Linux. */
        lucas_state_t *best = NULL;
        for (int s = 0; s < SOTBOX_MAX_SLOTS; ++s) {
            lucas_state_t *st = sotbox_get_slot(s);
            if (!st || st->exited || st->fdevent_wait_fd < 0 || st->fdevent_wait_fd >= LUCAS_MAX_FDS) continue;
            if (timerfd_of(st, (uint64_t)st->fdevent_wait_fd, NULL) != t) continue;
            if (lucas_park_find(st, LUCAS_PARK_TIMERFD) < 0) continue;
            if (!best || st->fdevent_wait_seq < best->fdevent_wait_seq) best = st;
        }
        int served = 0;
        if (best) {
            uint64_t v = t->expirations;
            int64_t rc = (lucas_copy_to_client(best, (uintptr_t)best->fdevent_wait_buf_vaddr, &v, sizeof(v)) == 0)
                       ? 8 : -(int64_t)LX_EFAULT;
            if (lucas_fdevent_resume(best, LUCAS_PARK_TIMERFD, rc)) { t->expirations = 0; served = 1; }
        }
        if (!served) { iomux_check_poll_waiters(NULL); iomux_check_epoll_waiters(NULL); iomux_check_select_waiters(NULL); }
    }
}
