/* abi_probe · señales entre procesos, esperas de señal, timers, timerfd, pidfd, waitid, inotify, signalfd, timeouts
 * de poll/epoll/select, parada/continuacion (SIGSTOP/SIGCONT con wait4/waitid/SIGCHLD), señales a un bucle sin
 * syscalls, timerfd compartido por fork, pidfd_getfd y CPU consumida, medidos con syscalls CRUDAS (sin libc) para que
 * el mismo binario corra en el Linux anfitrion y dentro del señuelo, y el gate (tools/lucas-abi-probe-gate.py) compare
 * las dos salidas linea por linea.
 *
 * Cada comprobacion imprime `CHECK <nombre> <valor>`; el valor tiene que ser IDENTICO en los dos lados.  Lo que no
 * puede ser identico (un pid, un tiempo) se reduce a un hecho (pidok=1, timed=1).  Termina con `DONE`.
 *
 *   cc -O2 -static -nostdlib -no-pie -fno-stack-protector -fno-asynchronous-unwind-tables -ffreestanding -o abiprobe abi_probe.c
 *   ./abiprobe /ruta/al/propio/abiprobe        (el primer argumento es su propia ruta: hace falta para el exec)
 */
typedef unsigned long u64; typedef long i64; typedef unsigned int u32; typedef int i32; typedef unsigned char u8;

static i64 sc(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f)
{
    i64 ret;
    register i64 r10 __asm__("r10") = d;
    register i64 r8  __asm__("r8")  = e;
    register i64 r9  __asm__("r9")  = f;
    __asm__ volatile ("syscall" : "=a"(ret) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return ret;
}
#define S0(n) sc(n,0,0,0,0,0,0)
#define S1(n,a) sc(n,(i64)(a),0,0,0,0,0)
#define S2(n,a,b) sc(n,(i64)(a),(i64)(b),0,0,0,0)
#define S3(n,a,b,c) sc(n,(i64)(a),(i64)(b),(i64)(c),0,0,0)
#define S4(n,a,b,c,d) sc(n,(i64)(a),(i64)(b),(i64)(c),(i64)(d),0,0)
#define S5(n,a,b,c,d,e) sc(n,(i64)(a),(i64)(b),(i64)(c),(i64)(d),(i64)(e),0)
#define S6(n,a,b,c,d,e,f) sc(n,(i64)(a),(i64)(b),(i64)(c),(i64)(d),(i64)(e),(i64)(f))

enum { N_read=0, N_write=1, N_open=2, N_close=3, N_poll=7, N_rt_sigaction=13, N_rt_sigprocmask=14, N_pwritev2=328,
       N_pipe=22, N_select=23, N_nanosleep=35, N_getpid=39, N_fork=57, N_execve=59, N_exit=60, N_wait4=61, N_kill=62,
       N_rt_sigpending=127, N_rt_sigqueueinfo=129, N_rt_sigsuspend=130, N_getppid=110, N_pause=34, N_unlink=87, N_mkdir=83, N_rmdir=84,
       N_timer_create=222, N_timer_settime=223, N_timer_gettime=224, N_timer_getoverrun=225, N_timer_delete=226,
       N_clock_gettime=228, N_epoll_create1=291, N_epoll_ctl=233, N_epoll_wait=232, N_epoll_pwait2=441, N_ppoll=271,
       N_inotify_init1=294, N_inotify_add_watch=254, N_inotify_rm_watch=255, N_signalfd4=289, N_timerfd_create=283,
       N_timerfd_settime=286, N_timerfd_gettime=287, N_waitid=247, N_pidfd_open=434, N_pidfd_send_signal=424,
       N_process_vm_readv=310, N_process_vm_writev=311, N_recvmsg=47, N_preadv2=327, N_sync_file_range=277, N_exit_group=231,
       N_dup=32, N_getitimer=36, N_setitimer=38, N_link=86, N_symlink=88, N_chown=92, N_getrusage=98,
       N_times=100, N_getuid=102, N_getgid=104, N_rename=82, N_utimensat=280, N_pidfd_getfd=438,
       N_eventfd2=290, N_socket=41, N_dup2=33, N_clock_nanosleep=230, N_futex=202, N_arch_prctl=158, N_mprotect=10 };

/* ---- salida ------------------------------------------------------------ */
static char obuf[4096]; static int olen;
static void oflush(void) { if (olen) { (void)S3(N_write, 1, obuf, olen); olen = 0; } }
static void outs(const char *s) { while (*s) { if (olen == (int)sizeof obuf) oflush(); obuf[olen++] = *s++; } }
static void outd(i64 v) { char t[24]; int i = 23; t[i] = 0; int neg = v < 0; u64 u = neg ? (u64)(-v) : (u64)v;
    do { t[--i] = (char)('0' + u % 10); u /= 10; } while (u); if (neg) t[--i] = '-'; outs(t + i); }
static void outx(u64 v) { char t[20]; int i = 19; t[i] = 0; do { t[--i] = "0123456789abcdef"[v & 15]; v >>= 4; } while (v); outs("0x"); outs(t + i); }
static void check(const char *name) { outs("CHECK "); outs(name); outs(" "); }
static void endl(void) { outs("\n"); oflush(); }
static void errname(i64 rc) {
    switch (-rc) { case 4: outs("EINTR"); break; case 11: outs("EAGAIN"); break; case 22: outs("EINVAL"); break;
        case 3: outs("ESRCH"); break; case 1: outs("EPERM"); break; case 2: outs("ENOENT"); break; case 9: outs("EBADF"); break;
        case 10: outs("ECHILD"); break; case 110: outs("ETIMEDOUT"); break; case 29: outs("ESPIPE"); break; case 95: outs("EOPNOTSUPP"); break; case 38: outs("ENOSYS"); break;
        default: if (rc < 0) { outs("E"); outd(-rc); } else outd(rc); }
}

static void *memset_(void *d, int c, u64 n) { u8 *p = d; while (n--) *p++ = (u8)c; return d; }
void *memset(void *d, int c, u64 n) { return memset_(d, c, n); }
void *memcpy(void *d, const void *s, u64 n) { u8 *p = d; const u8 *q = s; while (n--) *p++ = *q++; return d; }
static int streq(const char *a, const char *b) { while (*a && *a == *b) { a++; b++; } return *a == *b; }

/* ---- tiempo ------------------------------------------------------------ */
struct ts { i64 s, ns; };
static i64 now_ms(void) { struct ts t; (void)S2(N_clock_gettime, 1, &t); return t.s * 1000 + t.ns / 1000000; }
static void sleep_ms(i64 ms) { struct ts t = { ms / 1000, (ms % 1000) * 1000000 }; (void)S2(N_nanosleep, &t, 0); }

/* ---- señales ----------------------------------------------------------- */
struct ksa { void (*h)(int, void *, void *); u64 flags; void (*restorer)(void); u64 mask; };
#define SA_SIGINFO 4u
#define SA_RESTORER 0x04000000u
#define SA_RESTART 0x10000000u
extern void sig_restorer(void);
__asm__(".text\n.global sig_restorer\nsig_restorer:\n mov $15, %eax\n syscall\n");

static volatile int g_ran, g_sig, g_code, g_pid, g_status; static volatile u64 g_value;
static void handler(int sig, void *info_, void *uc)
{
    (void)uc;
    u8 *info = info_;
    i32 v;
    g_ran++; g_sig = sig;
    memcpy(&v, info + 8, 4);  g_code = v;
    memcpy(&v, info + 16, 4); g_pid = v;
    memcpy(&v, info + 24, 4); g_status = v;
    memcpy((void *)&g_value, info + 24, 8);
}
static void install(int sig, int restart)
{
    struct ksa sa; memset(&sa, 0, sizeof sa);
    sa.h = handler; sa.flags = SA_SIGINFO | SA_RESTORER | (restart ? SA_RESTART : 0); sa.restorer = sig_restorer;
    (void)S4(N_rt_sigaction, sig, &sa, 0, 8);
}
static void set_disp(int sig, u64 h)
{
    struct ksa sa; memset(&sa, 0, sizeof sa);
    sa.h = (void (*)(int, void *, void *))h; sa.flags = SA_RESTORER; sa.restorer = sig_restorer;
    (void)S4(N_rt_sigaction, sig, &sa, 0, 8);
}
static u64 query_disp(int sig) { struct ksa o; memset(&o, 0, sizeof o); (void)S4(N_rt_sigaction, sig, 0, &o, 8); return (u64)o.h; }
static void block(int sig, int on) { u64 m = 1ull << (sig - 1); (void)S4(N_rt_sigprocmask, on ? 0 : 1, &m, 0, 8); }
static u64 curmask(void) { u64 m = 0; (void)S4(N_rt_sigprocmask, 0, 0, &m, 8); return m; }
static void reset(void) { g_ran = 0; g_sig = 0; g_code = 0; g_pid = 0; g_status = 0; g_value = 0; }

static i64 my_pid; static const char *my_path;

/* ---- hijos ------------------------------------------------------------- */
/* flags: 1 = ignorar SIGTERM · 2 = SIGUSR1 a SIG_DFL (el hijo hereda los handlers del padre) */
static i64 spawn_sleep_exit(i64 ms, int code, int flags)
{
    i64 p = S0(N_fork);
    if (p == 0) {
        if (flags & 1) set_disp(15, 1);
        if (flags & 2) set_disp(10, 0);
        i64 end = now_ms() + ms;
        while (now_ms() < end) sleep_ms(20);
        (void)S1(N_exit_group, code);
    }
    return p;
}
static i64 wait_status(i64 pid, int nohang, i64 *rc_out)
{
    i32 st = -1;
    i64 rc = S4(N_wait4, pid, &st, nohang ? 1 : 0, 0);
    if (rc_out) *rc_out = rc;
    return st;
}

/* ---- timers ------------------------------------------------------------ */
struct itspec { i64 is, ins, vs, vns; };
static i64 arm_posix(i32 *id, i64 ms)
{
    i64 r = S3(N_timer_create, 0, 0, id);
    if (r) return r;
    struct itspec it = { 0, 0, ms / 1000, (ms % 1000) * 1000000 };
    return S4(N_timer_settime, *id, 0, &it, 0);
}

/* ====================================================================== */
static void t_sig_self(void)
{
    reset(); install(10, 0);
    (void)S2(N_kill, my_pid, 10);
    check("sig-self-handler"); outs("ran="); outd(g_ran); outs(" code="); outd(g_code); outs(" pidok="); outd(g_pid == my_pid); endl();
}
static void t_sigqueue(void)
{
    reset(); install(12, 0);
    u8 info[128]; memset(info, 0, sizeof info);
    i32 v = 12; memcpy(info + 0, &v, 4); v = -1; memcpy(info + 8, &v, 4); u64 val = 4660; memcpy(info + 24, &val, 8);
    i64 rc = S3(N_rt_sigqueueinfo, my_pid, 12, info);
    check("sigqueue-value"); outs("rc="); errname(rc); outs(" ran="); outd(g_ran); outs(" code="); outd(g_code); outs(" value="); outd((i64)g_value); endl();
    /* fabricar un si_code del nucleo para OTRO proceso es EPERM */
    v = 0; memcpy(info + 8, &v, 4);
    rc = S3(N_rt_sigqueueinfo, S0(N_getppid), 12, info);
    check("sigqueue-forge-other"); errname(rc); endl();
}
static void t_sigpending_suspend(void)
{
    reset(); install(10, 0);
    block(10, 1);
    (void)S2(N_kill, my_pid, 10);
    u64 pend = 0; (void)S2(N_rt_sigpending, &pend, 8);
    int pending = (pend >> 9) & 1, ran_blocked = g_ran;
    u64 empty = 0;
    i64 rc = S2(N_rt_sigsuspend, &empty, 8);
    u64 after = curmask();
    check("sigpending-suspend"); outs("pending="); outd(pending); outs(" ran_while_blocked="); outd(ran_blocked);
    outs(" suspend="); errname(rc); outs(" ran="); outd(g_ran); outs(" mask_restored="); outd((after >> 9) & 1); endl();
    block(10, 0);
}
static void t_pause_child(void)
{
    reset(); install(10, 0);
    i64 p = S0(N_fork);
    if (p == 0) { sleep_ms(100); (void)S2(N_kill, S0(N_getppid), 10); (void)S1(N_exit_group, 0); }
    i64 rc = S0(N_pause);
    i64 st = wait_status(p, 0, 0);
    check("pause-child-signal"); outs("pause="); errname(rc); outs(" ran="); outd(g_ran); outs(" pidok="); outd(g_pid == p); outs(" child="); outd(st); endl();
}
static void t_sigchld(void)
{
    reset(); install(17, 0);
    i64 p = spawn_sleep_exit(50, 7, 0);
    i64 rc = S0(N_pause);
    i64 st = wait_status(p, 0, 0);
    check("sigchld"); outs("pause="); errname(rc); outs(" code="); outd(g_code); outs(" status="); outd(g_status);
    outs(" pidok="); outd(g_pid == p); outs(" wstatus="); outd(st); endl();
    set_disp(17, 0);
}
static void t_kill_ignored(void)
{
    i64 p = spawn_sleep_exit(1500, 0, 1);
    sleep_ms(100);
    (void)S2(N_kill, p, 15);
    sleep_ms(150);
    i64 rc; (void)wait_status(p, 1, &rc);
    int alive = rc == 0;
    (void)S2(N_kill, p, 9);
    i64 st = wait_status(p, 0, 0);
    check("kill-ignored-survives"); outs("alive_after_term="); outd(alive); outs(" sig="); outd(st & 0x7f); endl();
}
static void step(const char *s) { outs("# "); outs(s); outs("\n"); oflush(); }
static void t_kill_default(void)
{
    step("kill-default: fork");
    i64 p = spawn_sleep_exit(1500, 0, 2);
    step("kill-default: sleep");
    sleep_ms(100);
    step("kill-default: kill");
    (void)S2(N_kill, p, 10);
    step("kill-default: wait4");
    i64 st = wait_status(p, 0, 0);
    check("kill-default-terminates"); outs("sig="); outd(st & 0x7f); outs(" exited="); outd((st & 0x7f) == 0); endl();
}
static void t_kill_zero_esrch(void)
{
    i64 a = S2(N_kill, my_pid, 0), b = S2(N_kill, 999999, 0);
    check("kill-probe"); outs("self="); errname(a); outs(" nobody="); errname(b); endl();
}
static void t_timer_posix(void)
{
    reset(); install(14, 0);
    i32 id = -1;
    i64 c = arm_posix(&id, 50);
    struct itspec cur; memset(&cur, 0, sizeof cur);
    (void)S2(N_timer_gettime, id, &cur);
    int armed = cur.vs == 0 && cur.vns > 0 && cur.vns <= 50000000;
    i64 rc = S0(N_pause);
    i64 ov = S1(N_timer_getoverrun, id);
    i64 del = S1(N_timer_delete, id);
    struct itspec it = { 0, 0, 1, 0 };
    i64 after = S4(N_timer_settime, id, 0, &it, 0);
    check("timer-posix"); outs("create="); errname(c); outs(" armed="); outd(armed); outs(" pause="); errname(rc);
    outs(" sig="); outd(g_sig); outs(" code="); outd(g_code); outs(" overrun="); outd(ov); outs(" delete="); errname(del);
    outs(" after_delete="); errname(after); endl();
    /* clockid y sigevent invalidos */
    i64 bad = S3(N_timer_create, 99, 0, &id);
    u8 sev[64]; memset(sev, 0, sizeof sev); i32 v = 2 /*SIGEV_THREAD*/; memcpy(sev + 12, &v, 4);
    i64 bad2 = S3(N_timer_create, 0, sev, &id);
    check("timer-invalid"); outs("clock="); errname(bad); outs(" sigev_thread="); errname(bad2); endl();
}
static void t_timer_wait4(int restart)
{
    reset(); install(14, restart);
    i32 id = -1; (void)arm_posix(&id, 50);
    i64 p = spawn_sleep_exit(400, 3, 0);
    i64 rc1; i64 st = wait_status(p, 0, &rc1);
    i64 rc2 = 0;
    if (rc1 < 0) st = wait_status(p, 0, &rc2);
    (void)S1(N_timer_delete, id);
    check(restart ? "timer-wait4-restart" : "timer-wait4-eintr");
    outs("first="); if (rc1 < 0) errname(rc1); else outs(rc1 == p ? "pid" : "other");
    outs(" ran="); outd(g_ran); outs(" status="); outd((st >> 8) & 0xff);
    if (!restart) { outs(" second="); outs(rc2 == p ? "pid" : "other"); }
    endl();
}
static void t_nanosleep_eintr(void)
{
    reset(); install(14, 0);
    i32 id = -1; (void)arm_posix(&id, 50);
    struct ts req = { 1, 0 }, rem = { 0, 0 };
    i64 rc = S2(N_nanosleep, &req, &rem);
    (void)S1(N_timer_delete, id);
    check("nanosleep-eintr"); outs("rc="); errname(rc); outs(" ran="); outd(g_ran);
    outs(" rem_ok="); outd(rem.s == 0 && rem.ns > 500000000 && rem.ns < 1000000000); endl();
}
static void t_timerfd(void)
{
    i64 fd = S2(N_timerfd_create, 1, 0x800);
    u64 v = 0;
    i64 e1 = S3(N_read, fd, &v, 8);
    struct itspec it = { 0, 30000000, 0, 30000000 };
    (void)S4(N_timerfd_settime, fd, 0, &it, 0);
    struct { i32 fd; short ev, rev; } pf = { (i32)fd, 1, 0 };
    i64 pr = S3(N_poll, &pf, 1, 1000);
    i64 n = S3(N_read, fd, &v, 8);
    i64 small = S3(N_read, fd, &v, 4);
    i64 w = S3(N_write, fd, &v, 8);
    struct itspec z = { 0, 0, 0, 0 }, old; memset(&old, 0, sizeof old);
    (void)S4(N_timerfd_settime, fd, 0, &z, &old);
    struct itspec cur; memset(&cur, 0, sizeof cur);
    (void)S2(N_timerfd_gettime, fd, &cur);
    i64 e2 = S3(N_read, fd, &v, 8);
    (void)S1(N_close, fd);
    check("timerfd"); outs("nb="); errname(e1); outs(" poll="); outd(pr); outs(" pollin="); outd(pf.rev & 1);
    outs(" read="); outd(n); outs(" expirations_ge1="); outd(v >= 1); outs(" small="); errname(small); outs(" write="); errname(w);
    outs(" old_interval_ms="); outd(old.ins / 1000000); outs(" disarmed="); outd(cur.vs == 0 && cur.vns == 0); outs(" after_disarm="); errname(e2); endl();
    /* bloqueante · un solo disparo */
    fd = S2(N_timerfd_create, 0, 0);
    struct itspec one = { 0, 0, 0, 30000000 };
    (void)S4(N_timerfd_settime, fd, 0, &one, 0);
    i64 t0 = now_ms(); v = 0;
    n = S3(N_read, fd, &v, 8);
    i64 dt = now_ms() - t0;
    (void)S1(N_close, fd);
    check("timerfd-blocking"); outs("read="); outd(n); outs(" value="); outd((i64)v); outs(" waited="); outd(dt >= 20 && dt < 5000); endl();
    i64 bad = S2(N_timerfd_create, 5, 0), bad2 = S2(N_timerfd_create, 1, 0x1234);
    i64 nofd = S4(N_timerfd_settime, 1, 0, &one, 0);
    check("timerfd-invalid"); outs("clock="); errname(bad); outs(" flags="); errname(bad2); outs(" not_timerfd="); errname(nofd); endl();
}
static void t_timeouts(void)
{
    i32 pfd[2]; (void)S1(N_pipe, pfd);
    i64 ep = S1(N_epoll_create1, 0);
    struct { u32 ev; u64 data; } __attribute__((packed)) ee = { 1, 7 };
    (void)S4(N_epoll_ctl, ep, 1, pfd[0], &ee);
    u8 evs[64];
    i64 t0 = now_ms(); i64 r1 = S4(N_epoll_wait, ep, evs, 4, 100); i64 d1 = now_ms() - t0;
    struct { i32 fd; short ev, rev; } pf = { pfd[0], 1, 0 };
    t0 = now_ms(); i64 r2 = S3(N_poll, &pf, 1, 100); i64 d2 = now_ms() - t0;
    u64 rset[16]; memset(rset, 0, sizeof rset); rset[pfd[0] / 64] |= 1ull << (pfd[0] % 64);
    struct { i64 s, us; } tv = { 0, 100000 };
    t0 = now_ms(); i64 r3 = S5(N_select, pfd[0] + 1, rset, 0, 0, &tv); i64 d3 = now_ms() - t0;
    struct ts pts = { 0, 100000000 };
    pf.rev = 0; t0 = now_ms(); i64 r4 = S5(N_ppoll, &pf, 1, &pts, 0, 8); i64 d4 = now_ms() - t0;
    struct ts ets = { 0, 100000000 };
    t0 = now_ms(); i64 r5 = S6(N_epoll_pwait2, ep, evs, 4, &ets, 0, 8); i64 d5 = now_ms() - t0;
    i64 r0 = S4(N_epoll_wait, ep, evs, 4, 0);
    (void)S1(N_close, ep); (void)S1(N_close, pfd[0]); (void)S1(N_close, pfd[1]);
    #define TIMED(d) ((d) >= 90 && (d) < 5000)
    check("timeouts"); outs("epoll="); outd(r1); outs("/"); outd(TIMED(d1)); outs(" poll="); outd(r2); outs("/"); outd(TIMED(d2));
    outs(" select="); outd(r3); outs("/"); outd(TIMED(d3)); outs(" ppoll="); outd(r4); outs("/"); outd(TIMED(d4));
    outs(" epoll_pwait2="); outd(r5); outs("/"); outd(TIMED(d5)); outs(" epoll_zero="); outd(r0); endl();
}
static void t_pidfd_waitid(void)
{
    i64 p = spawn_sleep_exit(150, 5, 0);
    i64 fd = S2(N_pidfd_open, p, 0);
    struct { i32 fd; short ev, rev; } pf = { (i32)fd, 1, 0 };
    i64 early = S3(N_poll, &pf, 1, 0);
    i64 s0 = S4(N_pidfd_send_signal, fd, 0, 0, 0);
    i64 pr = S3(N_poll, &pf, 1, 3000);
    u8 info[128]; memset(info, 0, sizeof info);
    i64 wr = S5(N_waitid, 3 /*P_PIDFD*/, fd, info, 4 /*WEXITED*/, 0);
    i32 ipid, istat, icode; memcpy(&ipid, info + 16, 4); memcpy(&istat, info + 24, 4); memcpy(&icode, info + 8, 4);
    i64 nobody = S2(N_pidfd_open, 999999, 0);
    i64 badflag = S2(N_pidfd_open, my_pid, 0x3);
    (void)S1(N_close, fd);
    check("pidfd"); outs("open="); outd(fd >= 0); outs(" early="); outd(early); outs(" sig0="); errname(s0); outs(" poll="); outd(pr);
    outs(" pollin="); outd(pf.rev & 1); outs(" waitid="); errname(wr); outs(" pidok="); outd(ipid == p); outs(" status="); outd(istat);
    outs(" code="); outd(icode); outs(" nobody="); errname(nobody); outs(" badflag="); errname(badflag); endl();
    /* waitid P_PID y ECHILD */
    p = spawn_sleep_exit(10, 9, 0);
    memset(info, 0, sizeof info);
    wr = S5(N_waitid, 1, p, info, 4, 0);
    memcpy(&ipid, info + 16, 4); memcpy(&istat, info + 24, 4);
    i64 none = S5(N_waitid, 0, 0, info, 4 | 1, 0);
    i64 badopt = S5(N_waitid, 0, 0, info, 0, 0);
    check("waitid-pid"); outs("rc="); errname(wr); outs(" pidok="); outd(ipid == p); outs(" status="); outd(istat);
    outs(" nochild="); errname(none); outs(" badopt="); errname(badopt); endl();
}
static void t_process_vm(void)
{
    char src[8] = "hola!"; char dst[8]; memset(dst, 0, sizeof dst);
    struct { void *b; u64 l; } l = { dst, 5 }, r = { src, 5 };
    i64 n = S6(N_process_vm_readv, my_pid, &l, 1, &r, 1, 0);
    struct { void *b; u64 l; } nowhere = { (void *)8, 5 };      /* la direccion de `src` podria existir en el otro: esta no */
    i64 other = S6(N_process_vm_readv, S0(N_getppid), &l, 1, &nowhere, 1, 0);
    i64 badf = S6(N_process_vm_readv, my_pid, &l, 1, &r, 1, 7);
    check("process-vm"); outs("n="); outd(n); outs(" match="); outd(streq(src, dst)); outs(" other="); errname(other); outs(" badflags="); errname(badf); endl();
}
/* sobre un hijo: se lee lo que ESE proceso tiene ahi, se escribe y el lo ve; terminado, ya no esta */
static void t_process_vm_child(void)
{
    static char cell[8]; char got[8]; memset(got, 0, sizeof got);
    i32 up[2], down[2]; (void)S1(N_pipe, up); (void)S1(N_pipe, down);
    cell[0] = 'p'; cell[1] = 0;
    i64 kid = S0(N_fork);
    if (kid == 0) {
        char c; cell[0] = 'h'; (void)S3(N_write, up[1], "x", 1); (void)S3(N_read, down[0], &c, 1);
        (void)S1(N_exit_group, cell[0] == 'e' ? 7 : 1);
    }
    char c; (void)S3(N_read, up[0], &c, 1);
    struct { void *b; u64 l; } l = { got, 2 }, r = { cell, 2 };
    i64 n = S6(N_process_vm_readv, kid, &l, 1, &r, 1, 0);
    char read1 = got[0]; got[0] = 'e';
    i64 w = S6(N_process_vm_writev, kid, &l, 1, &r, 1, 0);
    (void)S3(N_write, down[1], "x", 1);
    i32 status = 0; (void)S4(N_wait4, kid, &status, 0, 0);
    i64 gone = S6(N_process_vm_readv, kid, &l, 1, &r, 1, 0);
    for (int i = 0; i < 2; ++i) { (void)S1(N_close, up[i]); (void)S1(N_close, down[i]); }
    check("process-vm-hijo"); outs("n="); outd(n); outs(" suyo="); outd(read1 == 'h'); outs(" mio="); outd(cell[0] == 'p');
    outs(" w="); outd(w); outs(" lo-vio="); outd((status >> 8) & 0xff); outs(" terminado="); errname(gone); endl();
}
/* recvmsg sobre un datagrama sin nada que leer: EAGAIN, no «llego uno vacio» */
static void t_recvmsg_empty(void)
{
    char got[8]; struct { void *b; u64 l; } v = { got, sizeof got };
    struct { void *name; u64 nlen; void *iov; u64 iovlen; void *ctl; u64 ctllen; i64 flags; } m = { 0, 0, &v, 1, 0, 0, 0 };
    i64 s = S3(N_socket, 2 /*AF_INET*/, 2 /*SOCK_DGRAM*/, 0);
    i64 r = S3(N_recvmsg, s, &m, 0x40 /*MSG_DONTWAIT*/);
    i64 s2 = S3(N_socket, 2, 2 | 0x800 /*SOCK_NONBLOCK*/, 0);
    i64 r2 = S3(N_recvmsg, s2, &m, 0);
    (void)S1(N_close, s); (void)S1(N_close, s2);
    check("recvmsg-vacio"); outs("dontwait="); errname(r); outs(" nonblock="); errname(r2); endl();
}
static void t_preadv2_sync(const char *dir)
{
    char path[128]; int i = 0; while (dir[i]) { path[i] = dir[i]; i++; } const char *n = "/f.txt"; while (*n) path[i++] = *n++; path[i] = 0;
    i64 fd = S3(N_open, path, 0x42 /*O_RDWR|O_CREAT*/, 0644);
    char hello[6] = "hello"; struct { void *b; u64 l; } iov = { hello, 5 };
    i64 w = S6(N_pwritev2, fd, &iov, 1, 0, 0, 4 /*RWF_SYNC*/);
    char buf[8]; memset(buf, 0, sizeof buf); iov.b = buf; iov.l = 5;
    i64 r = S6(N_preadv2, fd, &iov, 1, 0, 0, 0);
    i64 r2 = S6(N_preadv2, fd, &iov, 1, -1, -1, 0);        /* desde el cursor (que pwritev2 no movio) */
    i64 bad = S6(N_preadv2, fd, &iov, 1, 0, 0, 0x1000);
    i64 sfr = S4(N_sync_file_range, fd, 0, 0, 0);
    i64 sfr_bad = S4(N_sync_file_range, fd, 0, 0, 0x40);
    i32 pfd[2]; (void)S1(N_pipe, pfd);
    i64 sfr_pipe = S4(N_sync_file_range, pfd[0], 0, 0, 0);
    (void)S1(N_close, pfd[0]); (void)S1(N_close, pfd[1]);
    (void)S1(N_close, fd); (void)S1(N_unlink, path);
    check("preadv2-sync"); outs("w="); outd(w); outs(" r="); outd(r); outs(" match="); outd(streq(buf, "hello")); outs(" r_cursor="); outd(r2);
    outs(" badflag="); errname(bad); outs(" sfr="); errname(sfr); outs(" sfr_bad="); errname(sfr_bad); outs(" sfr_pipe="); errname(sfr_pipe); endl();
}
/* lee todos los eventos disponibles y los imprime como mask[:nombre] separados por coma */
static void ino_dump(i64 ifd)
{
    u8 buf[1024]; i64 n = S3(N_read, ifd, buf, sizeof buf);
    if (n < 0) { errname(n); return; }
    i64 off = 0; int first = 1;
    while (off + 16 <= n) {
        u32 mask, len; memcpy(&mask, buf + off + 4, 4); memcpy(&len, buf + off + 12, 4);
        if (!first) outs(",");
        first = 0;
        outx(mask); if (len && buf[off + 16]) { outs(":"); outs((char *)buf + off + 16); }
        off += 16 + len;
    }
    if (first) outs("none");
}
static void t_inotify(const char *dir)
{
    char path[128]; int i = 0; while (dir[i]) { path[i] = dir[i]; i++; } const char *nm = "/w.txt"; while (*nm) path[i++] = *nm++; path[i] = 0;
    i64 ifd = S1(N_inotify_init1, 0x800);
    i64 wd = S3(N_inotify_add_watch, ifd, dir, 0x100 | 0x2 | 0x8 | 0x200 | 0x40 | 0x80);
    i64 noent = S3(N_inotify_add_watch, ifd, "/no/existe/aca", 0x2);
    i64 nomask = S3(N_inotify_add_watch, ifd, dir, 0);
    i64 empty = S3(N_read, ifd, path, 0);
    check("inotify-setup"); outs("wd="); outd(wd); outs(" noent="); errname(noent); outs(" nomask="); errname(nomask); outs(" empty="); errname(empty); endl();
    i64 fd = S3(N_open, path, 0x41 /*O_WRONLY|O_CREAT*/, 0644);
    check("inotify-create"); ino_dump(ifd); endl();
    (void)S3(N_write, fd, "x", 1);
    check("inotify-modify"); ino_dump(ifd); endl();
    (void)S1(N_close, fd);
    check("inotify-close"); ino_dump(ifd); endl();
    u8 small[8]; i64 tiny;
    (void)S2(N_mkdir, dir, 0755);  /* ya existe: sin evento */
    /* un vigia del ARCHIVO mismo, con DELETE_SELF */
    i64 wd2 = S3(N_inotify_add_watch, ifd, path, 0x400 | 0x2);
    (void)S1(N_unlink, path);
    tiny = S3(N_read, ifd, small, 8);
    check("inotify-delete"); outs("tiny="); errname(tiny); outs(" events="); ino_dump(ifd); endl();
    i64 rm = S2(N_inotify_rm_watch, ifd, wd), rm2 = S2(N_inotify_rm_watch, ifd, wd2), rmbad = S2(N_inotify_rm_watch, ifd, 999);
    check("inotify-rm"); outs("rm="); errname(rm); outs(" rm_gone="); errname(rm2); outs(" rm_bad="); errname(rmbad); outs(" events="); ino_dump(ifd); endl();
    (void)S1(N_close, ifd);
}
static void t_signalfd(void)
{
    block(10, 1);
    u64 m = 1ull << 9;
    i64 fd = S4(N_signalfd4, -1, &m, 8, 0x800);
    u8 rec[128];
    i64 e = S3(N_read, fd, rec, 128);
    (void)S2(N_kill, my_pid, 10);
    struct { i32 fd; short ev, rev; } pf = { (i32)fd, 1, 0 };
    i64 pr = S3(N_poll, &pf, 1, 1000);
    i64 small = S3(N_read, fd, rec, 100);
    i64 n = S3(N_read, fd, rec, 128);
    u32 signo, pid; i32 code; memcpy(&signo, rec, 4); memcpy(&code, rec + 8, 4); memcpy(&pid, rec + 12, 4);
    i64 again = S3(N_read, fd, rec, 128);
    (void)S1(N_close, fd);
    block(10, 0);
    check("signalfd"); outs("empty="); errname(e); outs(" poll="); outd(pr); outs(" small="); errname(small); outs(" n="); outd(n);
    outs(" signo="); outd(signo); outs(" code="); outd(code); outs(" pidok="); outd(pid == (u32)my_pid); outs(" again="); errname(again); endl();
}
/* El hijo exec'd contesta por un PIPE y el padre imprime la linea: asi el orden de
 * salida no depende de que padre e hijo compartan el offset del archivo. */
static void t_exec_reset(void)
{
    install(10, 0); set_disp(12, 1);
    i32 pfd[2]; (void)S1(N_pipe, pfd);
    i64 p = S0(N_fork);
    if (p == 0) {
        (void)S2(33 /*dup2*/, pfd[1], 1);
        (void)S1(N_close, pfd[0]); (void)S1(N_close, pfd[1]);
        const char *argv[3] = { my_path, "sigchk", 0 }; const char *envp[1] = { 0 };
        (void)S3(N_execve, my_path, argv, envp);
        outs("CHECK exec-reset exec_failed\n"); oflush();
        (void)S1(N_exit_group, 1);
    }
    (void)S1(N_close, pfd[1]);
    char line[128]; i64 n = S3(N_read, pfd[0], line, sizeof line - 1);
    (void)S1(N_close, pfd[0]);
    (void)wait_status(p, 0, 0);
    if (n > 0) { line[n] = 0; outs(line); oflush(); } else { outs("CHECK exec-reset sin_respuesta\n"); oflush(); }
    set_disp(12, 0);
}

/* ====================================================================== */
/* ---- parar y continuar (SIGSTOP/SIGCONT · wait4 WUNTRACED/WCONTINUED) -- */

/* el hijo duerme en nanosleep (parkeado): pararlo cancela el park */
static void t_stop_cont_sleeping(void)
{
    i64 p = spawn_sleep_exit(5000, 0, 0);
    sleep_ms(50);
    (void)S2(N_kill, p, 19);
    i32 st = 0; i64 w = S4(N_wait4, p, &st, 2 /*WUNTRACED*/, 0);
    i32 st2 = 0; i64 again = S4(N_wait4, p, &st2, 1 | 2 /*WNOHANG|WUNTRACED*/, 0);   /* ya informada: 0 */
    (void)S2(N_kill, p, 18);
    i32 st3 = 0; i64 w3 = S4(N_wait4, p, &st3, 8 /*WCONTINUED*/, 0);
    (void)S2(N_kill, p, 9);
    i64 st4 = wait_status(p, 0, 0);
    check("stop-cont-sleeping"); outs("waited="); outd(w == p); outs(" stopped="); outd((st & 0xff) == 0x7f); outs(" sig="); outd((st >> 8) & 0xff);
    outs(" again="); outd(again); outs(" contw="); outd(w3 == p); outs(" cont="); outd(st3 == 0xffff); outs(" killed="); outd(st4 & 0x7f); endl();
}

/* el hijo gira en usuario sin hacer syscalls: pararlo suspende un hilo que corre */
static void t_stop_cont_busy(void)
{
    i64 p = S0(N_fork);
    if (p == 0) { volatile u64 x = 0; for (;;) x++; }
    sleep_ms(100);
    (void)S2(N_kill, p, 19);
    i32 st = 0; i64 w = S4(N_wait4, p, &st, 2, 0);
    (void)S2(N_kill, p, 18);
    i32 st3 = 0; i64 w3 = S4(N_wait4, p, &st3, 8, 0);
    sleep_ms(50);                                   /* sigue girando despues de continuar */
    (void)S2(N_kill, p, 9);
    i64 st4 = wait_status(p, 0, 0);
    check("stop-cont-busy"); outs("waited="); outd(w == p); outs(" stopped="); outd((st & 0xff) == 0x7f); outs(" sig="); outd((st >> 8) & 0xff);
    outs(" contw="); outd(w3 == p); outs(" cont="); outd(st3 == 0xffff); outs(" killed="); outd(st4 & 0x7f); endl();
}

/* el padre ya esta parkeado en wait4(WUNTRACED) cuando el hijo SE PARA A SI MISMO */
static void t_stop_self_parked(void)
{
    i64 p = S0(N_fork);
    if (p == 0) { sleep_ms(100); i64 r = S2(N_kill, S0(N_getpid), 19); (void)S1(N_exit_group, r == 0 ? 42 : 43); }
    i32 st = 0; i64 w = S4(N_wait4, p, &st, 2, 0);
    (void)S2(N_kill, p, 18);
    i64 st2 = wait_status(p, 0, 0);                 /* tras continuar, kill devolvio 0 y salio con 42 */
    check("stop-self-parked"); outs("waited="); outd(w == p); outs(" stopped="); outd((st & 0xff) == 0x7f); outs(" sig="); outd((st >> 8) & 0xff);
    outs(" exit="); outd((st2 >> 8) & 0xff); endl();
}

/* waitid con WSTOPPED / WCONTINUED · CLD_STOPPED 5 · CLD_CONTINUED 6 */
static void t_waitid_stopped(void)
{
    i64 p = spawn_sleep_exit(5000, 0, 0);
    sleep_ms(50);
    (void)S2(N_kill, p, 19);
    u8 info[128]; memset(info, 0, sizeof info);
    i64 r1 = S5(N_waitid, 1, p, info, 2 /*WSTOPPED*/, 0);
    i32 pid1, code1, stat1; memcpy(&pid1, info + 16, 4); memcpy(&code1, info + 8, 4); memcpy(&stat1, info + 24, 4);
    (void)S2(N_kill, p, 18);
    memset(info, 0, sizeof info);
    i64 r2 = S5(N_waitid, 1, p, info, 8 /*WCONTINUED*/, 0);
    i32 code2, stat2; memcpy(&code2, info + 8, 4); memcpy(&stat2, info + 24, 4);
    (void)S2(N_kill, p, 9);
    (void)wait_status(p, 0, 0);
    check("waitid-stopped"); outs("rc1="); errname(r1); outs(" pidok="); outd(pid1 == p); outs(" code1="); outd(code1); outs(" status1="); outd(stat1);
    outs(" rc2="); errname(r2); outs(" code2="); outd(code2); outs(" status2="); outd(stat2); endl();
}

/* SIGCHLD al padre con CLD_STOPPED / CLD_CONTINUED; tras continuar, la parada ya no se informa.
 * SIGCHLD va BLOQUEADA alrededor del kill y se espera con sigsuspend: en Linux la parada es asincrona
 * (el hijo se para cuando lo planifican) y en el señuelo es inmediata; con pause() la señal podria
 * llegar antes de la espera en cualquiera de los dos y la espera no volveria. */
static void t_sigchld_stop(void)
{
    reset(); install(17, 0); block(17, 1);
    u64 empty = 0;
    i64 p = spawn_sleep_exit(5000, 0, 0);
    sleep_ms(50);
    (void)S2(N_kill, p, 19);
    (void)S2(N_rt_sigsuspend, &empty, 8);
    int c1 = g_code, s1 = g_status, ok1 = g_pid == p;
    reset();
    (void)S2(N_kill, p, 18);
    (void)S2(N_rt_sigsuspend, &empty, 8);
    int c2 = g_code, s2 = g_status;
    i32 st = 0; i64 w = S4(N_wait4, p, &st, 1 | 2 | 8, 0);
    block(17, 0); set_disp(17, 0);
    (void)S2(N_kill, p, 9);
    (void)wait_status(p, 0, 0);
    check("sigchld-stop"); outs("code1="); outd(c1); outs(" status1="); outd(s1); outs(" pidok="); outd(ok1);
    outs(" code2="); outd(c2); outs(" status2="); outd(s2); outs(" wait="); outd(w == p); outs(" cont="); outd(st == 0xffff); endl();
}

/* ---- una señal a un proceso que gira en usuario sin syscalls ---------- */
static void t_sig_busy_loop(void)
{
    i32 pfd[2]; (void)S1(N_pipe, pfd);
    i64 p = S0(N_fork);
    if (p == 0) {
        reset(); install(10, 0);
        (void)S1(N_close, pfd[0]);
        while (g_ran == 0) { }                      /* ni una syscall hasta que llegue la señal */
        (void)S3(N_write, pfd[1], g_code == 0 ? "ok" : "cc", 2);
        (void)S1(N_exit_group, 5);
    }
    (void)S1(N_close, pfd[1]);
    sleep_ms(100);
    (void)S2(N_kill, p, 10);
    struct { i32 fd; short ev, rev; } pf = { pfd[0], 1, 0 };
    i64 pr = S3(N_poll, &pf, 1, 5000);
    char b[4] = { 0, 0, 0, 0 }; i64 n = pr > 0 ? S3(N_read, pfd[0], b, 2) : -1;
    (void)S1(N_close, pfd[0]);
    i64 st = wait_status(p, 0, 0);
    check("sig-busy-loop"); outs("poll="); outd(pr); outs(" got="); outs(n == 2 ? b : "none"); outs(" exit="); outd((st >> 8) & 0xff); endl();
}

/* ---- timerfd compartido por fork · pidfd_getfd ------------------------ */
static void t_timerfd_fork(void)
{
    i64 tfd = S2(N_timerfd_create, 1, 0);
    i64 p = S0(N_fork);
    if (p == 0) { struct itspec it = { 0, 0, 0, 100000000 }; (void)S4(N_timerfd_settime, tfd, 0, &it, 0); (void)S1(N_exit_group, 0); }
    (void)wait_status(p, 0, 0);
    struct itspec cur = { 0, 0, 0, 0 }; (void)S2(N_timerfd_gettime, tfd, &cur);
    u64 v = 0; i64 n = S3(N_read, tfd, &v, 8);    /* el settime del HIJO armo ESTE objeto */
    (void)S1(N_close, tfd);
    check("timerfd-fork"); outs("armed="); outd(cur.vs != 0 || cur.vns != 0); outs(" n="); outd(n); outs(" v="); outd((i64)v); endl();
}
static void t_pidfd_getfd(void)
{
    i64 nextfd = S1(N_dup, 0); (void)S1(N_close, nextfd);   /* el fd mas bajo libre: el q[0] que el hijo va a abrir */
    i64 p = S0(N_fork);
    if (p == 0) { i32 q[2]; (void)S1(N_pipe, q); (void)S3(N_write, q[1], "hi", 2); sleep_ms(2000); (void)S1(N_exit_group, 0); }
    sleep_ms(100);
    i64 pfd = S2(N_pidfd_open, p, 0);
    i64 fd = S3(N_pidfd_getfd, pfd, nextfd, 0);
    char b[4] = { 0, 0, 0, 0 }; i64 n = fd >= 0 ? S3(N_read, fd, b, 2) : -1;
    i64 bad = S3(N_pidfd_getfd, pfd, 999, 0), badflag = S3(N_pidfd_getfd, pfd, nextfd, 1);
    if (fd >= 0) (void)S1(N_close, fd);
    (void)S1(N_close, pfd);
    (void)S2(N_kill, p, 9); (void)wait_status(p, 0, 0);
    check("pidfd-getfd"); outs("fd="); outd(fd >= 0); outs(" data="); outs(n == 2 ? b : "none"); outs(" bad="); errname(bad); outs(" badflag="); errname(badflag); endl();
}

/* ---- CPU consumida ------------------------------------------------------ */
static void spin_ms(i64 ms) { i64 t0 = now_ms(); volatile u64 x = 0; while (now_ms() - t0 < ms) { for (int k = 0; k < 200000; ++k) x += (u64)k; } }
static void t_cputime(void)
{
    struct ts a, b; (void)S2(N_clock_gettime, 2, &a);
    spin_ms(150);
    (void)S2(N_clock_gettime, 2, &b);
    i64 d_ms = (b.s - a.s) * 1000 + (b.ns - a.ns) / 1000000;
    i64 tms[4] = { 0, 0, 0, 0 }; i64 ticks = S1(N_times, tms);
    i64 ru[18]; memset(ru, 0, sizeof ru); (void)S2(N_getrusage, 0, ru);
    i64 ru_ms = ru[0] * 1000 + ru[1] / 1000;
    i64 bad = S2(N_getrusage, 7, ru);
    check("cputime"); outs("grew="); outd(d_ms >= 50 && d_ms <= 3000); outs(" times="); outd(tms[0] + tms[1] >= 3 && tms[0] + tms[1] <= 500);
    outs(" rusage="); outd(ru_ms >= 30 && ru_ms <= 5000); outs(" ticks="); outd(ticks > 0); outs(" bad="); errname(bad); endl();
}
static void t_timer_cputime(void)
{
    reset(); install(14, 0);
    i32 id = -1; i64 r = S3(N_timer_create, 2 /*CLOCK_PROCESS_CPUTIME_ID*/, 0, &id);
    struct itspec it = { 0, 0, 0, 50000000 }; i64 s = S4(N_timer_settime, id, 0, &it, 0);
    i64 t0 = now_ms(); volatile u64 x = 0;
    while (!g_ran && now_ms() - t0 < 3000) { for (int k = 0; k < 100000; ++k) x += (u64)k; }
    struct itspec cur = { 1, 1, 1, 1 }; (void)S2(N_timer_gettime, id, &cur);
    (void)S1(N_timer_delete, id);
    check("timer-cputime"); outs("create="); errname(r); outs(" set="); errname(s); outs(" ran="); outd(g_ran); outs(" code="); outd(g_code);
    outs(" disarmed="); outd(cur.vs == 0 && cur.vns == 0); endl();
}
static void t_itimer_virtual(void)
{
    reset(); install(26 /*SIGVTALRM*/, 0);
    struct { i64 is, ius, vs, vus; } nv = { 0, 0, 0, 50000 }, cur = { 1, 1, 1, 1 };
    i64 r = S3(N_setitimer, 1 /*ITIMER_VIRTUAL*/, &nv, 0);
    i64 t0 = now_ms(); volatile u64 x = 0;
    while (!g_ran && now_ms() - t0 < 3000) { for (int k = 0; k < 100000; ++k) x += (u64)k; }
    (void)S2(N_getitimer, 1, &cur);
    i64 bad = S3(N_setitimer, 3, &nv, 0);
    check("itimer-virtual"); outs("rc="); errname(r); outs(" ran="); outd(g_ran); outs(" sig="); outd(g_sig);
    outs(" disarmed="); outd(cur.vs == 0 && cur.vus == 0); outs(" bad="); errname(bad); endl();
}

/* ---- inotify · los eventos que faltaban --------------------------------- */
static void join(char *out, const char *dir, const char *leaf) { int i = 0; while (dir[i]) { out[i] = dir[i]; i++; } while (*leaf) out[i++] = *leaf++; out[i] = 0; }
static void t_inotify_more(const char *dir)
{
    char f[128], l[128], h[128], sub[128], sub2[128];
    join(f, dir, "/a.txt"); join(l, dir, "/l.lnk"); join(h, dir, "/h.lnk"); join(sub, dir, "/sub"); join(sub2, dir, "/sub2");
    i64 ifd = S1(N_inotify_init1, 0x800);
    (void)S3(N_inotify_add_watch, ifd, dir, 0xfff);
    i64 fd = S3(N_open, f, 0x41, 0644); (void)S3(N_write, fd, "abc", 3); (void)S1(N_close, fd);
    check("inotify-write-seq"); ino_dump(ifd); endl();
    fd = S3(N_open, f, 0, 0); char b[4]; (void)S3(N_read, fd, b, 3); (void)S1(N_close, fd);
    check("inotify-access"); ino_dump(ifd); endl();
    i64 sl = S2(N_symlink, "a.txt", l);
    check("inotify-symlink"); outs("rc="); errname(sl); outs(" "); ino_dump(ifd); endl();
    i64 lk = S2(N_link, f, h);
    check("inotify-link"); outs("rc="); errname(lk); outs(" "); ino_dump(ifd); endl();
    i64 ch = S3(N_chown, f, S0(N_getuid), S0(N_getgid));
    check("inotify-chown"); outs("rc="); errname(ch); outs(" "); ino_dump(ifd); endl();
    i64 ut = S4(N_utimensat, -100 /*AT_FDCWD*/, f, 0, 0);
    check("inotify-utimensat"); outs("rc="); errname(ut); outs(" "); ino_dump(ifd); endl();
    (void)S2(N_mkdir, sub, 0755);
    check("inotify-mkdir"); ino_dump(ifd); endl();
    i64 rn = S2(N_rename, sub, sub2);
    check("inotify-rename-dir"); outs("rc="); errname(rn); outs(" "); ino_dump(ifd); endl();
    (void)S1(N_rmdir, sub2);
    check("inotify-rmdir"); ino_dump(ifd); endl();
    (void)S1(N_unlink, f); (void)S1(N_unlink, l); (void)S1(N_unlink, h);
    (void)S1(N_close, ifd);
}

/* ====================================================================== */
/* ---- lo que una parada interrumpe se RETOMA (restart_block) ------------ */

/* el hijo duerme 1000 ms; a los 200 se lo para 600 ms y se lo continua: el nanosleep termina a los ~1000 desde
 * que empezo (Linux retoma el plazo absoluto), no a los ~1800 (que seria recomenzarlo entero).  El hijo sale con
 * los decimas de segundo transcurridas y si el nanosleep devolvio 0. */
static void stop_for(i64 p, i64 before_ms, i64 during_ms)
{
    sleep_ms(before_ms); (void)S2(N_kill, p, 19);
    i32 st = 0; (void)S4(N_wait4, p, &st, 2 /*WUNTRACED*/, 0);
    sleep_ms(during_ms); (void)S2(N_kill, p, 18);
}
static void t_stop_nanosleep_resume(void)
{
    i64 p = S0(N_fork);
    if (p == 0) { i64 t0 = now_ms(); struct ts t = { 1, 0 }; i64 r = S2(N_nanosleep, &t, 0); i64 d = (now_ms() - t0) / 100;
                  (void)S1(N_exit_group, (d > 100 ? 100 : d) + (r == 0 ? 0 : 100)); }
    stop_for(p, 200, 600);
    i64 st = wait_status(p, 0, 0); int code = (st >> 8) & 0xff;
    check("stop-nanosleep-resume"); outs("rc0="); outd(code < 100); outs(" kept="); outd((code % 100) < 14); outs(" min="); outd((code % 100) >= 9); endl();
}
/* idem con poll(…, 1000 ms) sobre un pipe sin datos: vuelve 0 a los ~1000 */
static void t_stop_poll_resume(void)
{
    i32 pfd[2]; (void)S1(N_pipe, pfd);
    i64 p = S0(N_fork);
    if (p == 0) { struct { i32 fd; short ev, rev; } pf = { pfd[0], 1, 0 }; i64 t0 = now_ms(); i64 r = S3(N_poll, &pf, 1, 1000);
                  i64 d = (now_ms() - t0) / 100; (void)S1(N_exit_group, (d > 100 ? 100 : d) + (r == 0 ? 0 : 100)); }
    stop_for(p, 200, 600);
    i64 st = wait_status(p, 0, 0); int code = (st >> 8) & 0xff;
    (void)S1(N_close, pfd[0]); (void)S1(N_close, pfd[1]);
    check("stop-poll-resume"); outs("rc0="); outd(code < 100); outs(" kept="); outd((code % 100) < 14); outs(" min="); outd((code % 100) >= 9); endl();
}
/* epoll_wait no se reinicia nunca: tras la parada vuelve con EINTR */
static void t_stop_epoll_eintr(void)
{
    i32 pfd[2]; (void)S1(N_pipe, pfd);
    i64 p = S0(N_fork);
    if (p == 0) { i64 ep = S1(N_epoll_create1, 0); struct { u32 ev; u64 data; } __attribute__((packed)) ev = { 1, 7 };
                  (void)S4(N_epoll_ctl, ep, 1 /*ADD*/, pfd[0], &ev);
                  u8 out[12]; i64 r = S4(N_epoll_wait, ep, out, 1, 3000); (void)S1(N_exit_group, r == -4 ? 4 : r == 0 ? 0 : 9); }
    stop_for(p, 200, 300);
    i64 st = wait_status(p, 0, 0);
    (void)S1(N_close, pfd[0]); (void)S1(N_close, pfd[1]);
    check("stop-epoll-eintr"); outs("code="); outd((st >> 8) & 0xff); endl();
}
/* poll con un handler instalado (sin SA_RESTART y con el): EINTR las dos veces, poll no se reinicia nunca */
static void t_poll_signal_eintr(int restart)
{
    i32 pfd[2]; (void)S1(N_pipe, pfd);
    i64 p = S0(N_fork);
    if (p == 0) { reset(); install(10, restart); struct { i32 fd; short ev, rev; } pf = { pfd[0], 1, 0 };
                  i64 r = S3(N_poll, &pf, 1, 3000); (void)S1(N_exit_group, (r == -4 ? 4 : r == 0 ? 0 : 9) + (g_ran ? 10 : 0)); }
    sleep_ms(150); (void)S2(N_kill, p, 10);
    i64 st = wait_status(p, 0, 0);
    (void)S1(N_close, pfd[0]); (void)S1(N_close, pfd[1]);
    check(restart ? "poll-signal-eintr-restart" : "poll-signal-eintr"); outs("code="); outd((st >> 8) & 0xff); endl();
}

/* ---- CPU · usuario / sistema / por hilo / de los hijos ------------------ */
/* gira ~ms CASI sin syscalls (una cada ~20 M de sumas): mide la cuenta de usuario sin que el costo de la
 * syscall de la maquina (en el señuelo cada una es una falta al orquestador, decenas de µs; en Linux ~100 ns)
 * entre en el tiempo de sistema que se compara */
static void spin_quiet_ms(i64 ms) { i64 t0 = now_ms(); volatile u64 x = 0; for (;;) { for (int k = 0; k < 20000000; ++k) x += (u64)k; if (now_ms() - t0 >= ms) break; } }
static void t_cpu_split(void)
{
    i64 ru[18]; memset(ru, 0, sizeof ru);
    (void)S2(N_getrusage, 0, ru);
    i64 ut0 = ru[0] * 1000 + ru[1] / 1000, st0 = ru[2] * 1000 + ru[3] / 1000;
    spin_quiet_ms(200);
    memset(ru, 0, sizeof ru); (void)S2(N_getrusage, 0, ru);
    i64 ut1 = ru[0] * 1000 + ru[1] / 1000, st1 = ru[2] * 1000 + ru[3] / 1000;
    i64 t0 = now_ms(); while (now_ms() - t0 < 200) { for (int k = 0; k < 200; ++k) (void)S0(N_getppid); }   /* tormenta de syscalls */
    memset(ru, 0, sizeof ru); (void)S2(N_getrusage, 0, ru);
    i64 st2 = ru[2] * 1000 + ru[3] / 1000;
    i64 tms[4] = { 0, 0, 0, 0 }; (void)S1(N_times, tms);
    struct ts pt, tt; (void)S2(N_clock_gettime, 2, &pt); (void)S2(N_clock_gettime, 3, &tt);
    i64 pms = pt.s * 1000 + pt.ns / 1000000, tms_ = tt.s * 1000 + tt.ns / 1000000;
    memset(ru, 0, sizeof ru); (void)S2(N_getrusage, 1 /*RUSAGE_THREAD*/, ru);
    i64 th = ru[0] * 1000 + ru[1] / 1000 + ru[2] * 1000 + ru[3] / 1000;
    /* los numeros crudos NO son un CHECK (difieren por maquina): quedan en la salida para leerlos cuando algo no cuadra */
    outs("INFO cpu-split ut0="); outd(ut0); outs(" st0="); outd(st0); outs(" ut1="); outd(ut1); outs(" st1="); outd(st1); outs(" st2="); outd(st2); outs(" tms=");
    outd(tms[0]); outs("/"); outd(tms[1]); outs(" proc="); outd(pms); outs(" thread="); outd(tms_); outs(" rthread="); outd(th); endl();
    check("cpu-split"); outs("user_grew="); outd(ut1 - ut0 >= 100); outs(" sys_small="); outd(st1 - st0 <= 50); outs(" sys_grew="); outd(st2 - st1 >= 20);
    outs(" tstime="); outd(tms[1] > 0); outs(" thread_eq="); outd(pms - tms_ < 60 && tms_ - pms < 60);
    outs(" rthread_eq="); outd(pms - th < 60 && th - pms < 60); endl();
}
static void t_cpu_children(void)
{
    i64 p = S0(N_fork);
    if (p == 0) { spin_ms(150); (void)S1(N_exit_group, 0); }
    (void)wait_status(p, 0, 0);
    i64 ru[18]; memset(ru, 0, sizeof ru); (void)S2(N_getrusage, -1 /*RUSAGE_CHILDREN*/, ru);
    i64 cu = ru[0] * 1000 + ru[1] / 1000;
    i64 tms[4] = { 0, 0, 0, 0 }; (void)S1(N_times, tms);
    check("cpu-children"); outs("child_cpu="); outd(cu >= 50 && cu <= 5000); outs(" cutime="); outd(tms[2] >= 3); endl();
}

/* ---- pidfd_getfd sobre eventfd / inotify / signalfd / socket · eventfd bloqueante --- */
static void t_pidfd_getfd_kinds(const char *dir)
{
    char f[128]; join(f, dir, "/pg.txt");
    i64 nextfd = S1(N_dup, 0); (void)S1(N_close, nextfd);   /* el hijo abre 4 fds a partir de aca, en este orden */
    i64 p = S0(N_fork);
    if (p == 0) {
        (void)S2(N_eventfd2, 7, 0);                         /* nextfd     */
        i64 ifd = S1(N_inotify_init1, 0x800);               /* nextfd + 1 */
        (void)S3(N_inotify_add_watch, ifd, dir, 0x100 /*IN_CREATE*/);
        u64 m = 1ull << 9; (void)S4(N_signalfd4, -1, &m, 8, 0x800);   /* nextfd + 2 · SIGUSR1 */
        (void)S3(N_socket, 2 /*AF_INET*/, 1 /*SOCK_STREAM*/, 0);     /* nextfd + 3 */
        sleep_ms(2500); (void)S1(N_exit_group, 0);
    }
    sleep_ms(150);
    i64 pfd = S2(N_pidfd_open, p, 0);
    i64 efd = S3(N_pidfd_getfd, pfd, nextfd, 0), ifd = S3(N_pidfd_getfd, pfd, nextfd + 1, 0);
    i64 sfd = S3(N_pidfd_getfd, pfd, nextfd + 2, 0), kfd = S3(N_pidfd_getfd, pfd, nextfd + 3, 0);
    u64 v = 0; i64 en = efd >= 0 ? S3(N_read, efd, &v, 8) : -1;
    i64 fd = S3(N_open, f, 0x41, 0644); (void)S1(N_close, fd);
    u8 ib[256]; i64 in_ = ifd >= 0 ? S3(N_read, ifd, ib, sizeof ib) : -1;   /* el vigia lo puso el hijo; el evento lo lee el padre */
    block(10, 1); (void)S2(N_kill, S0(N_getpid), 10);
    u8 sb[128]; memset(sb, 0, sizeof sb); i64 sn = sfd >= 0 ? S3(N_read, sfd, sb, 128) : -1;   /* las señales de QUIEN LEE */
    u32 ssi = 0; memcpy(&ssi, sb, 4); block(10, 0);
    { i64 cl[4] = { efd, ifd, sfd, kfd }; for (int i = 0; i < 4; ++i) if (cl[i] >= 0) (void)S1(N_close, cl[i]); }
    (void)S1(N_close, pfd); (void)S1(N_unlink, f);
    (void)S2(N_kill, p, 9); (void)wait_status(p, 0, 0);
    check("pidfd-getfd-kinds"); outs("eventfd="); outd(en == 8 ? (i64)v : en); outs(" inotify="); outd(in_ > 0);
    outs(" signalfd="); outd(sn == 128 ? (i64)ssi : sn); outs(" socket="); outd(kfd >= 0); endl();
}
static void t_eventfd_block(void)
{
    i64 efd = S2(N_eventfd2, 0, 0);
    i64 p = S0(N_fork);
    if (p == 0) { sleep_ms(200); u64 five = 5; (void)S3(N_write, efd, &five, 8); (void)S1(N_exit_group, 0); }
    i64 t0 = now_ms(); u64 v = 0; i64 n = S3(N_read, efd, &v, 8); i64 dt = now_ms() - t0;
    (void)wait_status(p, 0, 0); (void)S1(N_close, efd);
    check("eventfd-block"); outs("n="); outd(n); outs(" v="); outd((i64)v); outs(" waited="); outd(dt >= 100); endl();
}

/* ---- plazos ABSOLUTOS sobre el monotonico (lo que hacen time.sleep de Python y pthread_cond_timedwait) ----
 * El monotonico que el proceso lee es el mismo contra el que se compara el plazo: si no, el plazo queda en otro
 * reloj (en el señuelo, dos dias de uptime declarado de diferencia) y el sueño no vuelve nunca. */
static void t_abs_sleep_after_eintr(void)
{
    reset(); install(14, 0);
    struct { i64 is, ius, vs, vus; } it = { 0, 0, 0, 200000 };
    (void)S3(N_setitimer, 0, &it, 0);
    struct ts now; (void)S2(N_clock_gettime, 1, &now);
    struct ts dl = { now.s + 1, now.ns };
    i64 t0 = now_ms(), r; int eintr = 0;
    do { r = S4(N_clock_nanosleep, 1, 1 /*TIMER_ABSTIME*/, &dl, 0); if (r == -4) eintr++; } while (r == -4 && eintr < 5);
    i64 dt = now_ms() - t0;
    set_disp(14, 0);
    check("abs-sleep-after-eintr"); outs("rc="); errname(r); outs(" eintr="); outd(eintr); outs(" ran="); outd(g_ran);
    outs(" ontime="); outd(dt >= 900 && dt < 2000); endl();
}
static void t_futex_abs_timeout(void)
{
    static volatile i32 word = 0;
    struct ts now; (void)S2(N_clock_gettime, 1, &now);
    i64 ns = now.ns + 300000000; struct ts dl = { now.s + ns / 1000000000, ns % 1000000000 };
    i64 t0 = now_ms();
    i64 r = sc(N_futex, (i64)&word, 9 /*FUTEX_WAIT_BITSET*/ | 128 /*PRIVATE*/, 0, (i64)&dl, 0, -1);
    i64 dt = now_ms() - t0;
    check("futex-abs-timeout"); outs("rc="); errname(r); outs(" ontime="); outd(dt >= 250 && dt < 1500); endl();
}

/* read de un pipe vacio y FUTEX_WAIT, cortados por una señal con handler.  Sin SA_RESTART los dos dan EINTR.  Con
 * SA_RESTART el read se reinicia y lee el byte que el padre escribe despues; el FUTEX_WAIT con plazo (1 s) NO: Linux
 * lo retoma por restart_block, que con handler es EINTR.  El codigo de salida del hijo lo dice: 4 = EINTR, 1 = leyo,
 * 5 = ETIMEDOUT, +10 si corrio el handler. */
static void t_pipe_signal(int restart)
{
    i32 pfd[2]; (void)S1(N_pipe, pfd);
    i64 p = S0(N_fork);
    if (p == 0) { reset(); install(10, restart); (void)S1(N_close, pfd[1]); char c = 0;
                  i64 r = S3(N_read, pfd[0], &c, 1); (void)S1(N_exit_group, (r == -4 ? 4 : r == 1 && c == 'x' ? 1 : 9) + (g_ran ? 10 : 0)); }
    (void)S1(N_close, pfd[0]);
    sleep_ms(150); (void)S2(N_kill, p, 10);
    if (restart) { sleep_ms(150); (void)S3(N_write, pfd[1], "x", 1); }
    i64 st = wait_status(p, 0, 0);
    (void)S1(N_close, pfd[1]);
    check(restart ? "pipe-signal-restart" : "pipe-signal-eintr"); outs("code="); outd((st >> 8) & 0xff); endl();
}
static void t_futex_signal(int restart)
{
    i64 p = S0(N_fork);
    if (p == 0) { reset(); install(10, restart); static volatile i32 word = 0; struct ts rel = { 1, 0 };
                  i64 r = sc(N_futex, (i64)&word, 0 /*FUTEX_WAIT*/ | 128 /*PRIVATE*/, 0, (i64)&rel, 0, 0);
                  (void)S1(N_exit_group, (r == -4 ? 4 : r == -110 ? 5 : 9) + (g_ran ? 10 : 0)); }
    sleep_ms(150); (void)S2(N_kill, p, 10);
    i64 st = wait_status(p, 0, 0);
    check(restart ? "futex-signal-restart" : "futex-signal-eintr"); outs("code="); outd((st >> 8) & 0xff); endl();
}
/* FUTEX_WAIT SIN plazo y SA_RESTART: se reinicia (-ERESTARTSYS) y lo termina una SIGALRM sin SA_RESTART a los 600 ms.
 * code = 4 si EINTR, +20 si duro mas de 450 ms (el SIGUSR1 de los 150 no lo corto), +10 si corrieron los dos handlers. */
static void t_futex_signal_nodeadline(void)
{
    i64 p = S0(N_fork);
    if (p == 0) { reset(); install(10, 1); install(14, 0); static volatile i32 word = 0;
                  struct { i64 is, ius, vs, vus; } it = { 0, 0, 0, 600000 }; (void)S3(N_setitimer, 0, &it, 0);
                  i64 t0 = now_ms(); i64 r = sc(N_futex, (i64)&word, 0 /*FUTEX_WAIT*/ | 128 /*PRIVATE*/, 0, 0, 0, 0);
                  i64 dt = now_ms() - t0;
                  (void)S1(N_exit_group, (r == -4 ? 4 : 9) + (dt >= 450 ? 20 : 0) + (g_ran == 2 ? 10 : 0)); }
    sleep_ms(150); (void)S2(N_kill, p, 10);
    i64 st = wait_status(p, 0, 0);
    check("futex-signal-restart-nodeadline"); outs("code="); outd((st >> 8) & 0xff); endl();
}

/* open devuelve el descriptor libre MAS BAJO, 0 incluido: `close(0); open("/dev/null")` deja /dev/null en la entrada
 * estandar (ash lo hace con cada trabajo en segundo plano de un shell no interactivo). */
static void t_open_lowest_fd(void)
{
    i64 saved = S1(N_dup, 0);
    (void)S1(N_close, 0);
    i64 fd = S3(N_open, "/dev/null", 0, 0);
    (void)S2(N_dup2, saved, 0); (void)S1(N_close, saved);
    if (fd > 0) (void)S1(N_close, fd);
    check("open-lowest-fd"); outs("fd="); outd(fd); endl();
}
/* Un hijo sobrevive al padre que se va: el hijo de la sonda ejecuta /bin/sh, que deja un subshell en segundo plano
 * y sale enseguida; el subshell escribe en el pipe un segundo despues.  En el señuelo ese subshell corre el TEXT del
 * sh (caps derivadas de su arena): al irse el sh se lo mataba con el; ahora se le copia el texto.  Linux: "vivo". */
static void t_orphan_survives(void)
{
    i32 pfd[2]; (void)S1(N_pipe, pfd);
    i64 p = S0(N_fork);
    if (p == 0) {
        (void)S2(N_dup2, pfd[1], 1); (void)S1(N_close, pfd[0]); (void)S1(N_close, pfd[1]);
        const char *av[4] = { "sh", "-c", "(sleep 1; echo vivo) & exit 0", 0 };
        const char *ev[2] = { "PATH=/usr/bin:/bin", 0 };
        (void)S3(N_execve, "/bin/sh", av, ev);
        (void)S1(N_exit_group, 127);
    }
    (void)S1(N_close, pfd[1]);
    i64 st = wait_status(p, 0, 0);
    char b[16]; memset(b, 0, sizeof b);
    i64 n = S3(N_read, pfd[0], b, sizeof b - 1);   /* vuelve con "vivo\n", o con 0 si el subshell murio */
    (void)S1(N_close, pfd[0]);
    check("orphan-survives-owner"); outs("sh="); outd((st >> 8) & 0xff); outs(" vivo="); outd(n == 5 && b[0] == 'v'); endl();
}

/* arch_prctl con una base FS/GS fuera del espacio de usuario: EPERM en Linux (TASK_SIZE_MAX).  En el señuelo la de GS
 * llegaba al kernel por REGS_WRITE sin validar, y en el cambio de contexto siguiente el wrmsr de una base no canonica
 * era un #GP en ring 0.  Corre en un hijo: si el señuelo la aceptara, el que queda con la base mala es el hijo. */
static void t_archprctl_noncanon(void)
{
    i32 pfd[2]; (void)S1(N_pipe, pfd);
    i64 p = S0(N_fork);
    if (p == 0) {
        i64 r[2];
        r[0] = S2(N_arch_prctl, 0x1002 /* ARCH_SET_FS */, 0x0000800000000000ull);
        r[1] = S2(N_arch_prctl, 0x1001 /* ARCH_SET_GS */, 0x0000800000000000ull);
        (void)S3(N_write, pfd[1], r, sizeof r);
        (void)S1(N_exit_group, 0);
    }
    (void)S1(N_close, pfd[1]);
    i64 r[2] = { 1, 1 };
    (void)S3(N_read, pfd[0], r, sizeof r);
    (void)S1(N_close, pfd[0]);
    (void)wait_status(p, 0, 0);
    check("archprctl-noncanon"); outs("fs="); outd(r[0]); outs(" gs="); outd(r[1]); endl();
}

/* Una syscall que ESCRIBE en el texto del programa: EFAULT, como copy_to_user.  El señuelo escribia ahi (el frame del
 * dueño tiene todos los derechos) y pisaba el codigo.  El destino es t_open_lowest_fd + 1: ya corrio y no vuelve a
 * correr, asi que si el señuelo la pisara el resto de la sonda sigue; + 1 para que no empiece alineado a pagina. */
static void t_read_into_text(void)
{
    i32 pfd[2]; (void)S1(N_pipe, pfd);
    (void)S3(N_write, pfd[1], "\0\0\0\0", 4);
    i64 r = S3(N_read, pfd[0], (char *)(void *)t_open_lowest_fd + 1, 4);
    (void)S1(N_close, pfd[0]); (void)S1(N_close, pfd[1]);
    check("read-into-text"); outs("rc="); outd(r); endl();
}

/* El mismo read sobre una pagina de texto que el programa hizo escribible con mprotect: Linux escribe (un empaquetador
 * que descomprime sobre su propio texto hace esto).  RWX para no sacarle la ejecucion a codigo que corre en esa pagina. */
static void t_read_into_text_mprotected(void)
{
    char *t = (char *)(void *)t_open_lowest_fd + 1;
    u64 pg = (u64)t & ~0xfffull;
    i64 m = S3(N_mprotect, pg, 4096, 7 /* PROT_READ|PROT_WRITE|PROT_EXEC */);
    i32 pfd[2]; (void)S1(N_pipe, pfd);
    (void)S3(N_write, pfd[1], "\0\0\0\0", 4);
    i64 r = S3(N_read, pfd[0], t, 4);
    (void)S1(N_close, pfd[0]); (void)S1(N_close, pfd[1]);
    (void)S3(N_mprotect, pg, 4096, 5 /* PROT_READ|PROT_EXEC */);
    check("read-into-text-mprotected"); outs("mprotect="); outd(m); outs(" rc="); outd(r); endl();
}

/* rt_sigreturn sin marco de señal: Linux mata con SIGSEGV.  El señuelo dejaba los registros como estaban -- rip sobre
 * el syscall, rax=15 -- y el hilo repetia rt_sigreturn para siempre (sysfuzz).  El hijo pone la pila sobre un buffer
 * en cero y llama; el padre espera hasta 3 s y despues lo mata (sig=-1000: no termino solo). */
static void t_sigreturn_noframe(void)
{
    i64 p = S0(N_fork);
    if (p == 0) {
        static u64 junk[512];
        __asm__ volatile("mov %0, %%rsp\n\tmov $15, %%eax\n\tsyscall" :: "r"(&junk[256]) : "memory");
        (void)S1(N_exit_group, 99);
    }
    i64 rc = 0, st = -1, end = now_ms() + 3000;
    while (now_ms() < end) { st = wait_status(p, 1, &rc); if (rc == p) break; sleep_ms(50); }
    if (rc != p) { (void)S2(N_kill, p, 9); (void)wait_status(p, 0, 0); }
    i64 how = rc != p ? -1000 : (st & 0x7f) ? (st & 0x7f) : -((st >> 8) & 0xff);
    check("sigreturn-noframe"); outs("sig="); outd(how); endl();
}

/* "" no nombra ningun archivo: ENOENT en todas, salvo que se pida AT_EMPTY_PATH.  El señuelo contestaba por la carpeta
 * actual, y `pip install` se caia listando "" despues de que le dijeran que era una carpeta. */
static void t_empty_path(const char *dir)
{
    static u8 b[512]; char f[80]; int i = 0; while (dir[i]) { f[i] = dir[i]; i++; } f[i++] = '/'; f[i++] = 'v'; f[i] = 0;
    i64 d = S3(N_open, dir, 0200000 /* O_DIRECTORY */, 0), in = S1(N_inotify_init1, 0);
    const struct { const char *name; i64 rc; } r[] = {
        { "stat", S2(4, "", b) }, { "lstat", S2(6, "", b) }, { "newfstatat", S4(262, -100, "", b, 0) },
        { "newfstatat-nofollow", S4(262, -100, "", b, 0x100) }, { "newfstatat-dirfd", S4(262, d, "", b, 0) },
        { "newfstatat-emptypath", S4(262, d, "", b, 0x1000) }, { "statx", S5(332, -100, "", 0, 0x7ff, b) },
        { "statx-emptypath", S5(332, d, "", 0x1000, 0x7ff, b) }, { "statfs", S2(137, "", b) },
        { "access", S2(21, "", 0) }, { "faccessat", S3(269, -100, "", 0) }, { "readlink", S3(89, "", b, 64) },
        { "open", S3(N_open, "", 0, 0) }, { "open-creat", S3(N_open, "", 0101, 0644) }, { "openat-dirfd", S4(257, d, "", 0, 0) },
        { "mkdir", S2(N_mkdir, "", 0755) }, { "mkdirat-dirfd", S3(258, d, "", 0755) }, { "rmdir", S1(N_rmdir, "") },
        { "unlink", S1(N_unlink, "") }, { "unlinkat-dirfd", S3(263, d, "", 0) }, { "chdir", S1(80, "") },
        { "rename-from", S2(N_rename, "", f) }, { "rename-to", S2(N_rename, f, "") }, { "truncate", S2(76, "", 0) },
        { "chmod", S2(90, "", 0644) }, { "chown", S3(N_chown, "", 0, 0) }, { "utimensat", S4(N_utimensat, -100, "", 0, 0) },
        { "link-from", S2(N_link, "", f) }, { "symlink-target", S2(N_symlink, "", f) }, { "symlink-name", S2(N_symlink, "x", "") },
        { "execve", S3(N_execve, "", 0, 0) }, { "inotify", S3(N_inotify_add_watch, in, "", 2) },
    };
    for (u64 k = 0; k < sizeof r / sizeof r[0]; ++k) { outs("CHECK empty-path-"); outs(r[k].name); outs(" "); errname(r[k].rc > 0 ? 0 : r[k].rc); endl(); }
    (void)S1(N_close, d); (void)S1(N_close, in);
}

/* fchdir cambia la carpeta de verdad: lo relativo se busca ahi, y se vuelve con el descriptor de antes. */
static void t_fchdir(const char *dir)
{
    static char was[256], now[256]; static u8 b[256];
    (void)S2(79, was, sizeof was);
    i64 back = S3(N_open, ".", 0200000, 0), d = S3(N_open, dir, 0200000, 0);
    i64 rc = S1(81, d); (void)S2(79, now, sizeof now);
    check("fchdir"); outs("rc="); errname(rc); outs(" donde="); outs(streq(now, dir) ? "dir" : now); endl();
    i64 mk = S2(N_mkdir, "hijo", 0755), st = S2(4, "hijo", b);
    char abs[96]; int i = 0; while (dir[i]) { abs[i] = dir[i]; i++; } { const char *h = "/hijo"; int k = 0; while (h[k]) abs[i++] = h[k++]; } abs[i] = 0;
    i64 sa = S2(4, abs, b);
    check("fchdir-relativo"); outs("mkdir="); errname(mk); outs(" stat="); errname(st); outs(" absoluto="); errname(sa); endl();
    (void)S1(N_rmdir, abs);
    rc = S1(81, back); (void)S2(79, now, sizeof now);
    check("fchdir-vuelta"); outs("rc="); errname(rc); outs(" misma="); outd(streq(now, was)); endl();
    i32 p[2]; (void)S1(N_pipe, p);
    check("fchdir-malos"); outs("cerrado="); errname(S1(81, 77)); outs(" negativo="); errname(S1(81, -1)); outs(" pipe="); errname(S1(81, p[0])); endl();
    (void)S1(N_close, p[0]); (void)S1(N_close, p[1]); (void)S1(N_close, back); (void)S1(N_close, d);
}

int cmain(long argc, char **argv)
{
    my_pid = S0(N_getpid);
    my_path = argc > 1 ? argv[1] : argv[0];
    if (argc > 1 && streq(argv[1], "sigchk")) {
        u64 h10 = query_disp(10), h12 = query_disp(12);
        check("exec-reset"); outs("usr1="); outs(h10 == 0 ? "DFL" : h10 == 1 ? "IGN" : "handler"); outs(" usr2="); outs(h12 == 1 ? "IGN" : h12 == 0 ? "DFL" : "handler"); endl();
        return 0;
    }
    char dir[64]; { const char *b = "/tmp/abi-"; int i = 0; while (b[i]) { dir[i] = b[i]; i++; } i64 v = my_pid; char t[16]; int k = 0;
                    do { t[k++] = (char)('0' + v % 10); v /= 10; } while (v); while (k) dir[i++] = t[--k]; dir[i] = 0; }
    (void)S2(N_mkdir, dir, 0755);
    t_sig_self(); t_sigqueue(); t_sigpending_suspend(); t_pause_child(); t_sigchld(); t_kill_ignored(); t_kill_default();
    t_kill_zero_esrch(); t_timer_posix(); t_timer_wait4(0); t_timer_wait4(1); t_nanosleep_eintr(); t_timerfd(); t_timeouts();
    t_pidfd_waitid(); t_process_vm(); t_process_vm_child(); t_recvmsg_empty(); t_preadv2_sync(dir); t_inotify(dir); t_signalfd(); t_exec_reset();
    t_stop_cont_sleeping(); t_stop_cont_busy(); t_stop_self_parked(); t_waitid_stopped(); t_sigchld_stop(); t_sig_busy_loop();
    t_timerfd_fork(); t_pidfd_getfd(); t_cputime(); t_timer_cputime(); t_itimer_virtual(); t_inotify_more(dir);
    t_stop_nanosleep_resume(); t_stop_poll_resume(); t_stop_epoll_eintr(); t_poll_signal_eintr(0); t_poll_signal_eintr(1);
    t_cpu_split(); t_cpu_children(); t_pidfd_getfd_kinds(dir); t_eventfd_block();
    t_abs_sleep_after_eintr(); t_futex_abs_timeout();
    t_pipe_signal(0); t_pipe_signal(1); t_futex_signal(0); t_futex_signal(1); t_futex_signal_nodeadline();
    t_open_lowest_fd(); t_orphan_survives();
    t_archprctl_noncanon(); t_read_into_text(); t_read_into_text_mprotected(); t_sigreturn_noframe();
    t_empty_path(dir); t_fchdir(dir);
    (void)S1(N_rmdir, dir);
    outs("DONE\n"); oflush();
    return 0;
}

__asm__(".text\n.global _start\n_start:\n xor %rbp, %rbp\n mov (%rsp), %rdi\n lea 8(%rsp), %rsi\n and $-16, %rsp\n call cmain\n mov %eax, %edi\n mov $231, %eax\n syscall\n");
