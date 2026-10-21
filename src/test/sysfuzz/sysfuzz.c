/* sysfuzz · fuzzer de la superficie de syscalls de Linux, para correr DENTRO de
 * la sesion del atacante.
 *
 * Lo que mide es el orquestador, no este proceso.  Toda syscall del invitado la
 * atiende orch en un solo hilo: una que lo tira o lo cuelga tira el sensor
 * entero, con todas las sesiones adentro.  Un proceso del invitado que muere
 * (SIGSEGV, cap de faults agotado) es la contencion haciendo su trabajo.
 *
 * Estructura: el padre es un perro guardian.  Por cada ronda hace fork; el hijo
 * se pone en su propio grupo, manda 0/1/2 a /dev/null y dispara K syscalls con
 * numeros y argumentos elegidos para doler (punteros invalidos, que cruzan el
 * final de un mapeo, de kernel, largos enormes, fds reales y falsos).  El padre
 * espera con WNOHANG + nanosleep y, si el hijo no termina en el plazo, mata al
 * grupo entero.  Mientras el padre siga imprimiendo `batch=`, orch esta vivo:
 * el nanosleep y el wait4 del padre los atiende el mismo orch.
 *
 * Reproducible: cada ronda usa semilla = base + ronda y la imprime.
 *   sysfuzz <semilla> <rondas> [syscalls_por_ronda] [v]
 * `v` imprime cada syscall antes de hacerla (para reproducir una caida).
 *
 * Binario estatico sin libc (como sandbox_tells): ver Makefile.fixture. */

typedef unsigned long u64;
typedef long i64;

static i64 sc6(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f)
{
    register i64 r10 __asm__("r10") = d;
    register i64 r8 __asm__("r8") = e;
    register i64 r9 __asm__("r9") = f;
    i64 ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}
#define sc0(n) sc6((n), 0, 0, 0, 0, 0, 0)
#define sc1(n, a) sc6((n), (i64)(a), 0, 0, 0, 0, 0)
#define sc2(n, a, b) sc6((n), (i64)(a), (i64)(b), 0, 0, 0, 0)
#define sc3(n, a, b, c) sc6((n), (i64)(a), (i64)(b), (i64)(c), 0, 0, 0)
#define sc4(n, a, b, c, d) sc6((n), (i64)(a), (i64)(b), (i64)(c), (i64)(d), 0, 0)

enum {
    NR_read = 0, NR_write = 1, NR_open = 2, NR_close = 3, NR_pipe = 22,
    NR_pause = 34, NR_nanosleep = 35, NR_getpid = 39, NR_socket = 41,
    NR_fork = 57, NR_execve = 59, NR_exit = 60, NR_wait4 = 61, NR_kill = 62,
    NR_dup2 = 33, NR_setpgid = 109, NR_getppid = 110, NR_rt_sigsuspend = 130,
    NR_exit_group = 231, NR_execveat = 322, NR_eventfd2 = 290,
};

/* ── salida ─────────────────────────────────────────────────────────────── */

/* Cada linea sale en UN solo write: el serial mezcla la salida del invitado con
 * los logs del orquestador, y una linea escrita en pedazos llegaba partida
 * («batch=[signals] …»), con lo que el arnes creia que el padre no avanzaba. */
static char g_line[256];
static u64 g_len;
static void out(const char *s)
{
    for (; *s; s++) {
        if (g_len < sizeof(g_line)) g_line[g_len++] = *s;
        if (*s == '\n' || g_len == sizeof(g_line)) { sc3(NR_write, 1, g_line, g_len); g_len = 0; }
    }
}
static void out_u(u64 v, int base)
{
    char b[24]; int i = 23; b[i] = 0;
    const char *dig = "0123456789abcdef";
    do { b[--i] = dig[v % (u64)base]; v /= (u64)base; } while (v && i > 0);
    out(&b[i]);
}
static void out_i(i64 v) { if (v < 0) { out("-"); out_u((u64)(-v), 10); } else out_u((u64)v, 10); }

static u64 parse_u(const char *s)
{
    u64 v = 0; int base = 10;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) { base = 16; s += 2; }
    for (; *s; s++) {
        int d;
        if (*s >= '0' && *s <= '9') d = *s - '0';
        else if (base == 16 && *s >= 'a' && *s <= 'f') d = *s - 'a' + 10;
        else if (base == 16 && *s >= 'A' && *s <= 'F') d = *s - 'A' + 10;
        else break;
        v = v * (u64)base + (u64)d;
    }
    return v;
}

/* ── azar reproducible ──────────────────────────────────────────────────── */

static u64 g_rng;
static u64 rnd(void)
{
    g_rng ^= g_rng >> 12; g_rng ^= g_rng << 25; g_rng ^= g_rng >> 27;
    return g_rng * 2685821657736338717ULL;
}

/* ── argumentos ─────────────────────────────────────────────────────────── */

#define SCRATCH 65536
static unsigned char g_scratch[SCRATCH] __attribute__((aligned(4096)));
static int g_fds[16]; static int g_nfds;

/* Caminos reales escritos al principio del buffer: un open/stat/unlink con uno
 * de estos llega al VFS en vez de morir en el EFAULT o el ENOENT. */
static const char *const PATHS[] = {
    "/etc/passwd", "/tmp", "/tmp/fz", "/proc/self/status", "/proc/self/maps",
    "/dev/null", "/", "..", "/root/.profile", "/tmp/fz/dir", "/dev/tty",
    "/sys/class/net", "/etc/hostname",
};
#define NPATHS (sizeof(PATHS) / sizeof(PATHS[0]))
static u64 g_path_ptr[NPATHS];

static void scratch_reset(void)
{
    for (u64 i = 0; i < SCRATCH; i += 8) *(u64 *)(g_scratch + i) = rnd();
    u64 off = 0;
    for (u64 i = 0; i < NPATHS; i++) {
        const char *p = PATHS[i];
        g_path_ptr[i] = (u64)(g_scratch + off);
        for (u64 j = 0; p[j]; j++) g_scratch[off++] = (unsigned char)p[j];
        g_scratch[off++] = 0;
    }
}

static u64 pick_arg(void)
{
    switch (rnd() % 16) {
    case 0:  return 0;
    case 1:  return 1;
    case 2:  return (u64)-1;
    case 3:  return rnd() % 64;                                   /* fds, flags chicos */
    case 4:  return g_nfds ? (u64)g_fds[rnd() % (u64)g_nfds] : 3; /* un fd real */
    case 5:  return (u64)g_scratch + 4096 + (rnd() % (SCRATCH - 4096)); /* puntero valido */
    case 6:  return (u64)g_scratch + SCRATCH - (rnd() % 16);       /* cruza el final */
    case 7:  return g_path_ptr[rnd() % NPATHS];                    /* camino real */
    case 8:  return 0x1000ULL * (rnd() % 16);                      /* pagina baja sin mapear */
    case 9:  return 0xffff800000000000ULL + (rnd() & 0xffffffULL); /* direccion de kernel */
    case 10: return 1ULL << (rnd() % 64);
    case 11: return 4096ULL * (1 + rnd() % 256);                   /* tamaños */
    case 12: return (u64)(i64)(int)rnd();                          /* 32 bits con signo */
    case 13: return 0x7fffffffULL + (rnd() % 4);                   /* bordes de int */
    case 14: return (u64)g_scratch;                                /* inicio del buffer */
    default: return rnd();
    }
}

/* Las que terminan o reemplazan al hijo antes de tiempo, o lo dejan esperando
 * para siempre a proposito: no prueban nada del orch y gastan la ronda. */
static int excluded(i64 nr)
{
    return nr == NR_exit || nr == NR_exit_group || nr == NR_execve ||
           nr == NR_execveat || nr == NR_pause || nr == NR_rt_sigsuspend;
}

static i64 pick_nr(void)
{
    for (;;) {
        i64 nr = (rnd() % 8 == 0) ? 424 + (i64)(rnd() % 32)   /* syscalls nuevas */
                                  : (i64)(rnd() % 335);
        if (!excluded(nr)) return nr;
    }
}

/* ── hijo ───────────────────────────────────────────────────────────────── */

static void child_run(u64 seed, u64 n, int verbose, i64 ppid)
{
    g_rng = seed ? seed : 0x9e3779b97f4a7c15ULL;
    sc2(NR_setpgid, 0, 0);                     /* kill(0) le pega solo a este grupo */
    scratch_reset();

    /* objetos reales para que los fds de los argumentos apunten a algo */
    g_nfds = 0;
    i64 fd = sc3(NR_open, g_path_ptr[0], 0, 0);           if (fd >= 0) g_fds[g_nfds++] = (int)fd;
    fd = sc3(NR_open, g_path_ptr[5], 2, 0);               if (fd >= 0) g_fds[g_nfds++] = (int)fd;
    int pfd[2];
    if (sc1(NR_pipe, pfd) == 0) { g_fds[g_nfds++] = pfd[0]; g_fds[g_nfds++] = pfd[1]; }
    fd = sc3(NR_socket, 2, 1, 0);                         if (fd >= 0) g_fds[g_nfds++] = (int)fd;
    fd = sc3(NR_socket, 1, 1, 0);                         if (fd >= 0) g_fds[g_nfds++] = (int)fd;
    fd = sc2(NR_eventfd2, 0, 0x800);                      if (fd >= 0) g_fds[g_nfds++] = (int)fd;

    if (!verbose) {                            /* basura en la terminal no prueba nada */
        i64 nul = sc3(NR_open, g_path_ptr[5], 2, 0);
        if (nul >= 0) { sc2(NR_dup2, nul, 0); sc2(NR_dup2, nul, 1); sc2(NR_dup2, nul, 2); }
    }

    for (u64 i = 0; i < n; i++) {
        i64 nr = pick_nr();
        u64 a[6];
        for (int k = 0; k < 6; k++) a[k] = pick_arg();
        /* kill/tkill/tgkill al padre cortarian la medicion, no al orch */
        if ((nr == NR_kill || nr == 200 || nr == 234) && (i64)a[0] == ppid) a[0] = 0;
        if (verbose) {
            out("[sysfuzz] call nr="); out_i(nr);
            for (int k = 0; k < 6; k++) { out(" 0x"); out_u(a[k], 16); }
            out("\n");
        }
        sc6(nr, (i64)a[0], (i64)a[1], (i64)a[2], (i64)a[3], (i64)a[4], (i64)a[5]);
    }
    sc1(NR_exit_group, 0);
}

/* ── padre: perro guardian ──────────────────────────────────────────────── */

static void sleep_ms(u64 ms)
{
    i64 ts[2] = { (i64)(ms / 1000), (i64)((ms % 1000) * 1000000) };
    sc2(NR_nanosleep, ts, 0);
}

__attribute__((used)) void cmain(long *sp)
{
    long argc = sp[0];
    char **argv = (char **)(sp + 1);
    u64 base = argc > 1 ? parse_u(argv[1]) : 1;
    u64 rounds = argc > 2 ? parse_u(argv[2]) : 20;
    u64 per = argc > 3 ? parse_u(argv[3]) : 200;
    int verbose = argc > 4 && argv[4][0] == 'v';
    i64 me = sc0(NR_getpid);

    out("[sysfuzz] start base=0x"); out_u(base, 16); out(" rounds="); out_u(rounds, 10);
    out(" per="); out_u(per, 10); out("\n");

    u64 killed = 0, died = 0, clean = 0;
    for (u64 r = 0; r < rounds; r++) {
        u64 seed = base + r;
        i64 pid = sc0(NR_fork);
        if (pid == 0) child_run(seed, per, verbose, me);
        if (pid < 0) {
            out("[sysfuzz] batch="); out_u(r, 10); out(" fork="); out_i(pid); out("\n");
            sleep_ms(200);
            continue;
        }
        int st = 0; i64 w = 0; u64 waited = 0;
        while ((w = sc4(NR_wait4, pid, &st, 1 /*WNOHANG*/, 0)) == 0 && waited < 3000) {
            sleep_ms(50); waited += 50;
        }
        const char *how;
        if (w > 0 && (st & 0xff) == 0x7f) w = 0;         /* detenido (ptrace o SIGSTOP): como colgado */
        if (w == 0) {                                    /* sigue vivo: se mata el grupo */
            sc2(NR_kill, -pid, 9); sc2(NR_kill, pid, 9);
            sc4(NR_wait4, pid, &st, 0, 0);
            how = "killed"; killed++;
        } else if ((st & 0x7f) != 0) {
            how = "signal"; died++;
        } else {
            how = "exit"; clean++;
        }
        /* los nietos que haya dejado (fork al azar) */
        while (sc4(NR_wait4, -1, &st, 1, 0) > 0) { }
        out("[sysfuzz] batch="); out_u(r, 10); out(" seed=0x"); out_u(seed, 16);
        out(" "); out(how);
        if (how[0] == 's') { out(" sig="); out_u((u64)(st & 0x7f), 10); }
        out(" ms="); out_u(waited, 10); out("\n");
    }
    out("[sysfuzz] DONE rounds="); out_u(rounds, 10); out(" exit="); out_u(clean, 10);
    out(" signal="); out_u(died, 10); out(" killed="); out_u(killed, 10); out("\n");
    sc1(NR_exit_group, 0);
}

__attribute__((naked, noreturn)) void _start(void)
{
    __asm__ volatile("mov %rsp, %rdi\n\tand $-16, %rsp\n\tcall cmain\n\tud2\n");
}
