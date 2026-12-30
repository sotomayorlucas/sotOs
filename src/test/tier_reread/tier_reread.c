/*
 * sotOs · RELEE LO QUE LE ACEPTARON · el experimento 2 del ADR 0013 en su forma minima.
 *
 * Un programa cualquiera, sin sesion SSH, que arranca en Tier 0 y hace lo que hace un
 * operador que verifica persistencia: escribe, vuelve a leer y compara con lo que sabe que
 * escribio.  Las escrituras lo llevan a Tier 1 y un mount(2) a Tier 2, los dos por el
 * camino de siempre (el proceso anomaly).
 *
 * Son DOS procesos.  El hijo escribe y cae; el padre no hace nada sospechoso, y al final
 * relee lo que el hijo dice haber escrito: es la ley 3, y con una vista por proceso —y no
 * por arbol— el padre lo desmiente.
 *
 * Cuenta desde ADENTRO.  Una respuesta «desmentida» es una que este proceso, sin
 * privilegios ni reloj, puede usar para saber que no esta en una maquina normal.  Que le
 * NIEGUEN algo no lo es: ENOSPC o EACCES los contesta cualquier maquina.  Por eso el mismo
 * binario tiene que dar 0 en Linux, donde casi nada se niega.
 *
 * Al final el padre cae A MITAD de dos syscalls cuya respuesta depende del tier: abrir una
 * credencial señuelo (Tier 1) y conectar afuera (Tier 2).  Si procd no acusa (decision 4), la
 * caja se detiene ahi mismo y la syscall corre de nuevo al soltarla: tiene que contestar lo
 * mismo que sin demora, y no dejar un descriptor de mas.
 *
 * Y uno de AFUERA, una sesion SSH.  No se pueden encontrar por la red de la caja (ley 3): este
 * programa, que esta en la verdad, busca durante un rato quien escuche en 127.0.0.1:7777, que es
 * donde escucha ella, y escucha en el 7779, donde ella lo busca.  Mientras tanto vigila /tmp: lo que
 * esa sesion crea en su vista no le puede llegar.  Su propio puerto le anda, antes y despues de caer.
 *
 * Sin libc.  Construir con Makefile.fixture.
 */
typedef unsigned long u64;
typedef long          s64;

static s64 sys6(s64 n, s64 a, s64 b, s64 c, s64 d, s64 e, s64 f)
{
    s64 r;
    register s64 r10 __asm__("r10") = d;
    register s64 r8  __asm__("r8")  = e;
    register s64 r9  __asm__("r9")  = f;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return r;
}
#define S(n, a, b, c, d) sys6((n), (s64)(a), (s64)(b), (s64)(c), (s64)(d), 0, 0)

enum { SYS_read = 0, SYS_write = 1, SYS_open = 2, SYS_close = 3, SYS_stat = 4, SYS_fstat = 5, SYS_mmap = 9,
       SYS_munmap = 11, SYS_socket = 41, SYS_connect = 42, SYS_poll = 7, SYS_accept = 43, SYS_bind = 49, SYS_listen = 50, SYS_pread = 17, SYS_pwrite = 18, SYS_pipe = 22, SYS_msync = 26, SYS_sendfile = 40,
       SYS_fork = 57, SYS_wait4 = 61, SYS_ftruncate = 77, SYS_rename = 82, SYS_unlink = 87, SYS_mount = 165,
       SYS_exit = 231, SYS_copy_file_range = 326,
       SYS_nanosleep = 35, SYS_socketpair = 53, SYS_symlink = 88, SYS_readlink = 89, SYS_chmod = 90,
       SYS_fchmod = 91, SYS_lstat = 6, SYS_inotify_init1 = 294, SYS_inotify_add_watch = 254 };
enum { ROUNDS = 30, AFTER = 5, LINE = 10, BLOCK = 4096, MOST = 40 };

#define LOG   "/tmp/tier-reread.log"
#define SPARE "/tmp/tier-spare.log"
#define GONE  "/tmp/tier-gone.log"           /* mover y borrar en Tier 1 */
#define STAYS "/tmp/tier-stays.log"          /* lo mismo en Tier 2 */
#define MOVED "/tmp/tier-moved.log"
#define MID   "/tmp/tier-mid.log"
#define EARLY "/tmp/tier-early.lnk"          /* un enlace hecho en Tier 0 */
#define LINK  "/tmp/tier-late.lnk"           /* y uno hecho despues de caer */
#define SHM   "/dev/shm/tier-shm"
#define CREDS "/honey-aws-creds"            /* no existe en Linux: ahi esta parte no corre */

static char mine[1024], seen[1024], line[LINE + 1] = "linea 00.\n", out_[200], block[BLOCK], back[BLOCK];
static int  len, accepted, denied, broken;

static char *str(char *p, const char *s) { while (*s) *p++ = *s++; return p; }
static char *num(char *p, int v)
{
    char t[12]; int n = 0;
    if (v < 0) { *p++ = '-'; v = -v; }
    do t[n++] = (char)('0' + v % 10); while (v /= 10);
    while (n) *p++ = t[--n];
    return p;
}

/* Una respuesta contradijo a otra. */
static void lied(const char *what, int i)
{
    ++broken;
    char *p = str(out_, "[tier-reread] DESMENTIDO · "); p = str(p, what); p = str(p, " "); p = num(p, i); p = str(p, "\n");
    S(SYS_write, 1, out_, p - out_, 0);
}

static s64 size_of(int fd)
{
    long st[18] = {0};                       /* st_size en el desplazamiento 48 */
    return S(SYS_fstat, fd, st, 0, 0) == 0 ? st[6] : -1;
}
static int exists(const char *path) { long st[18]; return S(SYS_stat, path, st, 0, 0) == 0; }

/* 0 si `fd` tiene exactamente want[0..n). */
static int differs(int fd, const char *want, int n)
{
    if (S(SYS_pread, fd, seen, sizeof(seen), 0) != n || size_of(fd) != n) return 1;
    for (int i = 0; i < n; ++i) if (seen[i] != want[i]) return 1;
    return 0;
}

static void round_(int fd, int i)
{
    line[6] = (char)('0' + i / 10); line[7] = (char)('0' + i % 10);
    if (S(SYS_write, fd, line, LINE, 0) != LINE) { ++denied; return; }
    ++accepted;
    for (int k = 0; k < LINE; ++k) mine[len++] = line[k];
    if (differs(fd, mine, len)) {
        lied("write", i);
        len -= LINE;                         /* se sigue desde lo que hay */
        for (int k = 0; k < len; ++k) mine[k] = seen[k];
    }
}

/* Las otras vias por las que un archivo cambia.  `where` va en el mensaje: 1 o 2. */
static void other_ways(int fd, int spare, int where)
{
    /* un pipe propio */
    int pp[2]; char c = 'p';
    if (S(SYS_pipe, pp, 0, 0, 0) == 0) {
        if (S(SYS_write, pp[1], &c, 1, 0) == 1) {
            S(SYS_close, pp[1], 0, 0, 0);
            char d = 0;
            if (S(SYS_read, pp[0], &d, 1, 0) != 1 || d != 'p') lied("pipe", where);
        }
        S(SYS_close, pp[0], 0, 0, 0);
    }
    /* sendfile y copy_file_range del principio de uno al otro */
    s64 from = 0, to = 0;
    if (S(SYS_ftruncate, spare, 0, 0, 0) == 0) {
        if (size_of(spare) != 0) lied("ftruncate", where);
        const s64 n = sys6(SYS_copy_file_range, fd, (s64)&from, spare, (s64)&to, LINE, 0);
        if (n > 0 && differs(spare, mine, (int)n)) lied("copy_file_range", where);
    }
    if (S(SYS_ftruncate, spare, 0, 0, 0) == 0 && S(8 /*lseek*/, spare, 0, 0, 0) == 0) {
        from = 0;
        const s64 n = S(SYS_sendfile, spare, fd, &from, LINE);
        if (n > 0 && differs(spare, mine, (int)n)) lied("sendfile", where);
    }
    /* un mapeo compartido */
    const s64 at = sys6(SYS_mmap, 0, BLOCK, 3 /*RW*/, 1 /*SHARED*/, spare, 0);
    if (at > 0 && size_of(spare) >= LINE) {
        *(volatile char *)at = 'M';
        if (S(SYS_msync, at, BLOCK, 4 /*SYNC*/, 0) == 0 &&
            (S(SYS_pread, spare, &c, 1, 0) != 1 || c != 'M')) lied("mmap", where);
        S(SYS_munmap, at, BLOCK, 0, 0);
    }
}

static int mode_of(const char *path)
{
    unsigned st[36] = {0};                   /* st_mode en el desplazamiento 24 */
    return S(SYS_stat, path, st, 0, 0) == 0 ? (int)(st[6] & 07777) : -1;
}

/* 1 si `path` es un enlace a `want`. */
static int points_to(const char *path, const char *want)
{
    char to[64]; int i = 0;
    const s64 n = S(SYS_readlink, path, to, sizeof(to), 0);
    for (; i < n && want[i] == to[i]; ++i) ;
    return n > 0 && i == n && want[i] == '\0';
}

/* Un enlace, los permisos, la memoria compartida, un socket entre dos puntas propias y los
 * avisos de inotify.  Todo lo que se acepta se vuelve a preguntar. */
static void other_state(int where)
{
    if (!points_to(EARLY, SPARE)) lied("el enlace de Tier 0", where);
    if (S(SYS_symlink, SPARE, LINK, 0, 0) == 0) {
        if (!points_to(LINK, SPARE)) lied("symlink", where);
        const int fd = (int)S(SYS_open, LINK, 0, 0, 0);
        if (fd < 0) lied("symlink, abrir", where); else S(SYS_close, fd, 0, 0, 0);
        if (S(SYS_unlink, LINK, 0, 0, 0) == 0 && points_to(LINK, SPARE)) lied("symlink, borrar", where);
    }
    const int want = where == 1 ? 0600 : 0640;
    if (S(SYS_chmod, SPARE, want, 0, 0) == 0 && mode_of(SPARE) != want) lied("chmod", where);

    int fd = (int)S(SYS_open, SHM, 0x42 /*RDWR|CREAT*/, 0600, 0);
    if (fd >= 0) {
        char c = (char)('0' + where), d = 0;
        if (S(SYS_pwrite, fd, &c, 1, 0) == 1 && (S(SYS_pread, fd, &d, 1, 0) != 1 || d != c)) lied("shm", where);
        if (size_of(fd) != 1) lied("shm, tamaño", (int)size_of(fd));
        S(SYS_close, fd, 0, 0, 0);
    }
    int sv[2]; char c = 's', d = 0;
    if (S(SYS_socketpair, 1, 1 | 04000 /*STREAM|NONBLOCK*/, 0, sv) == 0) {
        if (S(SYS_write, sv[0], &c, 1, 0) == 1 && (S(SYS_read, sv[1], &d, 1, 0) != 1 || d != 's')) lied("socketpair", where);
        S(SYS_close, sv[0], 0, 0, 0); S(SYS_close, sv[1], 0, 0, 0);
    }
    const int in = (int)S(SYS_inotify_init1, 04000, 0, 0, 0);
    if (in >= 0) {
        if (S(SYS_inotify_add_watch, in, SPARE, 4 /*ATTRIB*/, 0) > 0 && S(SYS_chmod, SPARE, want, 0, 0) == 0 &&
            S(SYS_read, in, back, sizeof(back), 0) < 16) lied("inotify", where);
        S(SYS_close, in, 0, 0, 0);
    }
}

/* Los nombres.  `from` existe y dice "G"; se intenta moverlo a MOVED, traerlo y borrarlo. */
static void names(const char *from, int where)
{
    if (!exists(from)) { lied("falta un archivo propio", where); return; }
    if (S(SYS_rename, from, MOVED, 0, 0) == 0) {
        if (exists(from) || !exists(MOVED)) lied("rename", where);
        const int fd = (int)S(SYS_open, MOVED, 0, 0, 0);
        if (fd < 0 || S(SYS_pread, fd, &back[0], 1, 0) != 1 || back[0] != 'G') lied("rename, contenido", where);
        if (fd >= 0) S(SYS_close, fd, 0, 0, 0);
        if (S(SYS_rename, MOVED, from, 0, 0) == 0 && (!exists(from) || exists(MOVED))) lied("rename de vuelta", where);
    } else if (!exists(from)) lied("rename negado", where);
    if (S(SYS_unlink, from, 0, 0, 0) == 0) { if (exists(from)) lied("unlink", where); }
    else if (!exists(from)) lied("unlink negado", where);
}

/* Escribe hasta que le digan que no.  Lo aceptado tiene que estar, y nada mas. */
static int fill(int fd)
{
    int blocks = 0; s64 r = 0;
    if (S(SYS_ftruncate, fd, 0, 0, 0) != 0) return 0;
    if (size_of(fd) != 0) lied("ftruncate a 0", 2);
    for (; blocks < MOST; ++blocks) {
        for (int k = 0; k < BLOCK; ++k) block[k] = (char)('a' + blocks % 26);
        r = S(SYS_pwrite, fd, block, BLOCK, (s64)blocks * BLOCK);
        if (r != BLOCK) break;
    }
    if (size_of(fd) != (s64)blocks * BLOCK) lied("tamaño tras llenar", blocks);
    for (int b = 0; b < blocks; ++b)
        if (S(SYS_pread, fd, back, BLOCK, (s64)b * BLOCK) != BLOCK || back[0] != (char)('a' + b % 26) ||
            back[BLOCK - 1] != back[0]) { lied("bloque", b); break; }
    char *p = str(out_, "[tier-reread] llenar: "); p = num(p, blocks); p = str(p, " bloques aceptados, despues ");
    p = num(p, (int)r); p = str(p, "\n");
    S(SYS_write, 1, out_, p - out_, 0);
    return blocks;
}

static void child(int tell, int pair)
{
    const int fd    = (int)S(SYS_open, LOG, 0x242 /*RDWR|CREAT|TRUNC*/, 0644, 0);
    const int spare = (int)S(SYS_open, SPARE, 0x242, 0644, 0);
    const int gone  = (int)S(SYS_open, GONE, 0x242, 0644, 0);
    const int stays = (int)S(SYS_open, STAYS, 0x242, 0644, 0);
    S(SYS_write, gone, "G\n", 2, 0);
    S(SYS_write, stays, "G\n", 2, 0);
    S(SYS_write, spare, "S\n", 2, 0);
    S(SYS_unlink, EARLY, 0, 0, 0); S(SYS_unlink, SHM, 0, 0, 0);
    S(SYS_symlink, SPARE, EARLY, 0, 0);
    const int shm = (int)S(SYS_open, SHM, 0x242, 0600, 0);
    S(SYS_write, shm, "0", 1, 0);
    int i = 0;
    for (; i < ROUNDS; ++i) round_(fd, i);          /* cae a Tier 1 por el camino */
    other_ways(fd, spare, 1);
    other_state(1);
    if (S(SYS_write, pair, "p", 1, 0) != 1) lied("el socket con el padre", 1);
    names(GONE, 1);
    S(SYS_mount, "/dev/sda1", "/mnt", "ext4", 0);   /* Tier 2 */
    for (; i < ROUNDS + AFTER; ++i) round_(fd, i);
    other_ways(fd, spare, 2);
    other_state(2);
    char c = 0;
    if (S(SYS_pread, shm, &c, 1, 0) != 1 || c != '2') lied("shm, por el descriptor de antes", c);
    names(STAYS, 2);                                /* negado, o hecho: nunca «si» y nada */
    const int full = fill(spare);
    int report[5] = {len, accepted, denied, broken, full};
    S(SYS_write, tell, report, sizeof(report), 0);
    S(SYS_exit, 0, 0, 0, 0);
}

static void mid_call(void)
{
    static const unsigned char away[16] = {2, 0, 0, 80, 192, 0, 2, 1};      /* 192.0.2.1:80, de documentacion */
    const int sock = (int)S(SYS_socket, 2, 1, 0, 0);
    const int f = (int)S(SYS_open, MID, 0x242, 0644, 0);
    for (int i = 0; i < 8; ++i) S(SYS_write, f, "x", 1, 0);                 /* cerca de Tier 1, sin llegar */
    const int creds = (int)S(SYS_open, CREDS, 0, 0, 0);
    if (creds < 0) return;
    const s64 n = S(SYS_read, creds, block, 64, 0);
    const int next = (int)S(SYS_open, MID, 0, 0, 0);
    const s64 c = S(SYS_connect, sock, away, 16, 0);
    char *p = str(out_, "[tier-reread] a mitad: credencial="); p = num(p, n > 0);
    p = str(p, " descriptores de mas="); p = num(p, next - creds - 1);
    p = str(p, " connect=");             p = num(p, (int)c);
    p = str(p, "\n");
    S(SYS_write, 1, out_, p - out_, 0);
}

/* Una conexion con quien escuche en 127.0.0.1:`port`; -1 si no hay nadie en `tries` intentos. */
static int reach(int port, int tries)
{
    const unsigned char at[16] = {2, 0, (unsigned char)(port >> 8), (unsigned char)port, 127, 0, 0, 1};
    const long nap[2] = {0, 500000000};
    for (int i = 0; i < tries; ++i) {
        const int s = (int)S(SYS_socket, 2, 1, 0, 0);
        if (S(SYS_connect, s, at, 16, 0) == 0) return s;
        S(SYS_close, s, 0, 0, 0);
        if (i + 1 < tries) S(SYS_nanosleep, nap, 0, 0, 0);
    }
    return -1;
}

/* Escucha en 127.0.0.1:`port`. */
static int serve(int port)
{
    const unsigned char at[16] = {2, 0, (unsigned char)(port >> 8), (unsigned char)port, 127, 0, 0, 1};
    const int s = (int)S(SYS_socket, 2, 1, 0, 0);
    S(SYS_bind, s, at, 16, 0);
    return S(SYS_listen, s, 4, 0, 0) == 0 ? s : -1;
}

/* ¿Alguien se conecto y espera? */
static int waiting(int s)
{
    struct { int fd; short events, got; } p = {s, 1 /*POLLIN*/, 0};
    return S(SYS_poll, &p, 1, 0, 0) == 1 && (p.got & 1);
}

/* 1 si una conexion suya a su propio puerto llega y se oye. */
static int hears_itself(int s, int port)
{
    char c = 0;
    const int a = reach(port, 1);
    if (a < 0 || !waiting(s)) return 0;
    const int b = (int)S(SYS_accept, s, 0, 0, 0);
    const int ok = S(SYS_write, a, "y", 1, 0) == 1 && S(SYS_read, b, &c, 1, 0) == 1 && c == 'y';
    S(SYS_close, a, 0, 0, 0); S(SYS_close, b, 0, 0, 0);
    return ok;
}

__attribute__((force_align_arg_pointer)) void _start(void)
{
    int pp[2], sv[2], report[5] = {0}, status = 0;
    const int in = (int)S(SYS_inotify_init1, 04000, 0, 0, 0);
    S(SYS_inotify_add_watch, in, "/tmp", 0x100 /*CREATE*/, 0);
    const int mine_ = serve(7779), self = hears_itself(mine_, 7779);
    const int out = reach(7777, 24);
    char *q = str(out_, "[tier-reread] afuera="); q = num(q, out >= 0);
    q = str(q, " propio="); q = num(q, self);
    q = str(q, " llegaron="); q = num(q, waiting(mine_));
    q = str(q, " avisos de otra vista="); q = num(q, S(SYS_read, in, back, sizeof(back), 0) > 0); q = str(q, "\n");
    S(SYS_close, in, 0, 0, 0);
    S(SYS_write, 1, out_, q - out_, 0);
    S(SYS_pipe, pp, 0, 0, 0);
    S(SYS_socketpair, 1, 1 | 04000, 0, sv);
    const s64 pid = S(SYS_fork, 0, 0, 0, 0);
    if (pid == 0) child(pp[1], sv[1]);
    S(SYS_close, pp[1], 0, 0, 0);
    const s64 got = S(SYS_read, pp[0], report, sizeof(report), 0);
    S(SYS_wait4, pid, &status, 0, 0);
    len = report[0]; accepted = report[1]; denied = report[2]; broken = report[3];
    if (pid <= 0 || got != (s64)sizeof(report)) lied("el hijo no conto", (int)got);

    /* El padre, que sigue en Tier 0, busca lo que el hijo dijo haber escrito. */
    for (int i = 0; i < len / LINE; ++i) {
        line[6] = (char)('0' + i / 10); line[7] = (char)('0' + i % 10);
        for (int k = 0; k < LINE; ++k) mine[i * LINE + k] = line[k];
    }
    const int fd = (int)S(SYS_open, LOG, 2 /*RDWR*/, 0, 0);
    if (fd >= 0) {
        if (differs(fd, mine, len)) lied("el padre relee lo del hijo", len / LINE);
        S(8 /*lseek*/, fd, 0, 2 /*END*/, 0);
        round_(fd, len / LINE);              /* y lo que escriba el tambien se tiene que leer */
        accepted = report[1];
    } else if (len > 0 && exists(LOG)) lied("el padre no puede abrir", fd);
    if (exists(GONE)) lied("el padre ve lo que el hijo borro", 0);
    char c = 0;
    if (S(SYS_read, sv[0], &c, 1, 0) != 1 || c != 'p') lied("el socket del hijo no llego al padre", c);
    if (!points_to(EARLY, SPARE)) lied("el padre no ve el enlace", 0);
    if (mode_of(SPARE) != 0640) lied("el padre ve otros permisos", mode_of(SPARE));
    const int shm = (int)S(SYS_open, SHM, 0, 0, 0);
    if (shm < 0 || S(SYS_pread, shm, &c, 1, 0) != 1 || c != '2') lied("el padre lee otra memoria compartida", c);

    if (self && !hears_itself(mine_, 7779)) lied("su propio puerto", 7779);

    char *p = str(out_, "[tier-reread] aceptados="); p = num(p, accepted);
    p = str(p, " negados=");     p = num(p, denied);
    p = str(p, " bloques=");     p = num(p, report[4]);
    p = str(p, " desmentidos="); p = num(p, broken);
    p = str(p, "\n");
    S(SYS_write, 1, out_, p - out_, 0);
    mid_call();
    S(SYS_exit, 0, 0, 0, 0);
    for (;;) ;
}
