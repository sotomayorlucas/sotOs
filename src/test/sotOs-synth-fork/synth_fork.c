/*
 * sotOs · Fase 4 · synth-fork · raw-syscall, libc-free fixture.
 *
 * Un proceso de NIVEL 2 que no es una sesion SSH ni la shell interactiva hace fork().  En ese caso orch no crea ningun proceso: procd reserva una ranura
 * (`FPROC_SYNTH_FORK`), el padre recibe un pid positivo y NO hay TCB detras -- el "phantom fork".  Es el camino que `canary_shell_real_fork` deja sin
 * ejercitar en una sesion de atacante (la shell del señuelo hace fork REAL para que el atacante vea salida de verdad), asi que sin este fixture ese camino y su
 * evento (`SG_EV_PROC_SPAWN` con `synth = 1`) solo estaban probados por pruebas unitarias.  Lo usan tools/siem-record.py y el gate del SIEM.
 *
 * Hace TRES fork(): un hallazgo por fork, y se ve que el segundo y el tercero tambien son fantasmas.  Imprime el pid que recibio cada vez.
 * Raw Linux syscalls only (SYS_write=1, SYS_fork=57, SYS_exit=60).  Static ELF; committed binary.
 *
 * Build (host gcc):
 *   make -f Makefile.fixture
 */

typedef unsigned long usize;

#define SYS_write   1
#define SYS_fork    57
#define SYS_exit    60

static long sc3(long nr, long a, long b, long c)
{
    long r;
    __asm__ volatile("syscall" : "=a"(r)
                     : "a"(nr), "D"(a), "S"(b), "d"(c)
                     : "rcx", "r11", "memory");
    return r;
}

static void wl(const char *s, usize n) { (void)sc3(SYS_write, 1, (long)s, (long)n); }
#define WL(s) wl((s), sizeof(s) - 1)

/* "[synth-fork] fork #<i> -> pid <n>\n" */
static void print_ret(int i, long n)
{
    char out[64];
    usize k = 0;
    const char pfx[] = "[synth-fork] fork #";
    for (usize j = 0; j < sizeof(pfx) - 1; ++j) out[k++] = pfx[j];
    out[k++] = (char)('0' + i);
    const char mid[] = " -> pid ";
    for (usize j = 0; j < sizeof(mid) - 1; ++j) out[k++] = mid[j];
    if (n < 0) { out[k++] = '-'; n = -n; }
    char digs[20];
    usize d = 0;
    if (n == 0) digs[d++] = '0';
    while (n > 0) { digs[d++] = (char)('0' + (n % 10)); n /= 10; }
    while (d > 0) out[k++] = digs[--d];
    out[k++] = '\n';
    wl(out, k);
}

void _start(void)
{
    WL("[synth-fork] fork() desde un proceso de nivel 2\n");
    for (int i = 1; i <= 3; ++i) {
        long pid = sc3(SYS_fork, 0, 0, 0);
        if (pid == 0) {                       /* un hijo REAL: aca no deberia llegar nunca (el fantasma no tiene TCB) */
            WL("[synth-fork] HIJO REAL (inesperado)\n");
            (void)sc3(SYS_exit, 3, 0, 0);
            for (;;) {}
        }
        print_ret(i, pid);
    }
    (void)sc3(SYS_exit, 0, 0, 0);
    for (;;) {}
}
