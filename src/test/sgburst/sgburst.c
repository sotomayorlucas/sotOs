/* sgburst · la regla de rafagas de sotGuard vista desde el invitado (H5).
 *
 *   sgburst fast <n>          n write() de 1 byte seguidos a /tmp/sgburst.out
 *   sgburst slow <n> <ms>     lo mismo, con nanosleep(ms) entre uno y otro
 *
 * Escribe a un fd >= 3: los de 1 y 2 son consola y src/lucas/anomaly.c no los
 * cuenta.  Imprime cuantos ticks de TSC llevo cada modo, para que el gate pueda
 * decir si la rafaga de verdad cupo en la ventana de 1 ms.  Lo corre
 * tools/sotguard-burst-gate.py.  Binario estatico sin libc (como ksurface). */

typedef unsigned long u64;
typedef long i64;

static i64 sc3(i64 n, i64 a, i64 b, i64 c)
{
    i64 ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(n), "D"(a), "S"(b), "d"(c)
                     : "rcx", "r11", "memory");
    return ret;
}

#define SYS_write 1
#define SYS_open 2
#define SYS_close 3
#define SYS_nanosleep 35
#define SYS_getpid 39
#define SYS_exit_group 231

static u64 rdtsc(void)
{
    unsigned lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((u64)hi << 32) | lo;
}

static u64 slen(const char *s)
{
    u64 n = 0;
    while (s[n])
        n++;
    return n;
}

static void puts1(const char *s)
{
    sc3(SYS_write, 1, (i64)s, (i64)slen(s));
}

static void putnum(u64 u)
{
    char buf[24];
    int i = sizeof(buf) - 1;
    buf[i] = 0;
    do {
        buf[--i] = (char)('0' + u % 10);
        u /= 10;
    } while (u);
    puts1(buf + i);
}

static i64 parse(const char *s)
{
    i64 v = 0;
    if (!*s)
        return -1;
    for (; *s; s++) {
        if (*s < '0' || *s > '9')
            return -1;
        v = v * 10 + (*s - '0');
    }
    return v;
}

static void die(const char *why)
{
    puts1("[sgburst] ERROR ");
    puts1(why);
    puts1("\n");
    sc3(SYS_exit_group, 2, 0, 0);
    __builtin_unreachable();
}

__attribute__((used, noreturn)) void cmain(i64 argc, char **argv);
void cmain(i64 argc, char **argv)
{
    if (argc < 3)
        die("uso: sgburst fast <n> | slow <n> <ms>");
    int slow = argv[1][0] == 's';
    i64 n = parse(argv[2]);
    i64 ms = slow ? (argc > 3 ? parse(argv[3]) : -1) : 0;
    if (n <= 0 || ms < 0)
        die("argumentos");
    i64 fd = sc3(SYS_open, (i64)"/tmp/sgburst.out", 01 | 0100 | 01000, 0644);
    if (fd < 3)
        die("open");
    struct { i64 sec, nsec; } ts = { ms / 1000, (ms % 1000) * 1000000 };
    u64 t0 = rdtsc();
    for (i64 i = 0; i < n; i++) {
        if (sc3(SYS_write, fd, (i64)"x", 1) != 1)
            die("write");
        if (slow)
            sc3(SYS_nanosleep, (i64)&ts, 0, 0);
    }
    u64 t1 = rdtsc();
    sc3(SYS_close, fd, 0, 0);
    puts1("[sgburst] ");
    puts1(slow ? "slow" : "fast");
    puts1(" pid=");
    putnum((u64)sc3(SYS_getpid, 0, 0, 0));
    puts1(" writes=");
    putnum((u64)n);
    puts1(" tsc=");
    putnum(t1 - t0);
    puts1(" DONE\n");
    sc3(SYS_exit_group, 0, 0, 0);
    __builtin_unreachable();
}

__asm__(".globl _start\n"
        "_start:\n"
        "  xor %rbp, %rbp\n"
        "  mov (%rsp), %rdi\n"
        "  lea 8(%rsp), %rsi\n"
        "  and $-16, %rsp\n"
        "  call cmain\n"
        "  hlt\n");
