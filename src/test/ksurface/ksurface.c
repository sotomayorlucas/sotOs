/* ksurface · la superficie del kernel que ve un proceso Linux del invitado.
 *
 * Un hilo de lucAs lleva seL4_TCBFlag_linuxABI (parche 0002): TODAS sus
 * syscalls deberian llegar a orch como fault UnknownSyscall.  En x86_64 el
 * kernel elige la syscall por rdx, y en la ABI de Linux rdx es el TERCER
 * argumento: el invitado lo controla en cualquier syscall.  Este programa hace
 * getpid (que no mira sus argumentos) con rdx = cada selector del kernel y
 * dice que volvio.  Si el kernel atiende el selector en vez de mandar el fault,
 * se nota afuera: DebugPutChar escribe en el serial del host, DebugHalt para
 * la maquina entera.
 *
 *   ksurface <selector> [selector...]      p. ej. ksurface -9 -10 -12 -13 -11
 *   ksurface rax <n> [n...]                p. ej. ksurface rax 1 2 ... 14
 *
 * El modo `rax` es para un kernel que elige la syscall por rax (sotKernel): ahi
 * los numeros chicos son del kernel (1 escribe en su consola, 7..13 IPC, 14
 * objetos) y un hilo interceptado tiene que mandarlos a orch como syscalls
 * Linux.  Cada numero va con argumentos inofensivos para Linux; el 1 lleva el
 * marcador en rdi/rsi (para Linux, write a un fd absurdo: EBADF; si lo atiende
 * el kernel, el marcador aparece en su consola).
 *
 * Para -9 manda, letra por letra, un marcador que este programa nunca imprime:
 * si aparece en el serial, lo escribio el kernel.  Lo corre tools/kernel-surface-gate.py.
 *
 * Binario estatico sin libc (como sysfuzz): ver Makefile.fixture. */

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
#define SYS_getpid 39
#define SYS_exit_group 231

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

static void putnum(i64 v)
{
    char buf[24];
    int i = sizeof(buf) - 1, neg = v < 0;
    u64 u = neg ? (u64)(-v) : (u64)v;
    buf[i] = 0;
    do {
        buf[--i] = (char)('0' + u % 10);
        u /= 10;
    } while (u);
    if (neg)
        buf[--i] = '-';
    puts1(buf + i);
}

static int parse(const char *s, i64 *out)
{
    i64 v = 0;
    int neg = 0;
    if (*s == '-') {
        neg = 1;
        s++;
    }
    if (!*s)
        return -1;
    for (; *s; s++) {
        if (*s < '0' || *s > '9')
            return -1;
        v = v * 10 + (*s - '0');
    }
    *out = neg ? -v : v;
    return 0;
}

/* El marcador va armado al reves para que el binario no lo contenga tal cual. */
static const char mark_rev[] = "\n!JNI-FRUSK";

__attribute__((used, noreturn)) void cmain(i64 argc, char **argv);
void cmain(i64 argc, char **argv)
{
    i64 pid = sc3(SYS_getpid, 0, 0, 0);
    puts1("[ksurface] start pid=");
    putnum(pid);
    puts1("\n");
    int by_rax = argc > 1 && argv[1][0] == 'r';
    if (by_rax) {
        char mark[sizeof(mark_rev)];
        for (int k = 0; k < (int)sizeof(mark_rev) - 1; k++)
            mark[k] = mark_rev[sizeof(mark_rev) - 2 - k];
        mark[sizeof(mark_rev) - 1] = 0;
        for (i64 i = 2; i < argc; i++) {
            i64 n, ret;
            if (parse(argv[i], &n) || n < 0) {
                puts1("[ksurface] bad arg\n");
                continue;
            }
            puts1("[ksurface] rax=");
            putnum(n);
            puts1(" ...\n");
            if (n == 1)
                ret = sc3(n, (i64)mark, (i64)(sizeof(mark) - 1), 0);
            else
                ret = sc3(n, 0, 0, 0);
            puts1("[ksurface] rax=");
            putnum(n);
            puts1(" vuelve ret=");
            putnum(ret);
            puts1("\n");
        }
        puts1("[ksurface] DONE\n");
        sc3(SYS_exit_group, 0, 0, 0);
    }
    for (i64 i = 1; i < argc; i++) {
        i64 sel, ret = 0;
        if (parse(argv[i], &sel)) {
            puts1("[ksurface] bad arg\n");
            continue;
        }
        puts1("[ksurface] sel=");
        putnum(sel);
        puts1(" ...\n");
        if (sel == -9) {
            for (int k = (int)sizeof(mark_rev) - 2; k >= 0; k--)
                ret = sc3(SYS_getpid, mark_rev[k], 0, sel);
        } else {
            ret = sc3(SYS_getpid, 0, 0, sel);
        }
        puts1("[ksurface] sel=");
        putnum(sel);
        puts1(ret == pid ? " getpid-ok\n" : " getpid-DISTINTO ret=");
        if (ret != pid) {
            putnum(ret);
            puts1("\n");
        }
    }
    puts1("[ksurface] DONE\n");
    sc3(SYS_exit_group, 0, 0, 0);
    for (;;)
        ;
}

__asm__(".globl _start\n"
        "_start:\n"
        "  mov (%rsp), %rdi\n"
        "  lea 8(%rsp), %rsi\n"
        "  and $-16, %rsp\n"
        "  call cmain\n"
        "  hlt\n");
