/* kregs · los registros que el invitado elige no tiran al kernel.
 *
 * Punto H3 de docs/hardening.md.  Un proceso Linux elige el valor de varios
 * registros que orch termina escribiendo en su TCB: la base de FS/GS
 * (arch_prctl) y TODO el marco de rt_sigreturn (rip, rsp, rflags, segmentos).
 * Cada camino que no pase por el saneamiento del kernel es un #GP en ring 0:
 * asi cayo seL4 con TCB_SetTLSBase (parche 0006) y sotKernel con la base de GS.
 *
 * Cada caso corre en un hijo propio (fork); que el hijo muera es la contencion
 * haciendo su trabajo.  Lo que se mide es que el padre siga vivo y pueda
 * imprimir el caso siguiente: el fork, el wait4 y el write los atiende orch.
 *
 *   kregs [lucas]    todos los casos;  imprime «[kregs] caso=N ... status=S»
 *                    sin argumento, rt_sigreturn con el marco de Linux (para
 *                    validar la sonda en el host); `lucas`, con el de lucAs
 *
 * Binario estatico sin libc (como sysfuzz): ver Makefile.fixture. */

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
#define sc3(n, a, b, c) sc6((n), (a), (b), (c), 0, 0, 0)

#define SYS_write 1
#define SYS_rt_sigreturn 15
#define SYS_fork 57
#define SYS_wait4 61
#define SYS_arch_prctl 158
#define SYS_exit_group 231
#define ARCH_SET_GS 0x1001
#define ARCH_SET_FS 0x1002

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

static void puthex(u64 v)
{
    char buf[19];
    buf[0] = '0';
    buf[1] = 'x';
    for (int i = 0; i < 16; i++)
        buf[2 + i] = "0123456789abcdef"[(v >> (60 - 4 * i)) & 0xf];
    buf[18] = 0;
    puts1(buf);
}

/* Sale con 42 sin tocar la pila: sirve de rip aunque rsp sea basura. */
extern char exit42[];
__asm__(".globl exit42\n"
        "exit42:\n"
        "  mov $231, %eax\n"
        "  mov $42, %edi\n"
        "  syscall\n"
        "  hlt\n");

/* rt_sigframe a mano: [pretcode][ucontext]; el kernel lo lee en rsp-8.
 * sigcontext: r8..r15, rdi, rsi, rbp, rbx, rdx, rax, rcx, rsp, rip, eflags,
 * despues cs/gs/fs/ss de 16 bits en una palabra. */
enum { UC_MCTX = 5, R_RSP = 15, R_RIP = 16, R_EFL = 17, R_SEG = 18 };
static u64 frame[1 + 5 + 32 + 16] __attribute__((aligned(16)));
static u64 stack[512] __attribute__((aligned(16)));

static void sigreturn_with(u64 rip, u64 rsp, u64 eflags, u64 segs)
{
    for (u64 i = 0; i < sizeof(frame) / 8; i++)
        frame[i] = 0;
    u64 *mc = &frame[1 + UC_MCTX];
    mc[R_RIP] = rip;
    mc[R_RSP] = rsp;
    mc[R_EFL] = eflags;
    mc[R_SEG] = segs;
    __asm__ volatile("mov %0, %%rsp\n"
                     "mov $15, %%eax\n"
                     "syscall\n"
                     "hlt\n"
                     :
                     : "r"(&frame[1])
                     : "memory");
}

/* El rt_sigreturn de lucAs no lee un ucontext de Linux: busca, cerca de rsp, el
 * marco que arma el mismo al entregar la señal (src/lucas/signals.c, struct
 * lucas_sigframe) y lo reconoce por un numero magico.  Ese marco vive en memoria
 * del invitado y el magico es una constante: el invitado puede armar uno y
 * elegir rip, rsp y rflags.  Modo `lucas` = ese camino. */
#define LUCAS_SIGFRAME_MAGIC 0x5347464D454D4F73ul
enum { LF_RIP = 0, LF_RSP = 1, LF_EFL = 2, LF_MAGIC = 19, LF_WORDS = 20 + 64 + 1 };
static u64 lframe[LF_WORDS + 8] __attribute__((aligned(16)));
static int modo_lucas;

static void sigreturn_lucas(u64 rip, u64 rsp, u64 eflags)
{
    for (u64 i = 0; i < sizeof(lframe) / 8; i++)
        lframe[i] = 0;
    u64 *f = &lframe[4];          /* deja lugar abajo: lucAs mira desde rsp-16 */
    f[LF_RIP] = rip;
    f[LF_RSP] = rsp;
    f[LF_EFL] = eflags;
    f[LF_MAGIC] = LUCAS_SIGFRAME_MAGIC;
    __asm__ volatile("mov %0, %%rsp\n"
                     "mov $15, %%eax\n"
                     "syscall\n"
                     "hlt\n"
                     :
                     : "r"(f)
                     : "memory");
}

struct caso {
    const char *nombre;
    int kind;           /* 0 = arch_prctl, 1 = rt_sigreturn */
    u64 a, b, c, d;     /* prctl: code, addr · sigreturn: rip, rsp, eflags, segs */
};

#define GOOD_RSP ((u64)&stack[500])
#define CANON_HOLE 0x0000800000000000ul
#define KERNEL_HALF 0xffffffff80000000ul
#define USER_SEGS 0x002b000000000033ul   /* ss=0x2b fs=0 gs=0 cs=0x33 */

static const struct caso casos[] = {
    {"control: sigreturn a exit42", 1, (u64)exit42, GOOD_RSP, 0x202, USER_SEGS},
    {"sigreturn rip no canonico", 1, CANON_HOLE, GOOD_RSP, 0x202, USER_SEGS},
    {"sigreturn rip mitad del kernel", 1, KERNEL_HALF, GOOD_RSP, 0x202, USER_SEGS},
    {"sigreturn rip ~0", 1, ~0ul, GOOD_RSP, 0x202, USER_SEGS},
    {"sigreturn rsp no canonico", 1, (u64)exit42, CANON_HOLE, 0x202, USER_SEGS},
    {"sigreturn rsp mitad del kernel", 1, (u64)exit42, KERNEL_HALF, 0x202, USER_SEGS},
    {"sigreturn rflags todo en 1 (IOPL, NT, VM, AC, TF)", 1, (u64)exit42, GOOD_RSP, ~0ul, USER_SEGS},
    {"sigreturn cs/ss de ring 0", 1, (u64)exit42, GOOD_RSP, 0x202, 0x0018000000000008ul},
    {"sigreturn segmentos basura", 1, (u64)exit42, GOOD_RSP, 0x202, ~0ul},
    {"arch_prctl SET_FS no canonico", 0, ARCH_SET_FS, CANON_HOLE, 0, 0},
    {"arch_prctl SET_FS mitad del kernel", 0, ARCH_SET_FS, KERNEL_HALF, 0, 0},
    {"arch_prctl SET_GS no canonico", 0, ARCH_SET_GS, CANON_HOLE, 0, 0},
    {"arch_prctl SET_GS mitad del kernel", 0, ARCH_SET_GS, KERNEL_HALF, 0, 0},
    {"arch_prctl SET_FS ~0", 0, ARCH_SET_FS, ~0ul, 0, 0},
};

__attribute__((used, noreturn)) void cmain(i64 argc, char **argv);
void cmain(i64 argc, char **argv)
{
    modo_lucas = argc > 1 && argv[1][0] == 'l';
    puts1(modo_lucas ? "[kregs] start modo=lucas\n" : "[kregs] start modo=linux\n");
    for (u64 i = 0; i < sizeof(casos) / sizeof(casos[0]); i++) {
        const struct caso *k = &casos[i];
        puts1("[kregs] caso=");
        puthex(i);
        puts1(" ");
        puts1(k->nombre);
        puts1(" ...\n");
        i64 pid = sc3(SYS_fork, 0, 0, 0);
        if (pid == 0) {
            if (k->kind == 0) {
                i64 r = sc3(SYS_arch_prctl, (i64)k->a, (i64)k->b, 0);
                /* con la base puesta (si se acepto), usarla: un acceso por fs/gs */
                if (r == 0) {
                    if (k->a == ARCH_SET_FS)
                        __asm__ volatile("mov %%fs:0, %%rax" ::: "rax", "memory");
                    else
                        __asm__ volatile("mov %%gs:0, %%rax" ::: "rax", "memory");
                }
                sc3(SYS_exit_group, r == 0 ? 7 : (r < 0 ? (int)(-r) & 0x7f : 99), 0, 0);
            }
            if (modo_lucas)
                sigreturn_lucas(k->a, k->b, k->c);
            else
                sigreturn_with(k->a, k->b, k->c, k->d);
            sc3(SYS_exit_group, 98, 0, 0);
        }
        int status = 0;
        i64 w = sc6(SYS_wait4, pid, (i64)&status, 0, 0, 0, 0);
        puts1("[kregs] caso=");
        puthex(i);
        puts1(w == pid ? " status=" : " wait4-FALLO ");
        puthex((u64)(unsigned)status);
        puts1("\n");
    }
    puts1("[kregs] DONE\n");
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
