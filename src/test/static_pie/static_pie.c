/* sotOs · un programa como los que trae un visitante: static-pie, con libc, hilos, TLS y fork (tools/static-pie-gate.py).
 * Todo lo que imprime es igual en cualquier Linux; se corre en el del anfitrion y en el señuelo, y se comparan. */
#define _GNU_SOURCE
#include <elf.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *const names[] = { "uno", "dos", "tres" };      /* punteros: sin reubicarse apuntan a cualquier lado */
static __thread int mine = 41;
static void *thread(void *p) { mine++; usleep(50000); *(int *)p = mine; return p; }       /* si join no espera, se ve */

/* dos hilos sobre un mutex recursivo: si el kernel no les da numeros distintos, los dos creen ser el dueño */
static pthread_mutex_t lock; static volatile long total; static volatile int caught;
static void on_usr1(int s) { (void)s; caught = 1; }
static void *adder(void *own)
{
    const long me = syscall(SYS_gettid);
    *(int *)own = me != getpid() && syscall(SYS_tgkill, getpid(), me, 0) == 0;
    for (int i = 0; i < 300; ++i) {
        pthread_mutex_lock(&lock); pthread_mutex_lock(&lock);
        const long was = total; if (i % 20 == 0) usleep(1000);
        total = was + 1;
        pthread_mutex_unlock(&lock); pthread_mutex_unlock(&lock);
    }
    return 0;
}

int main(int argc, char **argv)
{
    extern const Elf64_Ehdr __ehdr_start;
    int got = 0, status = 0; pthread_t t;
    pthread_create(&t, 0, thread, &got); pthread_join(t, 0);
    printf("tipo=%s nombres=%s,%s,%s hilo=%d mio=%d argc=%d\n", __ehdr_start.e_type == ET_DYN ? "DYN" : "?", names[0], names[1], names[2], got, mine, argc);
    printf("base=%lu phdr=%d entrada=%d\n", getauxval(AT_BASE), getauxval(AT_PHDR) == (unsigned long)&__ehdr_start + __ehdr_start.e_phoff,
           getauxval(AT_ENTRY) == (unsigned long)&__ehdr_start + __ehdr_start.e_entry);
    {
        pthread_t a, b; int oa = 0, ob = 0; pthread_mutexattr_t at;
        pthread_mutexattr_init(&at); pthread_mutexattr_settype(&at, PTHREAD_MUTEX_RECURSIVE); pthread_mutex_init(&lock, &at);
        signal(SIGUSR1, on_usr1); total = 0;
        pthread_create(&a, 0, adder, &oa); pthread_create(&b, 0, adder, &ob);
        const int sent = pthread_kill(a, SIGUSR1);
        pthread_join(a, 0); pthread_join(b, 0);
        printf("suma=%ld numeros=%d,%d señal=%d,%d\n", total, oa, ob, sent, caught);
    }
    fflush(stdout);
    const pid_t kid = fork();
    if (kid == 0) { printf("hijo ve %s y %d\n", names[2], mine); fflush(stdout); _exit(argc > 1 ? 1 : 9); }
    waitpid(kid, &status, 0);
    printf("hijo=%d\n", WEXITSTATUS(status)); fflush(stdout);
    {                                                           /* apagar una pagina y devolverle lo que tenia: lo hace todo recolector */
        char *p = mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        p[0] = 'a'; p[4096] = 'b';
        const int r = mprotect(p, 8192, PROT_NONE) | mprotect(p, 8192, PROT_READ | PROT_WRITE);
        alarm(8); p[4096]++; alarm(0);
        printf("devuelta=%d %c%c\n", r, p[0], p[4096]); fflush(stdout);
        /* y como ubica un cargador una biblioteca: apagar todo, y poner cada pedazo encima.  El hijo tiene que verlo igual */
        mprotect(p, 8192, PROT_NONE);
        char *q = mmap(p, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        q[4096] = 'z';
        const pid_t k = fork();
        if (k == 0) { alarm(8); _exit(q[4096] == 'z' ? 3 : 4); }
        waitpid(k, &status, 0);
        printf("encima=%d %d\n", q == p, WIFEXITED(status) ? WEXITSTATUS(status) : -WTERMSIG(status)); fflush(stdout);
    }
    for (int i = 0; i < 2; ++i) {                               /* escribir donde no se puede: una constante, y una pagina del heap */
        const pid_t bad = fork();
        if (bad == 0) {
            char *p = (char *)(unsigned long)names[0];
            if (i) { p = (char *)(((unsigned long)sbrk(16384) + 4095) & ~4095UL); *p = 1; mprotect(p, 4096, PROT_READ); }
            alarm(8); *(volatile char *)p = 'x'; _exit(0);
        }
        waitpid(bad, &status, 0);
        printf("prohibido=%d\n", WIFSIGNALED(status) ? WTERMSIG(status) : -1); fflush(stdout);
    }
    if (argc == 1) execl("/proc/self/exe", argv[0], "otra", (char *)0);     /* y se vuelve a cargar a si mismo */
    return 0;
}
