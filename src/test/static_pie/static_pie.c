/* sotOs · un programa como los que trae un visitante: static-pie, con libc, hilos, TLS y fork (tools/static-pie-gate.py).
 * Todo lo que imprime es igual en cualquier Linux; se corre en el del anfitrion y en el señuelo, y se comparan. */
#define _GNU_SOURCE
#include <elf.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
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

static void *brief(void *p) { __atomic_fetch_add((int *)p, 1, __ATOMIC_RELAXED); return 0; }
static void *stay(void *p) { (void)p; pause(); return 0; }

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "muchos") == 0) {           /* no se compara con Linux: se mira que el sistema siga en pie */
        pthread_t h; int n = 0; pthread_attr_t at;
        pthread_attr_init(&at); pthread_attr_setstacksize(&at, 65536);
        while (n < 200 && pthread_create(&h, &at, stay, 0) == 0) n++;
        printf("a la vez=%d\n", n); fflush(stdout);
        sleep(60); return 0;
    }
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
        int ran = 0, made = 0;                                  /* uno por pedido, como un servidor: doscientos, de a uno */
        for (; made < 200; ++made) { if (pthread_create(&a, 0, brief, &ran)) break; pthread_join(a, 0); }
        printf("de a uno=%d,%d\n", made, ran);
    }
    {                                                           /* epoll por cambio: avisa una vez, y otra cuando pasa algo */
        const int ep = epoll_create1(0), ev = eventfd(0, EFD_NONBLOCK); int p2[2]; char c; uint64_t one = 1, sum = 0;
        struct epoll_event e = { .events = EPOLLIN | EPOLLET }, got2[4];
        epoll_ctl(ep, EPOLL_CTL_ADD, ev, &e);
        write(ev, &one, 8); const int n1 = epoll_wait(ep, got2, 4, 0), n2 = epoll_wait(ep, got2, 4, 0);      /* sin leer: 1, 0 */
        write(ev, &one, 8); const int n3 = epoll_wait(ep, got2, 4, 0);                                        /* otro cambio: 1 */
        read(ev, &sum, 8);  const int n4 = epoll_wait(ep, got2, 4, 0);                                        /* vacio: 0 */
        pipe2(p2, O_NONBLOCK); epoll_ctl(ep, EPOLL_CTL_ADD, p2[0], &e);
        write(p2[1], "ab", 2); const int n5 = epoll_wait(ep, got2, 4, 0), n6 = epoll_wait(ep, got2, 4, 0);
        read(p2[0], &c, 1); read(p2[0], &c, 1); write(p2[1], "c", 1); const int n7 = epoll_wait(ep, got2, 4, 0);
        e.events = EPOLLIN | EPOLLONESHOT; epoll_ctl(ep, EPOLL_CTL_MOD, p2[0], &e);
        const int n8 = epoll_wait(ep, got2, 4, 0), n9 = epoll_wait(ep, got2, 4, 0);
        printf("cambio=%d%d%d%d suma=%lu pipe=%d%d%d una=%d%d\n", n1, n2, n3, n4, (unsigned long)sum, n5, n6, n7, n8, n9);
        close(ep); close(ev); close(p2[0]); close(p2[1]);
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
