/*
 * sotOs · truth-core (M1) — the single source of truth.
 *
 * Thin accessors over the REAL sotbox state (lucas_state).  See include/lucas/
 * truth.h for the architecture: /proc renders the Linux view from here, and a
 * future libsot/sotctl renders the native operator view from the SAME accessors
 * — so there is never a second source of truth.  NO new state lives here.
 */
#include <lucas/truth.h>
#include "state.h"
#include <lucas/vma_table.h>
#include <lucas/procd_view.h>
#include <sotos/pidrand.h>
#include <lucas/persona_session.h>
#include <lucas/clock.h>              /* el arranque que la persona declara */
#include "../../persona/sentinel.h"
#include <string.h>
#include <stdio.h>

const char *truth_proc_exe(const struct lucas_state *st)
{
    if (st && st->exe_path[0]) {
        const char *e = st->exe_path;
        if (e[0] == '/') return e;             /* already an absolute path */
        /* A non-absolute argv[0].  Map the persona's real bash (spawned as the
         * binstore name "alpine-bash") to its canonical path so /proc/self/exe
         * is coherent with /proc/self/maps; any other non-absolute argv[0] in the
         * honey context is a busybox multi-call applet → /bin/busybox (exactly
         * what a real Alpine reports for ls/cat/… after resolving the symlink). */
        if (strstr(e, "bash")) return "/bin/bash";

        /* UN argv[0] NO ABSOLUTO NO SIGNIFICA BUSYBOX.
         *
         * Esta regla se escribio cuando la unica persona era Alpine, donde un
         * nombre suelto SI es un applet del multi-call y `/bin/busybox` es la
         * respuesta correcta.  Con personas glibc contesta mal: el proceso
         * informa sobre SI MISMO que es busybox, en una caja que dice ser
         * Debian o Fedora.  Es una regla estirada mas alla de donde vale.
         *
         * En una distro glibc el binario vive en `/usr/bin/<nombre>` — las
         * tres estan usr-merged— asi que esa es la respuesta. */
        {
            extern int lucas_persona_session_get(uint32_t, lucas_persona_t *);
            lucas_persona_t pc;
            if (st && st->cow_session &&
                lucas_persona_session_get(st->cow_session, &pc) &&
                pc.libc[0] && strcmp(pc.libc, "musl") != 0) {
                static char up[160];
                snprintf(up, sizeof up, "/usr/bin/%s", e);
                return up;
            }
        }
        return "/bin/busybox";
    }
    return "/bin/busybox";   /* a no-exe context (early boot / kthread) */
}

int truth_proc_cmdline(const struct lucas_state *st, char *out, size_t cap)
{
    if (!out || cap == 0) return 0;
    const char *exe = truth_proc_exe(st);
    size_t n = 0;
    while (exe[n] && n + 1 < cap) { out[n] = exe[n]; n++; }
    out[n++] = '\0';   /* argv[0] is NUL-terminated · /proc/<pid>/cmdline format */
    return (int)n;
}

const char *truth_proc_cwd(const struct lucas_state *st)
{
    if (st && st->cwd[0]) return st->cwd;
    return "/";
}

/* ── fd table ─────────────────────────────────────────────────────────────── */

int truth_proc_fd_max(void) { return LUCAS_MAX_FDS; }

int truth_proc_fd_open(const struct lucas_state *st, int fd)
{
    if (!st || fd < 0 || fd >= LUCAS_MAX_FDS) return 0;
    return st->fds[fd].kind != LUCAS_FD_INVALID;
}

int truth_proc_fd_target(const struct lucas_state *st, int fd, char *out, size_t cap)
{
    if (!truth_proc_fd_open(st, fd) || !out || cap == 0) return -1;
    const lucas_fd_t *e = &st->fds[fd];
    /* A stable-ish synthetic inode per fd (real /proc shows socket:[N]/pipe:[N]
     * with the kernel inode; we don't expose seL4 identity, so derive it). */
    unsigned long ino = 30000UL + (unsigned long)fd;
    int n;
    switch (e->kind) {
    case LUCAS_FD_VFS:
        n = snprintf(out, cap, "%s", e->fd_path[0] ? e->fd_path : "/");
        break;
    case LUCAS_FD_SOCKET:
        n = snprintf(out, cap, "socket:[%lu]", ino);
        break;
    case LUCAS_FD_PIPE_READ:
    case LUCAS_FD_PIPE_WRITE:
        n = snprintf(out, cap, "pipe:[%lu]", ino);
        break;
    case LUCAS_FD_EPOLL:
        n = snprintf(out, cap, "anon_inode:[eventpoll]");
        break;
    case LUCAS_FD_FB:
        n = snprintf(out, cap, "/dev/fb0");
        break;
    case LUCAS_FD_NULL:
        n = snprintf(out, cap, "/dev/null");
        break;
    case LUCAS_FD_URANDOM:
        n = snprintf(out, cap, "/dev/urandom");
        break;
    case LUCAS_FD_STDIO:
    default:
        n = snprintf(out, cap, "/dev/pts/0");   /* the console tty */
        break;
    }
    return (n < 0) ? -1 : n;
}

/* ── process identity / accounting ────────────────────────────────────────── */

const char *truth_proc_comm(const struct lucas_state *st, char *out, size_t cap)
{
    if (!out || cap == 0) return out;
    const char *exe = truth_proc_exe(st);            /* absolute, persona-mapped */
    const char *base = exe;
    for (const char *p = exe; *p; ++p) if (*p == '/') base = p + 1;
    size_t i = 0;
    while (base[i] && i + 1 < cap) { out[i] = base[i]; i++; }
    out[i] = '\0';
    return out;
}

void truth_get_process(const struct lucas_state *st, struct truth_process *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->pid     = st ? (int)st->display_pid : 1;
    out->ppid    = 1;            /* the honey shell's parent is the sshd persona (pid 1 default) */
    out->uid     = 0;            /* the honey session logs in as root */
    out->gid     = 0;
    out->state   = 'R';
    out->threads = 1;

    /* VM accounting from REAL state: a base text/data span + the live heap + the
     * live mmap region (page-granular numbers a prober reads as plausible). */
    unsigned long heap = (st && st->brk_top > st->brk_base)
                           ? (unsigned long)(st->brk_top - st->brk_base) : 0;
    /* El mmap sale de la SUMA DE RANGOS, no del span hasta el high-water.
     *
     * Era (mmap_high_water - 0x40000000): un span que incluye los huecos entre
     * mapeos y que solo crece, aunque todo se haya desmapeado.  En Linux
     * VmSize ES la suma de los tamaños de las VMAs, asi que el span era una
     * aproximacion "plausible para un prober" y no el numero real.
     *
     * Que sean distintos rompio MMapTest.ExceedLimitAS de una forma que costo
     * una corrida entender: el test LEE VmSize, fija RLIMIT_AS en
     * vss + 20 MiB, y despues mmapea esperando que falle.  Si la contabilidad
     * que aplica el limite no es la misma que el test leyo, el resultado es
     * arbitrario — y lo fue: 84 casos dejaron de ejecutarse.
     *
     * Ahora los dos consumidores —este reporte y lucas_as_would_exceed— leen
     * vma_table_total.  Un solo numero, que ademas es el correcto. */
    unsigned long mmap = st ? (unsigned long)vma_table_total(&st->vmas) : 0;
    out->vm_size_kb = (2048UL * 1024 + heap + mmap) / 1024;   /* 2 MiB base + heap + mapeos */
    out->vm_rss_kb  = out->vm_size_kb / 2;
    out->vm_stk_kb  = 132;

    int n = 0, fmax = truth_proc_fd_max();
    for (int fd = 0; fd < fmax; ++fd) if (truth_proc_fd_open(st, fd)) ++n;
    out->fd_count = n;
}

/* ── live process enumeration ─────────────────────────────────────────────── */

int truth_display_pid(struct lucas_state *st)
{
    if (!st) return 1;
    if (st->display_pid == 0)
        st->display_pid = sotos_pid_display((uint32_t)st->synthetic_pid);
    return (int)st->display_pid;
}

int truth_list_processes(struct truth_proc_entry *out, int max)
{
    if (!out || max <= 0) return 0;
    int count = 0;
    /* Walk the procd table (bounded scan · sparse slots tolerated).  Each valid
     * slot is a live sotbox; the guest-visible pid is the deterministic
     * sotos_pid_display() of its synthetic_pid (same map getpid uses). */
    for (uint32_t slot = 1; slot < 256 && count < max; ++slot) {
        lucas_proc_view_t v;
        if (lucas_proct_load(slot, &v) != 0 || !v.valid || v.synthetic_pid == 0)
            continue;
        struct truth_proc_entry *e = &out[count++];
        e->pid   = (int)sotos_pid_display(v.synthetic_pid);
        e->ppid  = v.ppid ? (int)sotos_pid_display(v.ppid) : 1;
        /* proc_state_t → R/S/D/Z (default S like a parked sotbox). */
        e->state = (v.state == 0) ? 'R' : 'S';
        e->tier  = v.tier;
        /* ABI v2 · carry comm + owning SSH session (Task 5 does the filtering). */
        memcpy(e->comm, v.comm, sizeof(e->comm));
        e->comm[sizeof(e->comm) - 1] = '\0';
        e->cow_session = v.cow_session;
    }
    return count;
}

int truth_list_session_processes(unsigned cow_session,
                                 struct truth_proc_entry *out, int max)
{
    if (!out || max <= 0) return 0;
    if (cow_session == 0) return 0;   /* operator / non-session → pure synth persona */
    int count = 0;
    for (uint32_t slot = 1; slot < 256 && count < max; ++slot) {
        lucas_proc_view_t v;
        if (lucas_proct_load(slot, &v) != 0 || !v.valid || v.synthetic_pid == 0)
            continue;
        if (v.cow_session != cow_session)
            continue;
        struct truth_proc_entry *e = &out[count++];
        e->pid   = (int)sotos_pid_display(v.synthetic_pid);
        e->ppid  = v.ppid ? (int)sotos_pid_display(v.ppid) : 1;
        e->state = (v.state == 0) ? 'R' : 'S';
        e->tier  = v.tier;
        memcpy(e->comm, v.comm, sizeof(e->comm));
        e->comm[sizeof(e->comm) - 1] = '\0';
        e->cow_session = v.cow_session;
    }
    return count;
}

/* ── la MAQUINA ─────────────────────────────────────────────────────────────
 *
 * El porque, y la lista de las cinco constantes que reemplaza, en
 * include/lucas/truth.h.  Regla: ningun renderer de /proc o /sys vuelve a
 * escribir un numero de maquina a mano.
 */
unsigned long long orch_ram_total_bytes(void);
unsigned long long orch_ram_in_use_bytes(void);
unsigned long long orch_ram_committed_bytes(void);
extern void lucas_now_realtime(int64_t *sec, int64_t *nsec);
extern uint64_t lucas_clock_now_tsc(void);

/* CPUs visibles.  Hoy es 1 y es la VERDAD, no una huella: seL4 corre aqui sin
 * SMP y no hay planificador multi-core detras.  Vive en truth-core igual, con
 * nombre, para que el dia que la caja tenga vCPUs de verdad haya UN lugar que
 * cambiar — y no cinco constantes repartidas como paso con la RAM.
 *
 * Importa mas de lo que parece: con una sola CPU, Go fija GOMAXPROCS=1, la JVM
 * asigna un unico hilo de GC, y cualquier evasion elemental asume sandbox de
 * analisis.  El dia que se pueda dar mas, se da aca. */
#define TRUTH_CPUS 1

void truth_get_machine(const struct lucas_state *st, struct truth_machine *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));

    unsigned long long total = orch_ram_total_bytes();
    unsigned long long used  = orch_ram_in_use_bytes();      /* por caja */
    unsigned long long comm  = orch_ram_committed_bytes();   /* por maquina */
    if (used > total) used = total;
    if (comm > total) comm = total;      /* nunca libre negativo */

    out->ram_total  = total;
    /* MemFree resta lo COMPROMETIDO, no lo que una caja usa · son dos hechos
     * distintos.  Con `used` daba MemFree == MemTotal en un sistema arrancado,
     * que es tan delator como la constante que esto reemplazo: no existe un
     * Linux donde toda la RAM este libre. */
    out->ram_free   = total - comm;
    out->cpus       = TRUTH_CPUS;
    /* Uptime real · el TSC desde el arranque, a 2.5 GHz nominales (el mismo
     * reloj que ya usa el resto del sistema).  Era la cadena fija
     * "184273.45 1472918.32" en /proc/uptime: mas de dos dias de actividad en
     * una maquina recien arrancada, que contradice cualquier btime coherente. */
    {
        int64_t now_s = 0, now_ns = 0;
        lucas_now_realtime(&now_s, &now_ns);
        unsigned long long up = lucas_clock_now_tsc() / 2500000000ULL;
        /* … MAS lo que la persona declara que llevaba encendida.  `btime` de
         * aca abajo se deriva de este numero, asi que las dos respuestas se
         * mueven juntas por construccion: no hay forma de que se contradigan
         * porque no son dos numeros, es uno. */
        up += (unsigned long long)lucas_persona_uptime_offset();
        out->uptime_sec = up;
        out->boot_epoch = (now_s > (int64_t)up) ? (unsigned long long)now_s - up
                                                : (unsigned long long)now_s;
    }

    /* Cuota de la caja · todavia no hay manifiesto con limites por sotBox, asi
     * que NO se inventa una: 0 significa "sin cuota" y el renderer de cgroup v2
     * escribe la cadena literal "max", que es lo que Linux pone cuando no hay
     * limite.  Un numero inventado aqui haria que una JVM dimensionara su heap
     * contra un techo que nadie impuso — peor que no tener el archivo. */
    out->mem_max     = 0;
    out->mem_current = used;

    /* Identidad en la jerarquia unificada.  Una raiz pelada ("0::/") le dice a
     * systemd-detect-virt y a cualquier heuristica anti-analisis que algo no
     * esta bien; una caja modelada como contenedor OCI tiene su propio nodo. */
    {
        unsigned pid = (st != NULL) ? (unsigned)truth_display_pid((struct lucas_state *)st) : 1u;
        snprintf(out->cgroup_path, sizeof(out->cgroup_path),
                 "/docker/%016llx", (unsigned long long)pid * 0x9E3779B97F4A7C15ULL);
    }
}

unsigned long long truth_cpu_mask(const struct lucas_state *st)
{
    struct truth_machine m;
    truth_get_machine(st, &m);
    int n = (m.cpus > 0 && m.cpus < 64) ? m.cpus : 1;
    return (n >= 64) ? ~0ULL : ((1ULL << n) - 1ULL);
}

/* ── ver truth.h ──────────────────────────────────────────────────────────── */
void lucas_sentinel_fact(const struct lucas_state *st, const char *dom,
                         const char *truth, const char *presented,
                         const char *obs)
{
    sentinel_note(SENTINEL_QUERY, st ? st->synthetic_pid : 0,
                  dom, truth, presented, obs);
}

/* ── ver truth.h ──────────────────────────────────────────────────────────── */
void lucas_net_identity(uint32_t *ip_be, uint32_t *mask_be, uint32_t *gw_be)
{
    /* 10.0.2.15/24 con salida en 10.0.2.2 · la red que QEMU le da al invitado.
     * En orden de red: 10.0.2.15 → 0x0F02000A leido como uint32 little endian. */
    if (ip_be)   *ip_be   = 0x0F02000Au;   /* 10.0.2.15      */
    if (mask_be) *mask_be = 0x00FFFFFFu;   /* 255.255.255.0  */
    if (gw_be)   *gw_be   = 0x0202000Au;   /* 10.0.2.2       */
}
