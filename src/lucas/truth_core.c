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
#include "../../persona/persona.h"

/* Lo que la caja TIENE, antes de proyectar la persona · ver truth.h */
static int                g_real_cpus = 1;
static unsigned long long g_real_ram;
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
     * with the kernel inode; we don't expose sotKernel identity, so derive it). */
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
    case LUCAS_FD_EVENTFD:  n = snprintf(out, cap, "anon_inode:[eventfd]");  break;
    case LUCAS_FD_TIMERFD:  n = snprintf(out, cap, "anon_inode:[timerfd]");  break;
    case LUCAS_FD_SIGNALFD: n = snprintf(out, cap, "anon_inode:[signalfd]"); break;
    case LUCAS_FD_INOTIFY:  n = snprintf(out, cap, "anon_inode:inotify");    break;
    case LUCAS_FD_PIDFD:    n = snprintf(out, cap, "anon_inode:[pidfd]");    break;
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
    /* UID/GID · la MISMA pregunta que contesta getuid()/getgid(), no un 0 fijo.  Era «la sesion señuelo entra como root» escrito como constante, y
     * para cualquier proceso que no es de esa sesion (la consola del operador, un binario de la imagen) getuid() decia 1000 mientras la linea
     * `Uid:` de /proc/self/status decia 0: dos puertas al mismo hecho, y la que miraba un binario evasivo cruzaba una contra la otra. */
    {
        extern uint32_t lucas_persona_guest_uid(struct lucas_state *);
        extern uint32_t lucas_persona_guest_gid(struct lucas_state *);
        out->uid = st ? (int)lucas_persona_guest_uid((struct lucas_state *)st) : 0;
        out->gid = st ? (int)lucas_persona_guest_gid((struct lucas_state *)st) : 0;
    }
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
        st->display_pid = sotbox_pid_display_for(st);
    return (int)st->display_pid;
}

/* PIDUNI · the pid to SHOW for a procd slot.
 *
 * procd mints its own synthetic_pid from a monotonic counter (src/procd/table.c
 * · g_next_pid++), which is a different space from orch's slot+1. Rendering
 * sotos_pid_display() of it produced a THIRD number for a process whose
 * getpid() answered something else, so a guest could fork a child, be handed a
 * pid, and find no such entry under /proc.
 *
 * When a live sotbox owns the slot, its display_pid is the answer -- the same
 * value getpid() and fork() give. When none does (a synth-fork persona, a
 * sotinit unit), fall back to the old rendering: those have no sotbox to agree
 * with, and they are exactly the entries the guest never created and cannot
 * hold a pid for. */
static int truth_pid_for_slot(uint32_t procd_slot, uint32_t procd_pid)
{
    extern uint32_t sotbox_display_pid_for_procd_slot(uint32_t procd_slot);
    uint32_t d = sotbox_display_pid_for_procd_slot(procd_slot);
    return d ? (int)d : (int)sotos_pid_display(procd_pid);
}

/* Same translation for a PARENT, which is named by procd pid rather than by
 * slot. Renumbering children without renumbering the ppid that points at them
 * would leave `ps` showing processes whose parent does not exist -- a different
 * incoherence, not a smaller one. Scans procd's table; `ps` is a cold path and
 * the guest's own processes are the only ones that can be found this way. */
int truth_pid_for_procd_pid(uint32_t procd_pid)
{
    if (procd_pid == 0) return 1;                 /* no parent -> init */
    for (uint32_t s = 1; s < 256; ++s) {
        lucas_proc_view_t pv;
        if (lucas_proct_load(s, &pv) != 0 || !pv.valid) continue;
        if (pv.synthetic_pid != procd_pid) continue;
        return truth_pid_for_slot(s, procd_pid);
    }
    /* Not in the table: it died.  Its display pid is remembered (a process group outlives its leader, and its pgid is still
     * the dead leader's pid); only a pid nobody ever showed falls back to the map. */
    extern uint32_t sotbox_display_pid_for_dead_procd_pid(uint32_t procd_pid);
    uint32_t d = sotbox_display_pid_for_dead_procd_pid(procd_pid);
    return d ? (int)d : (int)sotos_pid_display(procd_pid);
}

int truth_list_processes(struct truth_proc_entry *out, int max)
{
    if (!out || max <= 0) return 0;
    int count = 0;
    /* Walk the procd table (bounded scan · sparse slots tolerated).  Each valid
     * slot is a live sotbox.
     *
     * PIDUNI · this comment used to say the guest-visible pid was
     * "sotos_pid_display() of its synthetic_pid (same map getpid uses)". Same
     * map, yes -- but applied to a DIFFERENT input. procd's synthetic_pid is its
     * own monotonic counter, not orch's slot+1, so `ps` and getpid() disagreed
     * about the same process. truth_pid_for_slot resolves through the sotbox
     * that owns the slot. */
    for (uint32_t slot = 1; slot < 256 && count < max; ++slot) {
        lucas_proc_view_t v;
        if (lucas_proct_load(slot, &v) != 0 || !v.valid || v.synthetic_pid == 0)
            continue;
        if (v.state == 5 /* PROC_STATE_DEAD */) continue;   /* 9w · cosechado: no existe */
        struct truth_proc_entry *e = &out[count++];
        e->pid   = truth_pid_for_slot(slot, v.synthetic_pid);
        e->ppid  = truth_pid_for_procd_pid(v.ppid);
        /* proc_state_t → R/S/D/Z (default S like a parked sotbox) · T si la caja esta parada (jobctl.c). */
        e->state = (v.state == 0) ? 'R' : (v.state == 4 /* ZOMBIE */) ? 'Z' : 'S';
        { extern int lucas_procd_slot_is_stopped(uint32_t); if (lucas_procd_slot_is_stopped(slot)) e->state = 'T'; }
        { extern void lucas_procd_slot_cpu_ticks(uint32_t, uint64_t *, uint64_t *); uint64_t ut = 0, stm = 0;
          lucas_procd_slot_cpu_ticks(slot, &ut, &stm); e->utime = (unsigned long)ut; e->stime = (unsigned long)stm; }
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
        /* 9w · un proceso COSECHADO no existe. Se renderizaba igual, como 'S':
         * medido, tres `sh -c` ya terminados seguian en el `ps` del atacante,
         * y encima con pids que no eran los que $$ les habia dicho (la ranura
         * ya estaba libre y el pid caia al hash de procd). Un zombie de verdad
         * (sin cosechar) si se lista, como Z, que es lo que hace Linux. */
        if (v.state == 5 /* PROC_STATE_DEAD */) continue;
        struct truth_proc_entry *e = &out[count++];
        e->pid   = truth_pid_for_slot(slot, v.synthetic_pid);
        e->ppid  = truth_pid_for_procd_pid(v.ppid);
        e->state = (v.state == 0) ? 'R' : (v.state == 4 /* ZOMBIE */) ? 'Z' : 'S';
        { extern int lucas_procd_slot_is_stopped(uint32_t); if (lucas_procd_slot_is_stopped(slot)) e->state = 'T'; }
        { extern void lucas_procd_slot_cpu_ticks(uint32_t, uint64_t *, uint64_t *); uint64_t ut = 0, stm = 0;
          lucas_procd_slot_cpu_ticks(slot, &ut, &stm); e->utime = (unsigned long)ut; e->stime = (unsigned long)stm; }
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

/* CPUs visibles.  Hoy es 1 y es la VERDAD, no una huella: sotKernel corre aqui sin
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

    /* ── LOS PROCESADORES Y LA MEMORIA SALEN DE LOS HECHOS ────────────────
     *
     * `ncpu` y `ram_bytes` estaban declarados en cada persona, los invariantes
     * validaban la mascara de afinidad contra el primero, y no los proyectaba
     * nadie: las tres personas declaraban 4, 8 y 16 procesadores y las tres
     * contestaban 1, con los mismos 4 GB.  Un servidor de base de datos de
     * produccion con un procesador es un delator tan barato como el `up 0
     * min` que ya se arreglo — y era el propio centinela el que lo mostraba,
     * con la verdad y lo presentado coincidiendo en el dominio `cpu`.
     *
     * Va aca y en ningun otro lado: truth.h designa este punto de despacho
     * para la transformacion, `truth_cpu_mask` ya deriva de `out->cpus`, y
     * /proc/cpuinfo, /proc/stat y /sys/devices/system/cpu se renderizan desde
     * esto.  Poner el numero en cada renderer seria volver a tener cuatro
     * copias del mismo hecho.
     *
     * LA MEMORIA LIBRE SE ESCALA, no se copia: declarar 16 GB totales y dejar
     * los 3.4 GB libres reales daria una maquina con el 79% de la RAM ocupada
     * por nada, que contradice el /proc/meminfo y el `top` de al lado.
     *
     * RIESGO CONOCIDO, dicho aca: declarar mas RAM de la que hay hace que un
     * runtime que dimensiona su heap contra MemTotal —una JVM, un Go con
     * GOMEMLIMIT— pida memoria que no existe y muera.  Es el mismo argumento
     * que mantiene `mem_max` en 0 unas lineas mas abajo, con la diferencia de
     * que MemTotal SI tiene que mentir para que la persona se sostenga.  La
     * cuota de cgroup sigue diciendo "max". */
    {
        /* LO REAL SE GUARDA ANTES DE PROYECTAR.
         *
         * El centinela anota la verdad contra lo mostrado, y su verdad no
         * puede salir de `truth_get_machine` una vez que esta proyecta: al
         * poner ncpu en cuatro, el volcado paso a decir «4 procesador(es)»
         * en las DOS columnas sobre una caja que tiene uno.  Proyectar sin
         * esto convierte al centinela en un eco de la mentira. */
        g_real_cpus = out->cpus;
        g_real_ram  = out->ram_total;

        const Persona *pa = persona_active();
        if (pa) {
            if (pa->ncpu > 0 && pa->ncpu < 64) out->cpus = pa->ncpu;
            if (pa->ram_bytes > 0) {
                unsigned long long libre_real = out->ram_free;
                unsigned long long total_real = out->ram_total;
                out->ram_total = (unsigned long long)pa->ram_bytes;
                out->ram_free  = total_real ? (unsigned long long)
                    ((__uint128_t)out->ram_total * libre_real / total_real)
                    : out->ram_total / 2;
            }
        }
    }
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

    /* Identidad en la jerarquia unificada.  La persona es una MAQUINA (DMI de DigitalOcean, /sbin/init
     * como pid 1, sin /.dockerenv, postgres nativo): su cgroup es la raiz, que es lo que un Alpine con
     * OpenRC muestra.  Antes decia "/docker/<16 hex>" -- un id de Docker tiene 64 -- y contradecia todo
     * lo demas en la primera lectura de /proc/self/cgroup (medido en la sesion de pentest). */
    (void)st;
    snprintf(out->cgroup_path, sizeof(out->cgroup_path), "/");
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
/* "192.168.40.22" → 0x1628A8C0 (orden de red).  Devuelve 0 si no parsea, que
 * es la señal de «no hay hecho declarado usable» y no una direccion. */
static uint32_t ipv4_parse(const char *s)
{
    uint32_t o[4] = {0,0,0,0};
    int i = 0;
    if (!s || !*s) return 0;
    for (; i < 4; ++i) {
        if (*s < '0' || *s > '9') return 0;
        uint32_t v = 0;
        while (*s >= '0' && *s <= '9') { v = v * 10 + (uint32_t)(*s - '0'); ++s; }
        if (v > 255) return 0;
        o[i] = v;
        if (i < 3) { if (*s != '.') return 0; ++s; }
    }
    if (*s) return 0;
    return o[0] | (o[1] << 8) | (o[2] << 16) | (o[3] << 24);
}

void lucas_net_identity(uint32_t *ip_be, uint32_t *mask_be, uint32_t *gw_be)
{
    /* ── LA RED TAMBIEN SALE DE LOS HECHOS ────────────────────────────────
     *
     * `[[interfaces]]` estaba declarado en cada persona, el invariante 5 ya
     * validaba que la salida y el resolutor cayeran DENTRO de la red de la
     * interfaz, y no lo proyectaba nadie: las tres personas contestaban la
     * 10.0.2.15 que QEMU le da al invitado.
     *
     * Que el invariante valide la coherencia de los tres valores es lo que
     * hace seguro proyectarlos juntos: no se puede declarar una interfaz cuya
     * salida este en otra red, asi que el cruce «iface y salida en la misma
     * red» del probe no puede romperse por los datos.
     *
     * Lo que NO se toca es por donde sale el trafico de verdad: el egress
     * vive en el stack de la caja y no consulta esta vista.  Y el resolutor
     * de /etc/resolv.conf apunta a direcciones publicas, asi que el DNS no
     * depende de esto tampoco. */
    uint32_t ip = 0x0F02000Au;   /* 10.0.2.15     · lo que da QEMU */
    uint32_t mk = 0x00FFFFFFu;   /* 255.255.255.0 */
    uint32_t gw = 0x0202000Au;   /* 10.0.2.2      */
    {
        const Persona *pa = persona_active();
        if (pa && pa->n_iface > 0) {
            uint32_t a = ipv4_parse(pa->iface[0].ip);
            uint32_t m = ipv4_parse(pa->iface[0].netmask);
            uint32_t g = ipv4_parse(pa->iface[0].gw);
            /* Los tres o ninguno · media proyeccion seria una maquina con la
             * direccion de una red y la salida de otra, que es exactamente lo
             * que el invariante 5 existe para impedir. */
            if (a && m && g) { ip = a; mk = m; gw = g; }
        }
    }
    if (ip_be)   *ip_be   = ip;
    if (mask_be) *mask_be = mk;
    if (gw_be)   *gw_be   = gw;
}

/* ── ver truth.h ──────────────────────────────────────────────────────────── */
int                truth_real_cpus(void) { return g_real_cpus; }
unsigned long long truth_real_ram(void)  { return g_real_ram; }
