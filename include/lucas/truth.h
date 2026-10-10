#ifndef LUCAS_TRUTH_H
#define LUCAS_TRUTH_H
/*
 * truth-core (M1) · the SINGLE source of truth for sotOs.
 *
 * A THIN facade over the EXISTING real sotbox state (lucas_state of the actual
 * caller, the fd table, the lazy-region table, sotfs mounts, sotnet sockets).
 * It introduces NO new state — it is the one place that READS the truth, so the
 * two renderers stay consistent:
 *
 *   truth-core ──► procfs/sysfs renderer  → the attacker (a Linux guest) sees a
 *                                           coherent Linux /proc, /sys, maps…
 *   truth-core ──► libsot native API      → the operator sees the real mechanism
 *                                           (future: sotctl).
 *
 * There must not be two sources of truth: /proc/self/exe and a future
 * `sotctl exe --pid P` must answer from the SAME truth_proc_* accessors.
 *
 * These are keyed on a process's lucas_state — the procfs renderer passes the
 * REAL caller (the central dispatch bracket sets the thread-local caller around
 * every syscall, so at a /proc open the caller IS the process that opened it).
 */
#include <stdint.h>
#include <stddef.h>

struct lucas_state;

/* Absolute path of the process's executable (/proc/<pid>/exe target). */
const char *truth_proc_exe(const struct lucas_state *st);

/* The process's command line into `out` as NUL-separated argv (the
 * /proc/<pid>/cmdline format).  Returns the number of bytes written (incl. the
 * trailing NUL).  For now this is argv[0] (= the exe path); full argv arrives
 * when the spawn/execve argv is threaded into truth-core. */
int truth_proc_cmdline(const struct lucas_state *st, char *out, size_t cap);

/* The process's current working directory (/proc/<pid>/cwd target). */
const char *truth_proc_cwd(const struct lucas_state *st);

/* ── fd table (the SAME table a future `sotctl fds` would read) ─────────────── */

/* Number of fd slots to scan (the fd table size). */
int truth_proc_fd_max(void);

/* Is fd `fd` open in this process? (1/0) */
int truth_proc_fd_open(const struct lucas_state *st, int fd);

/* The /proc/<pid>/fd/<fd> symlink target (the real backing object: a file path,
 * "socket:[inode]", "pipe:[inode]", "/dev/pts/0", …) into `out`.  Returns the
 * number of bytes written (excl. NUL), or <0 if `fd` is not open. */
int truth_proc_fd_target(const struct lucas_state *st, int fd, char *out, size_t cap);

/* ── process identity / accounting (the SAME data a future `sotctl process` reads) ─ */

/* Short command name (TASK_COMM_LEN-ish · /proc/<pid>/comm + status Name).
 * Derived from argv[0] basename: "cat"→cat, "/usr/bin/nano"→nano, the persona
 * bash ("alpine-bash")→bash.  Returns `out`. */
const char *truth_proc_comm(const struct lucas_state *st, char *out, size_t cap);

struct truth_process {
    int           pid;           /* display pid (== getpid()) */
    int           ppid;
    unsigned      uid, gid;
    char          state;         /* R/S/D/Z */
    int           threads;
    int           fd_count;      /* open fds */
    unsigned long vm_size_kb;    /* approximate, from real brk/mmap accounting */
    unsigned long vm_rss_kb;
    unsigned long vm_stk_kb;
};

/* Fill `out` from the REAL process state (the single source · /proc/<pid>/status
 * renders this; a future libsot/sotctl reads the same). */
void truth_get_process(const struct lucas_state *st, struct truth_process *out);

/* ── live process enumeration (the process directory · what `sotctl process` reads) ── */

struct truth_proc_entry {
    int      pid;        /* display pid (what the guest's getpid returns) */
    int      ppid;       /* parent's display pid */
    char     state;      /* R/S/D/Z */
    unsigned tier;       /* sotOs containment tier */
    char     comm[16];   /* ABI v2 · short program name (NUL-terminated) */
    unsigned cow_session;/* ABI v2 · owning SSH session id (0 = none) */
    unsigned long utime; /* CPU de usuario y de sistema en ticks de USER_HZ (jobctl.c) · /proc/pid/stat campos 14 y 15 */
    unsigned long stime;
};

/* Enumerate the LIVE sotboxes from the process directory (procd SHM) into `out`
 * (up to `max`).  Returns the count.  This is truth-core's process list — the
 * SAME enumeration a future `sotctl process` / `sotctl sessions` reads. */
int truth_list_processes(struct truth_proc_entry *out, int max);

/* Session-filtered live enumeration · returns only the live procs whose
 * cow_session == `cow_session` (and cow_session != 0).  This is what the procfs
 * renderer shows an attacker for THEIR OWN session's `ps` (their real bash +
 * fork children), filtering out other sessions and system sotboxes.  If
 * cow_session == 0, returns 0 (an operator / non-session caller gets the pure
 * synth persona, no extra live pids). */
int truth_list_session_processes(unsigned cow_session,
                                 struct truth_proc_entry *out, int max);

/* The display pid (== getpid()) of this process, seeding it if unseeded. */
int truth_display_pid(struct lucas_state *st);

/* ── la MAQUINA · los mismos numeros que un futuro `sotctl machine` ────────
 *
 * Existe por lo que costo /proc/self/statm: statm escupia una constante de
 * 5 MiB mientras /proc/self/status leia la tabla de VMAs, y en cuanto un
 * programa cruzo las dos fuentes —MMapTest.ExceedLimitAS lo hace— el sistema
 * se contradijo.  La deuda de emulacion SIEMPRE toma esa forma: dos verdades
 * para un mismo hecho.
 *
 * Habia cinco respuestas distintas a "cuanta RAM hay":
 *   sysinfo(2).totalram       2 GiB clavado
 *   /proc/meminfo MemTotal    2048392 kB clavado — ni siquiera coincidia con
 *                             el anterior: 50 MB de diferencia
 *   /proc/cpuinfo             1 processor clavado
 *   sched_getaffinity         0x01 cableado
 *   /sys/fs/cgroup/memory.max no existia
 *
 * y ninguna salia del asignador de marcos de seL4.  Esto es el unico lugar que
 * lo mira; todo renderer lee de aca.
 *
 * El parametro `st` es la CAJA que pregunta, no un global: cuando se active la
 * cadena de deception hacia daVE, la transformacion se aplica en este punto de
 * despacho y no hay que tocar ningun renderer.  En F_0 devuelve la verdad. */
struct truth_machine {
    unsigned long long ram_total;    /* bytes · suma de untypeds NO-device */
    unsigned long long ram_free;     /* bytes · lo no entregado a un arena */
    int                cpus;         /* CPUs visibles para esta caja */
    unsigned long long uptime_sec;
    unsigned long long boot_epoch;   /* btime */
    /* Cuota de la caja · 0 = sin cuota, que en cgroup v2 se escribe "max".
     * Un runtime container-aware dimensiona su heap con esto. */
    unsigned long long mem_max;
    unsigned long long mem_current;
    /* Identidad de la caja en la jerarquia cgroup v2 · "/docker/<hex>".
     * Una raiz vacia ("0::/") es sospechosa para systemd-detect-virt y para
     * cualquier heuristica anti-analisis. */
    char               cgroup_path[64];
};
void truth_get_machine(const struct lucas_state *st, struct truth_machine *out);

/* La mascara de afinidad de la caja · bit i encendido = CPU i visible.
 * Sale de truth_machine.cpus, NO de una constante en el handler. */
unsigned long long truth_cpu_mask(const struct lucas_state *st);

/* ── ANOTAR UN HECHO CONSULTADO ───────────────────────────────────────────
 *
 * El punto 5 pide que CADA consulta del probe deje un evento.  El centinela
 * miraba /proc, `uname` y el señuelo, y nada mas: el probe declaraba 33
 * observables y el centinela anotaba 13.  Las otras veinte entraban por otras
 * puertas —clock_gettime, /etc/hostname, /etc/passwd, sched_getaffinity, los
 * `stat`, el ioctl de interfaz— y salian sin registro.  Un centinela que mira
 * una puerta informa de lo que paso por esa puerta, no de lo que paso.
 *
 * Vive aca porque truth_core es donde esta la verdad de la caja, y lo que se
 * anota es exactamente eso contra lo que se entrego.  `st` puede ser NULL. */
void lucas_sentinel_fact(const struct lucas_state *st, const char *dom,
                         const char *truth, const char *presented,
                         const char *obs);

/* ── LA IDENTIDAD DE RED DE LA CAJA · UNA SOLA DEFINICION ─────────────────
 *
 * La direccion, la mascara y la salida estaban escritas como literales en
 * cuatro sitios distintos: la cadena de /proc/net/route, el RTM_NEWADDR de
 * netlink, el getsockname de los sockets reales y /etc/hosts.  Cuatro copias
 * del mismo hecho que nadie obligaba a estar de acuerdo — y ya habia una
 * discrepancia viva: la ruta declaraba la salida en 10.0.2.1 y el resto de la
 * caja habla de 10.0.2.2.
 *
 * Agregar el ioctl de interfaz leyendo un quinto literal habria sido repetir
 * el error para arreglar un hueco.  Todo sale de aca, en orden de red.
 *
 * El dia que `[[interfaces]]` de la persona se proyecte, se cambia ESTA
 * funcion y las cuatro vias la siguen solas. */
void lucas_net_identity(uint32_t *ip_be, uint32_t *mask_be, uint32_t *gw_be);

/* ── LO QUE LA CAJA TIENE, SIN PROYECTAR ──────────────────────────────────
 *
 * `truth_get_machine` proyecta la persona (procesadores y memoria), asi que
 * ya no sirve como lado «verdad» del centinela: anotaria lo mostrado contra
 * lo mostrado.  Estos dos devuelven lo de abajo.  Validos despues de la
 * primera llamada a truth_get_machine. */
int                truth_real_cpus(void);
unsigned long long truth_real_ram(void);

#endif /* LUCAS_TRUTH_H */
