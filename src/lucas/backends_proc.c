/*
 * sotOs · LUCAS L2 · proc VFS backend.
 *
 * Synthesizes per-pid entries under /proc. In L2 we only support a
 * handful: /proc/self/cmdline, /proc/self/exe (symlink), /proc/self
 * directory listing. More entries arrive in L3 with the orchestrator.
 *
 * IMPORTANT (per spec Section 7.5): /proc/self/maps will be synthesized
 * to look like a credible Linux process map · NOT exposing sotKernel frames.
 * That's L3 work; L2 returns ENOENT for /proc/self/maps so we don't
 * fingerprint sotOs accidentally.
 */

#include <lucas/hw_identity.h>
#include <lucas/vfs.h>
#include <lucas/clock.h>
#include <lucas/distro_identity.h>  /* el kernel se DERIVA, no se transcribe */
#include "state.h"
#include <string.h>
#include <stdio.h>
#include <stddef.h>
#include <stdint.h>
#include <sotos/pidrand.h>   /* P3 · seed st->display_pid for /self/status Pid */
#include <lucas/truth.h>     /* truth-core · single source of truth (exe/cmdline/cwd) */
#include <libsot/sot_session.h>  /* libsot · operator session view (sotctl sessions) */
#include <lucas/persona_session.h>  /* el hostname sale del MISMO catalogo que uname */
#include <lucas/net_sockets.h>      /* la MISMA tabla que `ss` lee por netlink */
#include "../../persona/persona.h"
#include "../../persona/sentinel.h"
static int proc_render_net_tcp(char *out, int cap, int want_v6);

/* Per-companion state pointer · so the backend can read st->synthetic_pid. */
typedef struct {
    struct lucas_state *st;
} proc_state_t;

/* procfs-live-M1 · the proc backend is a SINGLETON (proc_state_singleton), so
 * ps->st is a single fixed sotbox — reading /proc/self/{maps,status} off it
 * returned the SAME process for every caller (the dominant tell: /proc/self
 * must reflect the PROCESS THAT OPENED IT).  The central dispatch bracket sets
 * the thread-local caller around every syscall, so at the proc open op the
 * caller IS the opener.  Prefer it; fall back to ps->st only if unset. */
extern struct lucas_state *lucas_get_current_caller(void);
static inline struct lucas_state *proc_caller_st(proc_state_t *ps) {
    struct lucas_state *c = lucas_get_current_caller();
    return c ? c : (ps ? ps->st : (struct lucas_state *)0);
}

typedef struct {
    int   kind;        /* 1 = cmdline, 2 = exe (symlink target), 3 = self dir, 4 = maps, 5 = status */
    int64_t inode;
    int   pid;          /* synthetic-process dir handle · the pid being listed */
    char  buf[4096];   /* holds full /proc/cpuinfo + /proc/meminfo (recon fidelity) */
    size_t buf_len;
    size_t cursor_dir;  /* getdents iterator */
} proc_handle_t;

#define LUCAS_PROC_MAX_OPEN 8
static proc_handle_t proc_pool[LUCAS_PROC_MAX_OPEN];
static proc_state_t  proc_state_singleton;

/* /proc/self/ direct children we expose for getdents. */
static const struct { const char *name; uint8_t type; } proc_self_children[] = {
    { "cmdline", LX_DT_REG },
    { "exe",     LX_DT_LNK },
    { "status",  LX_DT_REG },
    { "stat",    LX_DT_REG },   /* procfs-live · real comm/state/ppid (was '(sotsh)') */
    { "comm",    LX_DT_REG },   /* procfs-live · the real comm (was ENOENT) */
    { "maps",    LX_DT_REG },
    { "cgroup",  LX_DT_REG },   /* procfs-live · '0::/' (was ENOENT) */
    { "cwd",     LX_DT_LNK },
    { "root",    LX_DT_LNK },
    { "fd",      LX_DT_DIR },
};
#define PROC_SELF_CHILDREN_N (sizeof(proc_self_children)/sizeof(proc_self_children[0]))

/* Synthetic process table · persona DEPTH for the prod-db-01 database server.
 * An attacker who lands and runs `ps aux`/`ps -ef` must see a believable
 * production box — init, kernel threads, sshd, a PostgreSQL cluster, cron/syslog
 * — not an empty list.  Each entry materialises /proc/<pid>/{stat,cmdline,status,
 * comm}; the root /proc getdents enumerates the pids.  cmdline="" = kernel thread
 * (ps shows [comm]).  uid 70 = postgres (added to canary_passwd for coherence). */
typedef struct {
    int          pid, ppid;
    unsigned     uid;
    char         state;      /* R/S/D/Z */
    const char  *comm;       /* short name · <=15 chars (kernel TASK_COMM_LEN) */
    const char  *cmdline;    /* full argv ("" → kernel thread → ps prints [comm]) */
} synth_proc_t;

/* ── LAS FILAS QUE TODAS LAS DISTROS COMPARTEN ────────────────────────────
 *
 * Escritas UNA sola vez a proposito.  Cuatro tablas casi iguales es el defecto
 * que esta sesion viene encontrando desde el principio: un hecho guardado en
 * dos lugares que se separan.  Si manana cambia el cluster de postgres, cambia
 * aqui y cambia para las cuatro personas. */
#define SYNTH_KTHREADS                                          \
    {    2,    0,  0, 'S', "kthreadd",     "" },                \
    {    3,    2,  0, 'S', "rcu_gp",       "" },                \
    {    9,    2,  0, 'S', "ksoftirqd/0",  "" },                \
    {   10,    2,  0, 'S', "rcu_sched",    "" },                \
    {   11,    2,  0, 'S', "migration/0",  "" }

/* sshd + el cluster PostgreSQL · el escenario prod-db-01 es el MISMO en las
 * cuatro personas; lo que cambia es el userland que lo rodea. */
#define SYNTH_SCENARIO                                                                    \
    {  455,    1,  0, 'S', "sshd",         "/usr/sbin/sshd -D" },                         \
    {  503,    1, 70, 'S', "postgres",     "/usr/bin/postgres -D /var/lib/postgresql/16/data" }, \
    {  511,  503, 70, 'S', "postgres",     "postgres: checkpointer" },                    \
    {  512,  503, 70, 'S', "postgres",     "postgres: background writer" },               \
    {  513,  503, 70, 'S', "postgres",     "postgres: walwriter" },                       \
    {  514,  503, 70, 'S', "postgres",     "postgres: autovacuum launcher" },             \
    {  515,  503, 70, 'S', "postgres",     "postgres: logical replication launcher" },    \
    {  847,  455,  0, 'S', "sshd",         "sshd: root@pts/0" }
    /* persona-reconciliation (Task 5) · el shell sintetico `851 sh "-sh"` bajo
     * 847 se QUITO.  Como el renderizador de procfs tambien lista los procesos
     * REALES vivos de la sesion del atacante (su bash + hijos, con nombre, desde
     * procd), dejar un "sh" falso bajo el mismo sshd que sirve la sesion
     * mostraria UN login como dos shells — incoherente.  847 ("sshd: root@pts/0")
     * se queda como el sshd que acepto la sesion; el bash REAL es su unico
     * shell. */

/* ── Y LAS QUE NO ─────────────────────────────────────────────────────────
 *
 * `ps aux` es de las primeras cosas que corre quien entra, y delata la distro
 * sin ambiguedad.  Antes habia UNA tabla con forma de Alpine para todas las
 * personas, asi que la caja «Fedora 42» mostraba
 *
 *     syslogd  /sbin/syslogd -t                        (busybox)
 *     crond    /usr/sbin/crond -f -c /etc/crontabs     (busybox)
 *     init     /sbin/init                              (openrc)
 *
 * tres procesos que Fedora no corre nunca: Fedora arranca systemd, registra con
 * journald y su cron es `crond -n`.  El kernel puede ser fachada —eso es la
 * propuesta— pero el userland que se ve tiene que ser el de la distro que la
 * caja dice ser.
 *
 * Los datos salen de una instalacion por defecto de cada distro. */
static const synth_proc_t g_synth_alpine[] = {
    {    1,    0,  0, 'S', "init",         "/sbin/init" },           /* openrc */
    SYNTH_KTHREADS,
    {  398,    1,  0, 'S', "syslogd",      "/sbin/syslogd -t" },     /* busybox */
    {  412,    1,  0, 'S', "crond",        "/usr/sbin/crond -f -c /etc/crontabs" },
    SYNTH_SCENARIO,
};

static const synth_proc_t g_synth_debian[] = {
    {    1,    0,  0, 'S', "systemd",      "/sbin/init" },           /* systemd se llama init */
    SYNTH_KTHREADS,
    {  201,    1,  0, 'S', "systemd-journal", "/lib/systemd/systemd-journald" },
    {  228,    1,  0, 'S', "systemd-udevd",   "/lib/systemd/systemd-udevd" },
    {  390,    1, 81, 'S', "dbus-daemon",  "/usr/bin/dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation --syslog-only" },
    {  398,    1,  0, 'S', "rsyslogd",     "/usr/sbin/rsyslogd -n -iNONE" },
    {  412,    1,  0, 'S', "cron",         "/usr/sbin/cron -f" },
    SYNTH_SCENARIO,
};

static const synth_proc_t g_synth_fedora[] = {
    {    1,    0,  0, 'S', "systemd",      "/usr/lib/systemd/systemd --switched-root --system --deserialize 31" },
    SYNTH_KTHREADS,
    {  201,    1,  0, 'S', "systemd-journal", "/usr/lib/systemd/systemd-journald" },
    {  228,    1,  0, 'S', "systemd-udevd",   "/usr/lib/systemd/systemd-udevd" },
    {  390,    1, 81, 'S', "dbus-broker",  "dbus-broker --log 4 --controller 9 --machine-id 3f2b1c8d4e5a6b7c8d9e0f1a2b3c4d5e --max-bytes 536870912 --max-fds 4096 --max-matches 131072 --audit" },
    /* Fedora NO trae rsyslog por defecto · el registro es journald, ya listado. */
    {  412,    1,  0, 'S', "crond",        "/usr/sbin/crond -n" },
    SYNTH_SCENARIO,
};

static const synth_proc_t g_synth_suse[] = {
    {    1,    0,  0, 'S', "systemd",      "/usr/lib/systemd/systemd --switched-root --system --deserialize 26" },
    SYNTH_KTHREADS,
    {  201,    1,  0, 'S', "systemd-journal", "/usr/lib/systemd/systemd-journald" },
    {  228,    1,  0, 'S', "systemd-udevd",   "/usr/lib/systemd/systemd-udevd" },
    {  390,    1, 499,'S', "dbus-daemon",  "/usr/bin/dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation --syslog-only" },
    {  398,    1,  0, 'S', "rsyslogd",     "/usr/sbin/rsyslogd -n -iNONE" },
    {  412,    1,  0, 'S', "cron",         "/usr/sbin/cron -n" },
    SYNTH_SCENARIO,
};

/* Elige la tabla por el os_id de la persona de la sesion que pregunta.  Sin
 * sesion (arranque, o una consulta del propio orch) cae en Alpine, que es la
 * persona canonica del arbol. */
static const synth_proc_t *synth_procs_for(void *backend, size_t *out_n)
{
    const synth_proc_t *t = g_synth_alpine;
    size_t n = sizeof(g_synth_alpine)/sizeof(g_synth_alpine[0]);

    struct lucas_state *st = proc_caller_st((proc_state_t *)backend);
    lucas_persona_t p;
    if (st && st->cow_session && lucas_persona_session_get(st->cow_session, &p)) {
        if (!strcmp(p.os_id, "debian") || !strcmp(p.os_id, "ubuntu")) {
            t = g_synth_debian; n = sizeof(g_synth_debian)/sizeof(g_synth_debian[0]);
        } else if (!strcmp(p.os_id, "fedora") || !strcmp(p.os_id, "rhel") ||
                   !strcmp(p.os_id, "centos")) {
            t = g_synth_fedora; n = sizeof(g_synth_fedora)/sizeof(g_synth_fedora[0]);
        } else if (!strcmp(p.os_id, "opensuse") || !strcmp(p.os_id, "opensuse-leap") ||
                   !strcmp(p.os_id, "sles")) {
            t = g_synth_suse;   n = sizeof(g_synth_suse)/sizeof(g_synth_suse[0]);
        }
    }
    *out_n = n;
    return t;
}

static const synth_proc_t *synth_proc_by_pid(void *backend, int pid) {
    size_t n; const synth_proc_t *t = synth_procs_for(backend, &n);
    for (size_t i = 0; i < n; ++i)
        if (t[i].pid == pid) return &t[i];
    return NULL;
}

/* Is `pid` a process the GUEST can see — synthetic table or a live session box?
 *
 * ptrace needs this to answer honestly.  Attaching to a pid that does not exist
 * is -ESRCH on Linux; answering -EPERM instead says "it is there, you may not
 * touch it", which hands the attacker a process-existence oracle they can sweep
 * the pid space with.  Same question /proc/<pid> already answers, so it reads
 * from the same two sources rather than inventing a third view. */
int lucas_pid_visible(int pid)
{
    if (pid <= 0) return 0;
    if (synth_proc_by_pid(NULL, pid)) return 1;
    struct lucas_state *cst = lucas_get_current_caller();
    if (cst && cst->cow_session != 0) {
        struct truth_proc_entry live[64];
        int n = truth_list_session_processes(cst->cow_session, live, 64);
        for (int i = 0; i < n && i < 64; ++i)
            if (live[i].pid == pid) return 1;
        if (truth_display_pid(cst) == pid) return 1;
    }
    return 0;
}

/* procfs-live (Task 5) · the THIRD /proc/<pid> case, between proc_route_own_pid
 * (the caller's OWN pid → /self) and the synth table.  Looks up `pid` among the
 * CALLER's-session live procs (cow_session match), so /proc/<other-session-pid>/
 * {stat,status,comm,cmdline} renders the REAL pid/ppid/state/comm of the
 * attacker's OWN bash + fork children.  Returns 1 + fills *out on a match.
 * exe/maps/fd for these are NOT available (that data lives on the other
 * sotbox's lucas_state, not in procd) → those paths ENOENT (acceptable). */
static int proc_session_live_by_pid(void *backend, int pid,
                                    struct truth_proc_entry *out) {
    struct lucas_state *st = proc_caller_st((proc_state_t *)backend);
    if (!st || st->cow_session == 0) return 0;
    /* the caller's OWN pid routes to /self elsewhere — never claim it here. */
    if (pid == truth_display_pid(st)) return 0;
    struct truth_proc_entry pe[64];
    int n = truth_list_session_processes(st->cow_session, pe, 64);
    for (int i = 0; i < n; ++i) {
        if (pe[i].pid == pid) { *out = pe[i]; return 1; }
    }
    return 0;
}

/* Listening/established sockets owned by each process · the inodes match
 * /proc/net/tcp, so `netstat -tlnp` maps the port to "PID/Program" by reading
 * /proc/<pid>/fd/<n> → "socket:[<inode>]" (the real kernel mechanism). */
typedef struct { int pid, fd; long inode; } proc_sock_t;
static const proc_sock_t g_proc_socks[] = {
    { 455, 3, 14501 },   /* sshd · 0.0.0.0:22 listener */
    { 455, 4, 14502 },   /* sshd · :::22 (tcp6) listener */
    { 503, 5, 14622 },   /* postgres · 0.0.0.0:5432 */
    { 503, 6, 14623 },   /* postgres · 127.0.0.1:5432 */
    { 847, 3, 31204 },   /* sshd: root@pts/0 · established */
};
#define PROC_SOCK_N (sizeof(g_proc_socks)/sizeof(g_proc_socks[0]))

/* Parse a "/<pid>" or "/<pid>/<file>" proc suffix.  On match, *pid is the number
 * and *rest points at the "/<file>" tail ("" for the bare dir).  Returns 1 if the
 * leading component is all-digits, else 0. */
static int proc_parse_pid(const char *path, int *pid, const char **rest) {
    if (path[0] != '/' || path[1] < '0' || path[1] > '9') return 0;
    int n = 0; const char *p = path + 1;
    while (*p >= '0' && *p <= '9') { n = n * 10 + (*p - '0'); ++p; }
    if (*p != '\0' && *p != '/') return 0;   /* e.g. "/1foo" is not a pid */
    *pid = n; *rest = p;
    return 1;
}

static int alloc_handle(int kind, proc_handle_t **out) {
    for (size_t i = 0; i < LUCAS_PROC_MAX_OPEN; ++i) {
        if (proc_pool[i].kind == 0) {
            proc_pool[i].kind = kind;
            proc_pool[i].cursor_dir = 0;
            proc_pool[i].buf_len = 0;
            *out = &proc_pool[i];
            return 0;
        }
    }
    return -24;
}

/* procfs-live · /proc/<own-display-pid>/… aliases /proc/self/… so the attacker's
 * OWN process is introspectable by its real pid (from getpid/$$/ps) with FULL
 * real data — the synth process table only covers the persona's fake procs, so a
 * live sotbox's own pid would otherwise ENOENT (a tell).  Rewrites into `buf`
 * (e.g. "/<mypid>/status" → "/self/status"); other pids pass through unchanged. */
static const char *proc_route_own_pid(void *backend, const char *path,
                                      char *buf, size_t cap) {
    int pid; const char *rest;
    if (!proc_parse_pid(path, &pid, &rest)) return path;
    struct lucas_state *st = proc_caller_st((proc_state_t *)backend);
    if (!st || pid != truth_display_pid(st)) return path;
    snprintf(buf, cap, "/self%s", rest);
    return buf;
}

/* getdents routes a /proc/<pid> dir by its handle inode.  The pid DIR uses
 * 5000+pid and the pid FD dir used 6000+pid — but those ranges COLLIDE for any
 * pid >= 1000 (5000+pid >= 6000), so the `inode >= 6000` fd branch wrongly caught
 * /proc/<largepid> and listed 0/1/2 (fd entries) instead of cmdline/comm/... (→ a
 * `find /` exit-1 tell: stat(/proc/<pid>/0) ENOENTs).  Put the fd dir on a base
 * far above the pid-dir range (Linux PID_MAX_LIMIT = 0x400000, so 5000+pid never
 * reaches 0x10000000). */
#define PROC_PID_FD_INODE_BASE 0x10000000

/* ── EL DOMINIO AL QUE PERTENECE CADA PREGUNTA ────────────────────────────
 *
 * El centinela no guarda rutas: guarda QUE se estaba tratando de averiguar.
 * Dos rutas distintas que contestan la misma pregunta (`/proc/uptime` y
 * `/proc/stat` btime, por ejemplo) caen en el mismo dominio a proposito —
 * porque lo que hay que poder auditar despues es si las dos contestaron lo
 * mismo, y eso solo se ve si estan juntas. */
static const char *proc_dominio(const char *p) {
    if (strcmp(p, "/uptime") == 0 || strcmp(p, "/stat") == 0)        return "tiempo";
    if (strcmp(p, "/cpuinfo") == 0)                                   return "cpu";
    if (strcmp(p, "/meminfo") == 0)                                   return "maquina";
    if (strcmp(p, "/version") == 0 ||
        strcmp(p, "/sys/kernel/hostname") == 0 ||
        strcmp(p, "/sys/kernel/osrelease") == 0)                      return "identidad";
    if (strncmp(p, "/net/", 5) == 0)                                  return "red";
    if (strncmp(p, "/self", 5) == 0)                                  return "procesos";
    /* /<pid>/… de OTRO proceso · la tabla de procesos sale de la persona igual
     * que el resto, asi que mirar el vecino es tan consulta como mirarse a uno
     * mismo.  Quedaba afuera porque la ruta no empieza con «/self»: el mismo
     * hecho por dos caminos, anotado por uno solo. */
    if (p[0] == '/' && p[1] >= '0' && p[1] <= '9')                    return "procesos";
    return NULL;   /* lo que no es un hecho de la persona no se anota */
}

static int op_open(void *backend, const char *path, int flags, uint32_t mode,
                    void **out_handle) {
    (void)flags; (void)mode;
    proc_handle_t *h = NULL;
    char rb[160]; path = proc_route_own_pid(backend, path, rb, sizeof(rb));

    /* ── QUEDA ANOTADO · toda respuesta de /proc sale de la persona ───────
     *
     * `uname` ya se anotaba y era el UNICO.  Pero el nombre de la maquina es
     * una de docenas de cosas que esta caja contesta desde los hechos
     * declarados y no desde si misma: el arranque, los cores, los procesos,
     * las interfaces.  Un centinela que solo mira `uname` mide una cosa y
     * sugiere que mide todas — la clase de instrumento que informa de menos
     * sin avisar.
     *
     * La verdad de abajo es SIEMPRE la misma («sotOs»), y ese es el punto:
     * cada una de estas lecturas es esta caja presentandose como otra.  Se
     * anota en el `open` y no en cada `read` porque lo que importa es la
     * PREGUNTA, y releer el mismo archivo no es preguntar de nuevo. */
    {
        const char *dom = proc_dominio(path);
        const Persona *pa = dom ? persona_active() : NULL;
        if (pa && pa->hostname[0]) {
            struct lucas_state *stq = proc_caller_st((proc_state_t *)backend);
            char obs[SENTINEL_STR_MAX], vt[SENTINEL_STR_MAX], vp[SENTINEL_STR_MAX];
            const char *tp = vt, *pp = vp;
            snprintf(obs, sizeof(obs), "/pro" "c%s", path);

            /* ── LA VERDAD ES UN VALOR, NO UN NOMBRE ──────────────────────
             *
             * Esto anotaba «sotOs» contra el nombre de la persona para TODA
             * consulta, asi que el 100% de los renglones salia como
             * divergencia y el contador de divergencias era el contador de
             * eventos con otro nombre.  Un numero que siempre dice lo mismo
             * no distingue nada.
             *
             * Ahora cada dominio guarda el valor que la caja TIENE y el que
             * entrego.  Donde coinciden, el renglon dice que ese hecho se
             * paso tal cual — y eso no es ruido: es como se ve, sin leer
             * codigo, que `ncpu` y `ram_bytes` estan declarados en la persona
             * y no los proyecta nadie todavia. */
            struct truth_machine tm;
            truth_get_machine(stq, &tm);
            if (strcmp(dom, "tiempo") == 0) {
                unsigned long long off = (unsigned long long)lucas_persona_uptime_offset();
                snprintf(vt, sizeof(vt), "%llu s encendida",
                         tm.uptime_sec > off ? tm.uptime_sec - off : 0ULL);
                snprintf(vp, sizeof(vp), "%llu s encendida", tm.uptime_sec);
            } else if (strcmp(dom, "cpu") == 0) {
                snprintf(vt, sizeof(vt), "%d procesador(es)", truth_real_cpus());
                snprintf(vp, sizeof(vp), "%d procesador(es)", tm.cpus);
            } else if (strcmp(dom, "maquina") == 0) {
                snprintf(vt, sizeof(vt), "%llu MiB", truth_real_ram() >> 20);
                snprintf(vp, sizeof(vp), "%llu MiB", tm.ram_total >> 20);
            } else if (strcmp(dom, "procesos") == 0) {
                /* Esta caja no tiene tabla de procesos de Linux: la presenta. */
                snprintf(vt, sizeof(vt), "sotbox sin pid");
                snprintf(vp, sizeof(vp), "pid %d", stq ? stq->synthetic_pid : 0);
            } else if (strcmp(dom, "red") == 0) {
                snprintf(vt, sizeof(vt), "la red real de la caja");
                snprintf(vp, sizeof(vp), "la red real de la caja");
            } else {                                             /* identidad */
                /* Se APUNTA, no se copia: el hostname de una persona puede ser
                 * mas largo que un campo del centinela, y `sentinel_note` ya
                 * recorta al guardar.  Copiarlo antes a un buffer mas chico
                 * seria recortarlo dos veces y avisar cero. */
                tp = "sotOs"; pp = pa->hostname;
            }
            sentinel_note(SENTINEL_QUERY, stq ? stq->synthetic_pid : 0,
                          dom, tp, pp, obs);
        }
    }

    /* path is the suffix after "/proc"; e.g. "/", "/self", "/self/cmdline". */
    if (strcmp(path, "/") == 0) {
        int rc = alloc_handle(3, &h);
        if (rc) return rc;
        h->inode = 1000;
        *out_handle = h;
        return 0;
    }
    if (strcmp(path, "/self") == 0 || strcmp(path, "/self/") == 0) {
        int rc = alloc_handle(3, &h);
        if (rc) return rc;
        h->inode = 2000;
        *out_handle = h;
        return 0;
    }
    /* procfs-live · /proc/self/fd · a real dir of the CALLER's open fds (rendered
     * from truth-core at getdents time).  inode 2001 marks the fd-dir handle. */
    if (strcmp(path, "/self/fd") == 0 || strcmp(path, "/self/fd/") == 0) {
        int rc = alloc_handle(3, &h);
        if (rc) return rc;
        h->inode = 2001;
        *out_handle = h;
        return 0;
    }
    /* /proc/net + /proc/sys (+ /proc/sys/kernel) · stock-Linux dirs.  op_stat
     * already reports them as dirs; make them OPEN-able as EMPTY dirs too, so
     * `find /` recurses into them instead of erroring on an opendir ENOENT (the
     * exit-1 tell).  inode 2500 = an empty-dir handle (getdents returns 0). */
    if (strcmp(path, "/net") == 0 || strcmp(path, "/sys") == 0 ||
        strcmp(path, "/sys/kernel") == 0) {
        int rc = alloc_handle(3, &h);
        if (rc) return rc;
        h->inode = 2500;
        *out_handle = h;
        return 0;
    }
    if (strcmp(path, "/self/cmdline") == 0) {
        int rc = alloc_handle(1, &h);
        if (rc) return rc;
        /* procfs-live · render /proc/self/cmdline from truth-core, keyed on the
         * REAL caller (was a hardcoded "busybox" — a tell for any other binary). */
        h->buf_len = (size_t)truth_proc_cmdline(proc_caller_st(
                         (proc_state_t *)backend), h->buf, sizeof(h->buf));
        *out_handle = h;
        return 0;
    }
    /* Synthetic process table · /proc/<pid> and /proc/<pid>/{cmdline,comm,stat,
     * status}.  Makes `ps`/`top`/`pgrep` see a believable prod-db-01 process
     * list (init · kthreads · sshd · a postgres cluster · cron/syslog) instead
     * of an empty table.  PID 1 (init → /sbin/init) is now served from here. */
    {
        int pid; const char *rest;
        if (proc_parse_pid(path, &pid, &rest)) {
            const synth_proc_t *sp = synth_proc_by_pid(backend, pid);
            if (!sp) {
                /* procfs-live (Task 5) · NOT synth → is it one of the caller's
                 * OWN session's live procs?  Render stat/status/comm/cmdline
                 * from procd; exe/cwd/root/fd are NOT available → ENOENT. */
                struct truth_proc_entry le;
                if (proc_session_live_by_pid(backend, pid, &le)) {
                    if (rest[0] == '\0') {            /* the /proc/<pid> directory */
                        int rc = alloc_handle(3, &h); if (rc) return rc;
                        h->inode = 5000 + pid; h->pid = pid;
                        *out_handle = h; return 0;
                    }
                    if (strcmp(rest, "/cwd") == 0 || strcmp(rest, "/exe") == 0 ||
                        strcmp(rest, "/root") == 0 || strcmp(rest, "/fd") == 0 ||
                        strncmp(rest, "/fd/", 4) == 0)
                        return -2;                   /* not available for other procs */
                    int rc = alloc_handle(1, &h); if (rc) return rc;
                    if (strcmp(rest, "/cmdline") == 0) {
                        /* argv unavailable for other procs → comm as a single arg. */
                        int k = snprintf(h->buf, sizeof(h->buf), "%s", le.comm);
                        h->buf[(k > 0 && k < (int)sizeof(h->buf)) ? k : 0] = '\0';
                        h->buf_len = (k > 0) ? (size_t)k + 1 : 0;
                    } else if (strcmp(rest, "/comm") == 0) {
                        int k = snprintf(h->buf, sizeof(h->buf), "%s\n", le.comm);
                        h->buf_len = (k > 0) ? (size_t)k : 0;
                    } else if (strcmp(rest, "/stat") == 0) {
                        /* busybox ps parses: pid (comm) state ppid ...; utime/stime (campos 14 y 15)
                         * son la CPU real de la caja (jobctl.c): `ps` y `top` los muestran como TIME;
                         * el resto se rellena con constantes plausibles. */
                        int k = snprintf(h->buf, sizeof(h->buf),
                            "%d (%s) %c %d %d %d 0 -1 4194304 100 0 0 0 %lu %lu 0 0 "
                            "20 0 1 0 %d 5242880 612 18446744073709551615 4194304 "
                            "5242880 140737488347136 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n",
                            le.pid, le.comm, le.state, le.ppid,
                            le.pid, le.pid, le.utime, le.stime, 1000 + le.pid * 7);
                        h->buf_len = (k > 0) ? (size_t)k : 0;
                    } else if (strcmp(rest, "/status") == 0) {
                        /* LIVE session process (truth_proc_entry), NOT the
                         * synthetic table.  Uid 0 is coherent here:
                         * lucas_persona_uid0() returns 1 whenever
                         * cow_session != 0, so a honey SSH session's own
                         * getuid() reports 0 as well.  The synthetic table's
                         * /status further down already derives uid per process
                         * (sp->uid — 70 for the postgres cluster) and a per-pid
                         * VmRSS, so the two are not the same code path and an
                         * audit note about one does not apply to the other. */
                        int k = snprintf(h->buf, sizeof(h->buf),
                            "Name:\t%s\nState:\t%c (%s)\nTgid:\t%d\nPid:\t%d\n"
                            "PPid:\t%d\nTracerPid:\t0\nUid:\t0\t0\t0\t0\n"
                            "Gid:\t0\t0\t0\t0\nVmRSS:\t  2048 kB\nThreads:\t1\n",
                            le.comm, le.state,
                            (le.state == 'R') ? "running" : "sleeping",
                            le.pid, le.pid, le.ppid);
                        h->buf_len = (k > 0) ? (size_t)k : 0;
                    } else {
                        h->kind = 0; return -2;
                    }
                    *out_handle = h; return 0;
                }
                return -2;  /* -ENOENT · no such (dead/foreign) pid */
            }
            if (rest[0] == '\0') {                 /* the /proc/<pid> directory */
                int rc = alloc_handle(3, &h); if (rc) return rc;
                h->inode = 5000 + pid; h->pid = pid;
                *out_handle = h; return 0;
            }
            if (strcmp(rest, "/fd") == 0) {        /* /proc/<pid>/fd · (listed empty) */
                int rc = alloc_handle(3, &h); if (rc) return rc;
                h->inode = PROC_PID_FD_INODE_BASE + pid; h->pid = pid;
                *out_handle = h; return 0;
            }
            /* cwd/exe/root are symlinks · clients readlink them (op_readlink). */
            if (strcmp(rest, "/cwd") == 0 || strcmp(rest, "/exe") == 0 ||
                strcmp(rest, "/root") == 0)
                return -2;
            int rc = alloc_handle(1, &h); if (rc) return rc;
            if (strcmp(rest, "/cmdline") == 0) {
                size_t n = 0;                       /* argv · NUL-separated (kthread → 0 bytes) */
                for (const char *c = sp->cmdline; *c && n < sizeof(h->buf) - 1; ++c)
                    h->buf[n++] = (*c == ' ') ? '\0' : *c;
                if (n) h->buf[n++] = '\0';
                h->buf_len = n;
            } else if (strcmp(rest, "/comm") == 0) {
                int k = snprintf(h->buf, sizeof(h->buf), "%s\n", sp->comm);
                h->buf_len = (k > 0) ? (size_t)k : 0;
            } else if (strcmp(rest, "/stat") == 0) {
                int k = snprintf(h->buf, sizeof(h->buf),
                    "%d (%s) %c %d %d %d 0 -1 4194304 100 0 0 0 12 8 0 0 20 0 1 0 "
                    "%d 5242880 612 18446744073709551615 4194304 5242880 "
                    "140737488347136 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n",
                    sp->pid, sp->comm, sp->state, sp->ppid, sp->pid, sp->pid,
                    1000 + sp->pid * 7 /* starttime · stable */);
                h->buf_len = (k > 0) ? (size_t)k : 0;
            } else if (strcmp(rest, "/status") == 0) {
                int k = snprintf(h->buf, sizeof(h->buf),
                    "Name:\t%s\nState:\t%c (%s)\nTgid:\t%d\nPid:\t%d\nPPid:\t%d\n"
                    "TracerPid:\t0\nUid:\t%u\t%u\t%u\t%u\nGid:\t%u\t%u\t%u\t%u\n"
                    "VmRSS:\t  %d kB\nThreads:\t1\n",
                    sp->comm, sp->state, (sp->state == 'R') ? "running" : "sleeping",
                    sp->pid, sp->pid, sp->ppid,
                    sp->uid, sp->uid, sp->uid, sp->uid,
                    sp->uid, sp->uid, sp->uid, sp->uid, 2048 + sp->pid);
                h->buf_len = (k > 0) ? (size_t)k : 0;
            } else {
                h->kind = 0; return -2;             /* unknown /proc/<pid>/<x> */
            }
            *out_handle = h; return 0;
        }
    }
    /* /self/maps · synthesize a credible Linux-format /proc/self/maps.
     * Per spec Section 7.5: never expose sotKernel frame addresses. */
    if (strcmp(path, "/self/maps") == 0) {
        int rc = alloc_handle(4 /* kind=maps */, &h);
        if (rc) return rc;

        proc_state_t *ps = (proc_state_t *)backend;
        struct lucas_state *st = proc_caller_st(ps);

        char *mbuf = h->buf;
        int total = 0;
        int n;

        /* procfs-live-M1 · TEXT/DATA of the REAL running binary at its REAL load
         * base — coherent with /proc/self/exe (which already returns st->exe_path).
         * The old code hardcoded "/bin/busybox" at 0x400000 regardless of the
         * actual binary (a `cat /proc/self/maps` from bash/apk/nano said busybox —
         * the dominant analyst tell). dynamic PIE → bin_base; static → 0x400000.
         * %08lx is a MINIMUM width (expands for high dynamic bases · no truncation). */
        const char *exe = truth_proc_exe(st);   /* truth-core · coherent w/ /proc/self/exe */
        unsigned long tbase = (st && st->is_dynamic && st->bin_base)
                                ? (unsigned long)st->bin_base : 0x00400000UL;

        /* TEXT (read-execute) */
        n = snprintf(mbuf + total, sizeof(h->buf) - (size_t)total,
                     "%08lx-%08lx r-xp 00000000 08:01 1001       %s\n",
                     tbase, tbase + 0x100000UL, exe);
        total += n;

        /* DATA (read-write) */
        n = snprintf(mbuf + total, sizeof(h->buf) - (size_t)total,
                     "%08lx-%08lx rw-p 00100000 08:01 1001       %s\n",
                     tbase + 0x100000UL, tbase + 0x300000UL, exe);
        total += n;

        /* INTERP (ld-musl) · a dynamic binary maps its interpreter at interp_base.
         * Without this line a dynamic /proc/self/maps has no loader (a tell). */
        if (st && st->is_dynamic && st->interp_base) {
            const char *interp = (st->interp_path[0]) ? st->interp_path
                                                      : "/lib/ld-musl-x86_64.so.1";
            n = snprintf(mbuf + total, sizeof(h->buf) - (size_t)total,
                         "%08lx-%08lx r-xp 00000000 08:01 2002       %s\n",
                         (unsigned long)st->interp_base,
                         (unsigned long)st->interp_base + 0x40000UL, interp);
            total += n;
        }

        /* BRK / heap · only emit if brk has been grown */
        if (st && st->brk_top > st->brk_base && st->brk_base > 0) {
            n = snprintf(mbuf + total, sizeof(h->buf) - (size_t)total,
                         "%08lx-%08lx rw-p 00000000 00:00 0           [heap]\n",
                         (unsigned long)st->brk_base,
                         (unsigned long)((st->brk_top + 0xFFFUL) & ~0xFFFUL));
            total += n;
        }

        /* MMAP region · only emit if mmap has been used */
        if (st && st->mmap_high_water > 0x40000000UL) {
            n = snprintf(mbuf + total, sizeof(h->buf) - (size_t)total,
                         "%08lx-%08lx rw-p 00000000 00:00 0\n",
                         0x40000000UL,
                         (unsigned long)st->mmap_high_water);
            total += n;
        }

        /* STACK */
        if (st && st->stack_top > 0) {
            n = snprintf(mbuf + total, sizeof(h->buf) - (size_t)total,
                         "%08lx-%08lx rw-p 00000000 00:00 0           [stack]\n",
                         (unsigned long)(st->stack_top - 16 * 4096),
                         (unsigned long)((st->stack_top + 0xFFFUL) & ~0xFFFUL));
            total += n;
        } else {
            /* Fallback stack entry when st is unavailable */
            n = snprintf(mbuf + total, sizeof(h->buf) - (size_t)total,
                         "0fff0000-10000000 rw-p 00000000 00:00 0           [stack]\n");
            total += n;
        }

        /* vDSO arc · Task 4 · emit the REAL [vvar]/[vdso] span that
         * lucas_map_vdso mapped into this guest at SOTOS_VDSO_BASE (was a
         * hardcoded fake 7ffff7ffe000).  vvar is one page; vdso spans the
         * embedded vdso.so (ceil(blob/4096) pages).  Falls back to the
         * compile-time constants if a box hasn't recorded the mapping yet. */
        {
            unsigned long vvar_lo = (st && st->vvar_base)
                                    ? (unsigned long)st->vvar_base
                                    : (unsigned long)SOTOS_VDSO_BASE;
            unsigned long vdso_lo = (st && st->vdso_base)
                                    ? (unsigned long)st->vdso_base
                                    : (unsigned long)SOTOS_VDSO_EHDR;
            unsigned long code_pages = (st && st->vdso_code_pages)
                                       ? (unsigned long)st->vdso_code_pages
                                       : 2UL;
            n = snprintf(mbuf + total, sizeof(h->buf) - (size_t)total,
                         "%08lx-%08lx r--p 00000000 00:00 0           [vvar]\n"
                         "%08lx-%08lx r-xp 00000000 00:00 0           [vdso]\n",
                         vvar_lo, vvar_lo + 0x1000UL,
                         vdso_lo, vdso_lo + code_pages * 0x1000UL);
            total += n;
        }

        h->buf_len = (size_t)total;
        *out_handle = h;
        printf("[proc_vfs] open /self/maps · synthesized %d bytes\n", total);
        return 0;
    }

    /* /self/status · synthesize a credible Linux-format /proc/self/status.
     * P3 anti-debug fidelity: TracerPid:0 (untraced) + Pid == display_pid so a
     * prober comparing status-Pid to getpid() sees a consistent identity. */
    if (strcmp(path, "/self/status") == 0) {
        int rc = alloc_handle(5 /* kind=status */, &h);
        if (rc) return rc;

        proc_state_t *ps = (proc_state_t *)backend;
        struct lucas_state *st = proc_caller_st(ps);

        /* Mirror getpid's lazy display_pid seeding so status-Pid == getpid(). */
        if (st && st->display_pid == 0)
            st->display_pid = sotbox_pid_display_for(st);

        /* procfs-live · render /proc/self/status from truth-core (the REAL caller).
         * Was hardcoded Name:sotsh / PPid:1 / Uid:0 / VmRSS:2048 for everyone — a
         * tell (Name contradicted the binary; fields were static).  Now Name =
         * the real comm, mem/threads/fd-count from real accounting. */
        struct truth_process tp;
        truth_get_process(st, &tp);
        char comm[32]; truth_proc_comm(st, comm, sizeof(comm));

        int total = snprintf(h->buf, sizeof(h->buf),
                     "Name:\t%s\n"
                     "Umask:\t0022\n"
                     "State:\t%c (running)\n"
                     "Tgid:\t%d\n"
                     "Ngid:\t0\n"
                     "Pid:\t%d\n"
                     "PPid:\t%d\n"
                     "TracerPid:\t0\n"
                     "Uid:\t%u\t%u\t%u\t%u\n"
                     "Gid:\t%u\t%u\t%u\t%u\n"
                     "FDSize:\t64\n"
                     "Groups:\t%u \n"
                     "VmPeak:\t%8lu kB\n"
                     "VmSize:\t%8lu kB\n"
                     "VmRSS:\t%8lu kB\n"
                     "VmStk:\t%8lu kB\n"
                     "Threads:\t%d\n"
                     "SigQ:\t0/7000\n"
                     "SigPnd:\t0000000000000000\n"
                     "Seccomp:\t0\n",
                     comm, tp.state, tp.pid, tp.pid, tp.ppid,
                     tp.uid, tp.uid, tp.uid, tp.uid,
                     tp.gid, tp.gid, tp.gid, tp.gid, tp.gid,
                     tp.vm_size_kb, tp.vm_size_kb, tp.vm_rss_kb, tp.vm_stk_kb,
                     tp.threads);
        h->buf_len = (total > 0) ? (size_t)total : 0;
        *out_handle = h;
        printf("[proc_vfs] open /self/status · truth-core Name=%s Pid=%d fds=%d (%d bytes)\n",
               comm, tp.pid, tp.fd_count, total);
        return 0;
    }

    /* ── LOS QUE NO PUEDEN SER CONSTANTES ───────────────────────────────────
     *
     * Van ANTES de la tabla estatica de abajo, y a proposito: son los numeros
     * que un programa CRUZA con otra fuente.  /proc/meminfo decia
     * MemTotal 2048392 kB mientras sysinfo(2) decia 2 GiB — dos constantes que
     * ni siquiera coincidian entre si—, y /proc/uptime decia 184273 segundos
     * (mas de dos dias) en una maquina recien arrancada, contradiciendo el
     * btime de /proc/stat.  Ahora los tres salen de truth-core, que es el unico
     * que mira el asignador de marcos de sotKernel y el reloj.
     *
     * Es la leccion de /proc/self/statm aplicada antes de que cueste otra
     * corrida: la deuda de emulacion siempre toma la forma de DOS VERDADES
     * PARA UN MISMO HECHO. */
    if (strcmp(path, "/meminfo") == 0 || strcmp(path, "/uptime") == 0 ||
        strcmp(path, "/stat")    == 0 || strcmp(path, "/self/cgroup") == 0 ||
        strcmp(path, "/self/mountinfo") == 0 || strcmp(path, "/cgroups") == 0 ||
        strcmp(path, "/interrupts") == 0) {
        proc_state_t *ps = (proc_state_t *)backend;
        struct lucas_state *stc = proc_caller_st(ps);
        struct truth_machine m;
        truth_get_machine(stc, &m);
        int rc = alloc_handle(1, &h);
        if (rc) return rc;
        const unsigned long tot_kb  = (unsigned long)(m.ram_total / 1024);
        const unsigned long free_kb = (unsigned long)(m.ram_free  / 1024);
        int n = 0;
        if (strcmp(path, "/meminfo") == 0) {
            /* MemAvailable >= MemFree siempre · un programa que vea lo
             * contrario sabe que el archivo esta inventado. */
            n = snprintf(h->buf, sizeof(h->buf),
                "MemTotal:       %8lu kB\nMemFree:        %8lu kB\n"
                "MemAvailable:   %8lu kB\nBuffers:               0 kB\n"
                "Cached:         %8lu kB\nSwapCached:            0 kB\n"
                "SwapTotal:             0 kB\nSwapFree:              0 kB\n"
                "Dirty:                 0 kB\nWriteback:             0 kB\n"
                "Mlocked:               0 kB\nHugePages_Total:       0\n"
                "Hugepagesize:       2048 kB\n",
                tot_kb, free_kb, free_kb, (tot_kb - free_kb) / 4);
        } else if (strcmp(path, "/uptime") == 0) {
            n = snprintf(h->buf, sizeof(h->buf), "%llu.00 %llu.00\n",
                         m.uptime_sec, m.uptime_sec);
        } else if (strcmp(path, "/stat") == 0) {
            /* UNA LINEA POR PROCESADOR · habia una sola («cpu0») mientras
             * la persona declaraba hasta dieciseis, y `top` lee de aca para
             * dibujar el reparto por nucleo: una caja de ocho nucleos con un
             * solo renglon en /proc/stat se contradice con su propio
             * /proc/cpuinfo.  Los totales se reparten entre los nucleos. */
            /* Y CON USO · era todo idle: una base de datos con dos dias encendida y CERO ticks de usuario,
             * de sistema, de interrupciones y de cambios de contexto en toda su vida (leido en la sesion de
             * pentest).  Cada CPU lleva uptime*USER_HZ ticks repartidos como un servidor poco cargado
             * (1,8 % usuario, 0,9 % sistema, 0,2 % iowait, 0,1 % softirq); el agregado es la suma, como en
             * Linux (antes era el total de UNA CPU). */
            {
                int nc = (m.cpus > 0 && m.cpus < 64) ? m.cpus : 1;
                unsigned long long per = m.uptime_sec * 100ULL;
                unsigned long long us = per * 18 / 1000, sy = per * 9 / 1000, io = per * 2 / 1000, si = per / 1000;
                unsigned long long id = per - us - sy - io - si;
                unsigned long long N = (unsigned long long)nc;
                n = snprintf(h->buf, sizeof(h->buf),
                    "cpu  %llu 0 %llu %llu %llu 0 %llu 0 0 0\n", us * N, sy * N, id * N, io * N, si * N);
                for (int c = 0; c < nc && n > 0 && (size_t)n < sizeof(h->buf); ++c)
                    n += snprintf(h->buf + n, sizeof(h->buf) - (size_t)n,
                                  "cpu%d %llu 0 %llu %llu %llu 0 %llu 0 0 0\n", c, us, sy, id, io, si);
                if (n > 0 && (size_t)n < sizeof(h->buf))
                    n += snprintf(h->buf + n, sizeof(h->buf) - (size_t)n,
                        "intr %llu\nctxt %llu\nbtime %llu\nprocesses %d\n"
                        "procs_running 1\nprocs_blocked 0\nsoftirq %llu\n",
                        m.uptime_sec * 233ULL * N, m.uptime_sec * 911ULL * N, m.boot_epoch,
                        28471 /* el ultimo pid de /proc/loadavg */, m.uptime_sec * 97ULL * N);
            }
        } else if (strcmp(path, "/interrupts") == 0) {
            /* una columna por CPU (las de truth), las fuentes de una VM virtio: timer, virtio-net, virtio-blk */
            int nc = (m.cpus > 0 && m.cpus < 64) ? m.cpus : 1;
            unsigned long long t = m.uptime_sec;
            n = snprintf(h->buf, sizeof(h->buf), "           ");
            for (int c = 0; c < nc; ++c) n += snprintf(h->buf + n, sizeof(h->buf) - (size_t)n, "CPU%-8d", c);
            static const struct { const char *irq; unsigned rate; const char *desc; } I[] = {
                { "  0", 0,   "  IO-APIC   2-edge      timer" },
                { "  1", 0,   "  IO-APIC   1-edge      i8042" },
                { "  4", 0,   "  IO-APIC   4-edge      ttyS0" },
                { " 24", 37,  "  PCI-MSI 81920-edge      virtio0-input.0" },
                { " 25", 29,  "  PCI-MSI 81921-edge      virtio0-output.0" },
                { " 26", 11,  "  PCI-MSI 65536-edge      virtio1-req.0" },
                { "LOC", 250, "  Local timer interrupts" },
                { "RES", 21,  "  Rescheduling interrupts" },
                { "CAL", 3,   "  Function call interrupts" },
            };
            for (size_t k = 0; k < sizeof(I) / sizeof(I[0]) && (size_t)n < sizeof(h->buf) - 160; ++k) {
                n += snprintf(h->buf + n, sizeof(h->buf) - (size_t)n, "\n%s:", I[k].irq);
                for (int c = 0; c < nc; ++c) {
                    unsigned long long v = I[k].rate ? t * I[k].rate / (c == 0 ? 1 : (unsigned)(c + 1)) : (c == 0 ? 9 : 0);
                    n += snprintf(h->buf + n, sizeof(h->buf) - (size_t)n, " %10llu", v);
                }
                n += snprintf(h->buf + n, sizeof(h->buf) - (size_t)n, "%s", I[k].desc);
            }
            n += snprintf(h->buf + n, sizeof(h->buf) - (size_t)n, "\nERR:          0\nMIS:          0\n");
        } else if (strcmp(path, "/self/cgroup") == 0) {
            /* Jerarquia unificada v2 · UNA sola linea.  La docena de lineas de
             * v1 (1:memory:..., 2:cpu:...) ya no es lo que ve un contenedor
             * moderno, y una raiz pelada ("0::/") le dice a systemd-detect-virt
             * y a cualquier heuristica anti-analisis que algo no esta bien. */
            n = snprintf(h->buf, sizeof(h->buf), "0::%s\n", m.cgroup_path);
        } else if (strcmp(path, "/cgroups") == 0) {
            /* La tabla que un runtime lee PRIMERO para decidir v1 vs v2.  En
             * v2 todos los controladores viven en la jerarquia 0.  Sin este
             * archivo, una JVM ni se entera de que hay cgroups y dimensiona su
             * heap contra la RAM fisica — o sea que servir memory.max sin esto
             * seria servir un archivo que nadie va a leer. */
            n = snprintf(h->buf, sizeof(h->buf),
                "#subsys_name\thierarchy\tnum_cgroups\tenabled\n"
                "cpuset\t0\t1\t1\ncpu\t0\t1\t1\nio\t0\t1\t1\n"
                "memory\t0\t1\t1\npids\t0\t1\t1\n");
        } else {   /* /self/mountinfo */
            /* Donde esta montado cgroup2 y CON QUE RAIZ · es el segundo cruce.
             * El campo de raiz es el MISMO path que /proc/self/cgroup, que es
             * lo que hace que el runtime busque memory.max en
             * /sys/fs/cgroup/memory.max y no en un subdirectorio que no existe.
             * Es exactamente como Docker lo presenta sin namespace de cgroup. */
            n = snprintf(h->buf, sizeof(h->buf),
                "22 1 0:21 / / rw,relatime - ext4 /dev/vda3 rw\n"
                "23 22 0:22 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw\n"
                "24 22 0:23 / /sys rw,nosuid,nodev,noexec,relatime - sysfs sysfs rw\n"
                "25 24 0:24 %s /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime - cgroup2 cgroup rw\n"
                "26 22 0:25 / /tmp rw,nosuid,nodev,relatime - tmpfs tmpfs rw\n",
                m.cgroup_path);
        }
        h->buf_len = (n > 0 && n < (int)sizeof(h->buf)) ? (size_t)n : 0;
        *out_handle = h;
        return 0;
    }

    /* Tier-4 · static /proc files · consistent Ubuntu 20.04 / 5.15 response_profile.
     * (version/loadavg/net/tcp are served by the static canary backend; we add only the paths recon tools also expect.)
     * `cpuinfo` y `mounts` NO: los sirve este backend (ver `cpuinfo_bloque` y el caso de `/mounts`), y el comentario que decia
     * que los servia el estatico estaba viejo — las copias estaticas quedan TAPADAS, y por eso una de ellas declaraba otro
     * procesador durante un tiempo sin que nada lo notara. */
    {
        static const struct { const char *p; const char *c; } T[] = {
            /* Recon paths an attacker reads FIRST · served here so the GUEST
             * /proc surface is complete (these were previously unreachable —
             * the /proc mount shadowed the static-backend copies).  Coherent
             * Alpine 3.20 + linux-lts 6.6.30 identity throughout. */
            /* `/proc/version` lo arma el handler de persona · escrito aqui
             * seria el banner de Alpine para toda sesion, y una Debian diria
             * 6.12.43 por `uname -r` y 6.6.30 por `/proc/version`. */
            { "/loadavg", "0.08 0.03 0.01 1/142 28471\n" },
            /* ── /proc/vmstat · SIN ESTO `top` NO ARRANCA ──────────────────
             *
             * Medido: `top -bn1` salia con codigo 1 y NO imprimia nada, ni en
             * stderr.  Un `top` vacio en un servidor de produccion es de los
             * delatores mas baratos que hay, y llevaba asi desde antes: la
             * bateria de syscalls no lo veia porque mide «sin ENOSYS» y «el
             * comando se vio», no «contesto algo plausible».
             *
             * La causa es que libproc2 (procps-ng 4.x) arma la informacion de
             * memoria leyendo /proc/meminfo Y /proc/vmstat; si el segundo no
             * abre, procps_meminfo_new() falla y top aborta antes de imprimir
             * su primera linea.  Los otros cinco archivos que necesita ya
             * estaban; faltaba este.
             *
             * Los valores son coherentes con el /proc/meminfo que ya se sirve:
             * una caja de 4 GiB con poca presion y sin swap usado. */
            { "/vmstat",
              "nr_free_pages 612345\nnr_zone_inactive_anon 20481\n"
              "nr_zone_active_anon 81922\nnr_zone_inactive_file 152003\n"
              "nr_zone_active_file 204805\nnr_zone_unevictable 0\n"
              "nr_dirty 142\nnr_writeback 0\nnr_slab_reclaimable 18234\n"
              "nr_slab_unreclaimable 9120\nnr_page_table_pages 1842\n"
              "nr_anon_pages 102403\nnr_mapped 38214\nnr_file_pages 356808\n"
              "nr_shmem 4021\nnr_written 88210\n"
              "pgpgin 8472310\npgpgout 6418240\npswpin 0\npswpout 0\n"
              "pgalloc_dma 0\npgalloc_dma32 128934\npgalloc_normal 4821033\n"
              "pgfree 4951204\npgactivate 182043\npgdeactivate 20114\n"
              "pgfault 9284712\npgmajfault 1842\n"
              "pgscan_kswapd 0\npgsteal_kswapd 0\n"
              "pageoutrun 0\nallocstall_normal 0\ndrop_pagecache 0\n"
              "drop_slab 0\noom_kill 0\n"
              "nr_unstable 0\nnr_bounce 0\nnr_free_cma 0\n" },
            { "/mounts",
              "/dev/vda3 / ext4 rw,relatime 0 0\n"
              "proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n"
              "sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0\n"
              "cgroup2 /sys/fs/cgroup cgroup2 rw,nosuid,nodev,noexec,relatime 0 0\n"
              "devtmpfs /dev devtmpfs rw,nosuid,relatime,size=1010048k,nr_inodes=252512,mode=755 0 0\n"
              "tmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0\n"
              "tmpfs /tmp tmpfs rw,nosuid,nodev,relatime 0 0\n"
              "devpts /dev/pts devpts rw,nosuid,noexec,relatime,gid=5,mode=620 0 0\n"
              "/dev/vda1 /boot ext4 rw,relatime 0 0\n" },
            { "/cmdline",
              "BOOT_IMAGE=vmlinuz-lts root=UUID=4f8d2a1c-9b3e-4c7a-8f1d-2e6b9a0c5d3f ro modules=sd-mod,usb-storage,ext4 quiet rootfstype=ext4\n" },
            { "/filesystems",
              "nodev\tsysfs\nnodev\tproc\nnodev\ttmpfs\nnodev\tdevtmpfs\nnodev\tcgroup\nnodev\tmqueue\n\text3\n\text4\n\txfs\n\tvfat\n" },
            /* osrelease/version tampoco van aqui · los resuelve el handler de
             * persona, por el mismo motivo que el hostname: escritos aqui son
             * los de Alpine para TODA sesion, y una sesion Debian contestaria
             * 6.12.43 por `uname -r` y 6.6.30 por el sysctl.  `ostype` si es
             * constante: en Linux siempre dice "Linux". */
            { "/sys/kernel/ostype",           "Linux\n" },
            /* NO va aqui un hostname · lo resuelve el handler de mas abajo,
             * que corre ANTES de esta tabla.  La entrada que habia aqui decia
             * "alpine-host" y era inalcanzable: dos registros del mismo hecho,
             * uno muerto y ademas equivocado. */
            { "/sys/kernel/random/boot_id",   "4f8d2a1c-9b3e-4c7a-8f1d-2e6b9a0c5d3f\n" },
            { "/sys/kernel/random/uuid",      "7c2e9f10-3a4b-4d5e-9f80-1a2b3c4d5e6f\n" },
            { "/sys/kernel/pid_max",          "4194304\n" },
            /* recon-fidelity · the checks an intruder runs to spot a rootkit /
             * tampered kernel / network posture (all response_profile-consistent: a clean
             * Ubuntu 20.04 / 5.15 database server). */
            { "/sys/kernel/tainted",          "0\n" },   /* clean kernel · no out-of-tree modules */
            { "/sys/kernel/yama/ptrace_scope","1\n" },   /* restricted ptrace · matches invisible=YES */
            /* lo que un atacante mira antes de intentar un modulo o leer direcciones del kernel (pentest) */
            { "/sys/kernel/kptr_restrict",    "1\n" },
            { "/sys/kernel/dmesg_restrict",   "0\n" },
            { "/sys/kernel/modules_disabled", "0\n" },
            { "/sys/kernel/sysrq",            "1\n" },
            { "/sys/net/ipv4/ip_forward",     "0\n" },
            { "/sys/vm/swappiness",           "60\n" },
            { "/sys/vm/overcommit_memory",    "0\n" },
            { "/sys/vm/mmap_min_addr",        "65536\n" },
            { "/modules",
              "nf_tables 245760 1 - Live 0x0000000000000000\n"
              "ip_tables 32768 2 iptable_filter - Live 0x0000000000000000\n"
              "ext4 921600 1 - Live 0x0000000000000000\n"
              "virtio_net 61440 0 - Live 0x0000000000000000\n"
              "virtio_blk 20480 2 - Live 0x0000000000000000\n"
              "crc32c_intel 24576 0 - Live 0x0000000000000000\n" },
            /* SIN swap · /proc/meminfo, `free` y `top` dicen SwapTotal 0; esto declaraba un /swap.img de 2 GiB
             * (la sesion de pentest leyo las dos cosas) */
            { "/swaps",
              "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n" },
            /* el gateway con la MAC de un router de DigitalOcean (la persona: DMI "DigitalOcean Droplet"), no la
             * 52:55:0a:00:02:02 de QEMU que la red real contesta */
            { "/net/arp",
              "IP address       HW type     Flags       HW address            Mask     Device\n"
              "10.0.2.2         0x1         0x2         fe:00:00:00:01:01     *        eth0\n" },
            { "/sys/kernel/randomize_va_space", "2\n" },
            { "/diskstats",
              " 254       0 vda 128934 0 8472310 41203 88210 0 6418240 28471 0 38271 69674 0 0 0 0 0 0\n"
              " 254       1 vda1 1202 0 24310 640 36 0 410 12 0 520 652 0 0 0 0 0 0\n"
              " 254       3 vda3 127190 0 8441168 40290 88150 0 6417830 28440 0 37700 68730 0 0 0 0 0 0\n" },
            /* the same three devices as diskstats, /sys/block and mountinfo; sizes in 1 KiB blocks (sectors / 2) */
            { "/partitions",
              "major minor  #blocks  name\n\n"
              " 254        0   20971520 vda\n"
              " 254        1     524288 vda1\n"
              " 254        3   20445184 vda3\n" },
            { "/net/dev",
              "Inter-|   Receive                                                |  Transmit\n"
              " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
              "    lo: 1843920    8472    0    0    0     0          0         0  1843920    8472    0    0    0     0       0          0\n"
              "  eth0:284719283  381726    0    0    0     0          0         0 91827364  284719    0    0    0     0       0          0\n" },
            { "/net/udp",
              "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
              "    0: 00000000:0044 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 18421\n" },
            /* /net/tcp · persona-coherent listeners (sshd :22 uid0, postgres :5432
             * uid70 on all + loopback) and the attacker's established SSH (st 01).
             * Hex local_address = LE-IP:port; st 0A=LISTEN, 01=ESTABLISHED. */
            /* /net/tcp y /net/tcp6 los ARMA proc_render_net_tcp() desde
             * lucas_net_socks[] · ver include/lucas/net_sockets.h.  `ss` lee la
             * misma tabla por netlink, asi que las dos puertas no se pueden
             * contradecir. */
            { "/key-users", "    0:    12 11/11 8/1000000 142/25000000\n" },
        };
        /* `/proc/sys/kernel/hostname` · EL MISMO nodename que devuelve `uname`.
         *
         * Sale de la persona de la sesion, igual que `uname -n`, y por el mismo
         * motivo: eran dos sitios que tenian que estar de acuerdo sin que nada
         * los obligara.  Este decidia por TIER (`tier==2 ? prod-db-01 :
         * alpine-host`) mientras `uname` ya leia el catalogo — asi que el dia
         * que una persona nueva entre con otro hostname, `uname -n` lo dice y
         * este contesta el de Alpine.  El ternario queda solo de respaldo para
         * cuando no hay contexto de sesion. */
        /* LOS SYSCTL DE IDENTIDAD SALEN DE LA PERSONA · `hostname`, `osrelease`
         * y `version` son los mismos tres campos que devuelve `uname`, leidos
         * por otra puerta.  Se resuelven juntos para que no haya forma de que
         * uno se actualice y otro no. */
        {
            /* `/proc/net/tcp{,6}` · armados desde lucas_net_socks[], la misma
             * tabla que contesta `ss` por netlink.  Ver net_sockets.h. */
            /* ── LA TABLA DE RUTAS SE RENDERIZA, NO SE TRANSCRIBE ────────
             *
             * Era una cadena fija, y decia que la salida estaba en 10.0.2.1
             * mientras el resto de la caja hablaba de 10.0.2.2: dos copias
             * del mismo hecho y ya discrepaban.  Ahora sale de
             * lucas_net_identity, igual que el ioctl de interfaz — que es la
             * OTRA via con la que el probe pregunta lo mismo.  Dos respuestas
             * que tienen que cerrar no pueden salir de dos literales. */
            if (strcmp(path, "/cpuinfo") == 0) {
                int rc = alloc_handle(9, &h);   /* ver cpuinfo_bloque */
                if (rc) return rc;
                h->buf_len = 0;
                *out_handle = h;
                return 0;
            }
            if (strcmp(path, "/net/route") == 0) {
                int rc = alloc_handle(1, &h);
                if (rc) return rc;
                uint32_t ip = 0, mask = 0, gw = 0;
                lucas_net_identity(&ip, &mask, &gw);
                int bn = snprintf(h->buf, sizeof(h->buf),
                    "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
                    "eth0\t00000000\t%08X\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
                    "eth0\t%08X\t00000000\t0001\t0\t0\t0\t%08X\t0\t0\t0\n",
                    (unsigned)gw, (unsigned)(ip & mask), (unsigned)mask);
                if (bn < 0) bn = 0;
                if ((size_t)bn > sizeof(h->buf)) bn = (int)sizeof(h->buf);
                h->buf_len = (size_t)bn;
                *out_handle = h;
                return 0;
            }
            if (strcmp(path, "/net/tcp") == 0 || strcmp(path, "/net/tcp6") == 0) {
                int rc = alloc_handle(1, &h);
                if (rc) return rc;
                int bn = proc_render_net_tcp(h->buf, (int)sizeof(h->buf),
                                             path[8] == '6');
                if (bn < 0) bn = 0;
                if ((size_t)bn > sizeof(h->buf)) bn = (int)sizeof(h->buf);
                h->buf_len = (size_t)bn;
                *out_handle = h;
                return 0;
            }
            /* `/proc/version` · el banner COMPUESTO, no una cadena guardada. */
            if (strcmp(path, "/version") == 0) {
                proc_state_t *psb = (proc_state_t *)backend;
                struct lucas_state *stb = psb ? psb->st : NULL;
                lucas_persona_t pb;
                if (!(stb && stb->cow_session &&
                      lucas_persona_session_get(stb->cow_session, &pb)))
                    lucas_persona_default(&pb);
                char banner[LUCAS_PERSONA_BANNER_MAX];
                int bn = lucas_persona_banner(&pb, banner, (int)sizeof banner);
                if (bn > 0) {
                    int rc = alloc_handle(1, &h);
                    if (rc) return rc;
                    if ((size_t)bn > sizeof(h->buf)) bn = (int)sizeof(h->buf);
                    memcpy(h->buf, banner, (size_t)bn);
                    h->buf_len = (size_t)bn;
                    *out_handle = h;
                    return 0;
                }
            }
            static const struct { const char *p; size_t off, cap; } IDENT[] = {
                { "/sys/kernel/osrelease", offsetof(lucas_persona_t, kernel_release),
                  LUCAS_PERSONA_KREL_MAX },
                { "/sys/kernel/version",   offsetof(lucas_persona_t, kernel_version),
                  LUCAS_PERSONA_KVER_MAX },
            };
            for (size_t i = 0; i < sizeof(IDENT)/sizeof(IDENT[0]); ++i) {
                if (strcmp(path, IDENT[i].p) != 0) continue;
                proc_state_t *psi = (proc_state_t *)backend;
                struct lucas_state *sti = psi ? psi->st : NULL;
                lucas_persona_t pid_;
                if (!(sti && sti->cow_session &&
                      lucas_persona_session_get(sti->cow_session, &pid_)))
                    lucas_persona_default(&pid_);   /* sin sesion · la canonica */
                const char *v = (const char *)&pid_ + IDENT[i].off;
                if (!v[0]) break;                   /* campo vacio → tabla estatica */
                int rc = alloc_handle(1, &h);
                if (rc) return rc;
                int n = snprintf(h->buf, sizeof(h->buf), "%s\n", v);
                h->buf_len = (n > 0 && (size_t)n < sizeof(h->buf)) ? (size_t)n : 0;
                *out_handle = h;
                return 0;
            }
        }
        if (strcmp(path, "/sys/kernel/hostname") == 0) {
            proc_state_t *psh = (proc_state_t *)backend;
            struct lucas_state *sth = psh ? psh->st : NULL;

            int rc = alloc_handle(1, &h);
            if (rc) return rc;
            char hnbuf[PERSONA_STR_MAX + 2];   /* cabe el nombre de la persona declarativa (96) y el de la sesion (24): con 26 uno de mas de 24 bytes salia cortado y sin salto de linea */
            const char *hn = (sth && sth->tier == 2) ? "prod-db-01\n" : "alpine-host\n";
            lucas_persona_t phn;
            const Persona *pag = persona_active();
            /* MISMA PRECEDENCIA QUE uname: sesion > persona declarativa activa > respaldo por tier.  Faltaba el escalon del medio, asi que un guest
             * sin sesion (la consola del operador) veia el nodename de la persona en uname(2) y «alpine-host» aca. */
            if (pag && pag->hostname[0]) {
                snprintf(hnbuf, sizeof(hnbuf), "%s\n", pag->hostname);
                hn = hnbuf;
            }
            if (sth && sth->cow_session &&
                lucas_persona_session_get(sth->cow_session, &phn) && phn.host[0]) {
                snprintf(hnbuf, sizeof(hnbuf), "%s\n", phn.host);
                hn = hnbuf;
            }
            size_t l = strlen(hn);
            memcpy(h->buf, hn, l);
            h->buf_len = l;
            *out_handle = h;
            return 0;
        }
        for (size_t i = 0; i < sizeof(T)/sizeof(T[0]); ++i) {
            if (strcmp(path, T[i].p) == 0) {
                int rc = alloc_handle(1, &h);
                if (rc) return rc;
                size_t l = strlen(T[i].c);
                if (l > sizeof(h->buf)) l = sizeof(h->buf);
                memcpy(h->buf, T[i].c, l);
                h->buf_len = l;
                *out_handle = h;
                return 0;
            }
        }
    }

    /* /self/environ · NUL-separated · attackers read it for secrets. */
    if (strcmp(path, "/self/environ") == 0) {
        /* SHELL was a hardcoded /bin/bash for every persona.  Under Alpine that
         * contradicts the /etc/passwd this same system serves —
         * "root:x:0:0:root:/root:/bin/ash", a line backends_static.c itself
         * annotates "stock Alpine · busybox ash, not bash".  `cat /etc/passwd`
         * then `cat /proc/self/environ` is a two-command check, and the
         * environment block is among the first things an attacker reads. */
        static const char env_ash[] =
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\0"
            "TERM=xterm\0HOME=/root\0USER=root\0LOGNAME=root\0SHELL=/bin/ash\0PWD=/root\0";
        static const char env_bash[] =
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\0"
            "TERM=xterm\0HOME=/root\0USER=root\0LOGNAME=root\0SHELL=/bin/bash\0PWD=/root\0";

        proc_state_t *pse = (proc_state_t *)backend;
        struct lucas_state *ste = pse ? pse->st : NULL;
        extern int lucas_persona_session_get(uint32_t, lucas_persona_t *);
        lucas_persona_t pce;
        int deb = (ste && ste->cow_session != 0 &&
                   lucas_persona_session_get(ste->cow_session, &pce) &&
                   strstr(pce.shell, "bash") != NULL);
        const char *env = deb ? env_bash : env_ash;
        size_t env_sz  = deb ? sizeof(env_bash) : sizeof(env_ash);

        int rc = alloc_handle(1, &h);
        if (rc) return rc;
        if (env_sz > sizeof(h->buf)) env_sz = sizeof(h->buf);
        memcpy(h->buf, env, env_sz);
        h->buf_len = env_sz;   /* NOT sizeof(env): env is a pointer now */
        *out_handle = h;
        return 0;
    }

    /* /self/stat + /self/statm · ps/htop parse these. */
    if (strcmp(path, "/self/stat") == 0) {
        proc_state_t *ps = (proc_state_t *)backend;
        struct lucas_state *st = proc_caller_st(ps);
        if (st && st->display_pid == 0)
            st->display_pid = sotbox_pid_display_for(st);
        /* procfs-live · render fields 2/3/4 (comm/state/ppid) from truth-core (the
         * REAL caller).  Was hardcoded '(sotsh) R 1' for everyone — `cat
         * /proc/self/stat` showing the literal honeypot name 'sotsh' was a glaring
         * tell; now field 2 is the real comm (busybox/bash/…). */
        struct truth_process tp; truth_get_process(st, &tp);
        char comm[32]; truth_proc_comm(st, comm, sizeof(comm));
        uint32_t pid = (tp.pid > 0) ? (uint32_t)tp.pid : 1;
        int rc = alloc_handle(1, &h);
        if (rc) return rc;
        /* El grupo y la sesion salen de LO MISMO que getpgrp()/getsid(): antes eran el pid propio, y un hijo del shell
         * (que vive en el grupo del shell) decia en /proc/self/stat un grupo y en getpgrp() otro. */
        extern int64_t lucas_sys_getpgrp(lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
        extern int64_t lucas_sys_getsid(lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
        int64_t pg = st ? lucas_sys_getpgrp(st, 0, 0, 0, 0, 0, 0) : 0;
        int64_t sd = st ? lucas_sys_getsid(st, 0, 0, 0, 0, 0, 0) : 0;
        uint32_t pgrp = (pg > 0) ? (uint32_t)pg : pid, sess = (sd > 0) ? (uint32_t)sd : pid;
        /* utime/stime (campos 14 y 15) y cutime/cstime (16 y 17): la CPU real de la caja (jobctl.c), en ticks */
        extern int64_t lucas_cpu_user_ns(const lucas_state_t *), lucas_cpu_sys_ns(const lucas_state_t *);
        unsigned long ut = st ? (unsigned long)(lucas_cpu_user_ns(st) / 10000000LL) : 0;
        unsigned long stm = st ? (unsigned long)(lucas_cpu_sys_ns(st) / 10000000LL) : 0;
        unsigned long cut = st ? (unsigned long)(st->cpu_children_ns / 10000000LL) : 0;
        unsigned long cst = st ? (unsigned long)(st->cpu_children_sys_ns / 10000000LL) : 0;
        int n = snprintf(h->buf, sizeof(h->buf),
            "%u (%s) %c %d %u %u 34816 -1 4194304 512 0 0 0 %lu %lu %lu %lu "
            "20 0 %d 0 1000 5242880 %lu 18446744073709551615 4194304 "
            "5242880 140737488347136 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n",
            pid, comm, tp.state, tp.ppid, pgrp, sess, ut, stm, cut, cst,
            tp.threads > 0 ? tp.threads : 1, tp.vm_rss_kb);
        h->buf_len = (n > 0) ? (size_t)n : 0;
        *out_handle = h;
        return 0;
    }
    /* /self/comm · the REAL caller's comm + newline (was ENOENT — a missing
     * standard file; a recon `cat /proc/self/comm` failed where real Linux works). */
    if (strcmp(path, "/self/comm") == 0) {
        proc_state_t *ps = (proc_state_t *)backend;
        struct lucas_state *st = proc_caller_st(ps);
        char comm[32]; truth_proc_comm(st, comm, sizeof(comm));
        int rc = alloc_handle(1, &h);
        if (rc) return rc;
        int n = snprintf(h->buf, sizeof(h->buf), "%s\n", comm);
        h->buf_len = (n > 0) ? (size_t)n : 0;
        *out_handle = h;
        return 0;
    }
    /* /self/cgroup · a believable single cgroup-v2 line (was ENOENT).  Coherent
     * with a non-containerised host: the unified hierarchy at the root scope. */
    if (strcmp(path, "/self/statm") == 0) {
        int rc = alloc_handle(1, &h);
        if (rc) return rc;
        /* SALE DE LA MISMA CONTABILIDAD QUE /self/status · no de un literal.
         *
         * Era la cadena fija "1280 612 110 5 0 60 0", o sea 1280 paginas =
         * 5 MiB de VmSize, SIEMPRE, midiera lo que midiera el proceso.  Y
         * VmSize tambien lo publica /self/status, que SI se habia unificado
         * con vma_table_total.  Dos registros para un mismo hecho, y uno era
         * una constante — el defecto de siempre.
         *
         * No es cosmetico: MMapTest.ExceedLimitAS LEE ESTE ARCHIVO
         * (VirtualMemorySize() abre /proc/self/statm, no status), fija
         * RLIMIT_AS en lo leido + 20 MiB, y despues mmapea 200 MiB esperando
         * ENOMEM.  Con el literal, el test acotaba el proceso a 25 MiB
         * mientras lucas_as_would_exceed medía 577 MB por otro lado: el
         * limite y la regla que lo aplica usaban REGLAS DISTINTAS, y por eso
         * aplicarlo tumbaba 84 casos (fr41 y fr43).  El diagnostico anotado
         * entonces —"si el numero que lee no es el que se aplica, el
         * resultado es arbitrario"— era correcto; lo que faltaba era ver que
         * el numero que lee sale de ACA.
         *
         * Campos (en paginas): size resident shared text lib data dt. */
        proc_state_t *ps = (proc_state_t *)backend;
        struct lucas_state *st = proc_caller_st(ps);
        struct truth_process tp; truth_get_process(st, &tp);
        unsigned long size_pg = tp.vm_size_kb / 4;
        unsigned long res_pg  = tp.vm_rss_kb  / 4;
        unsigned long text_pg = 110;                      /* .text del ELF */
        unsigned long data_pg = (size_pg > text_pg) ? (size_pg - text_pg) : 0;
        int n = snprintf(h->buf, sizeof(h->buf), "%lu %lu %lu %lu 0 %lu 0\n",
                         size_pg, res_pg, res_pg / 5, text_pg, data_pg);
        h->buf_len = (n > 0 && n < (int)sizeof(h->buf)) ? (size_t)n : 0;
        *out_handle = h;
        return 0;
    }

    /* /self/exe is a symlink · client should call readlink, not open. */
    return -2;  /* -ENOENT */
}

static int op_close(void *backend, void *handle) {
    (void)backend;
    proc_handle_t *h = handle;
    if (!h) return -9;
    h->kind = 0;
    return 0;
}


/* ── /proc/net/tcp{,6} DESDE LA TABLA ─────────────────────────────────────
 *
 * El formato del kernel: local y remoto como IP-hex:PUERTO-hex, la IP en el
 * orden en que esta en memoria (little endian en x86, por eso 10.0.2.15 se
 * escribe 0F02000A).  `st` es el estado en hex.  Ver net_sockets.h para por
 * que esto no es una cadena fija.
 *
 * Devuelve los bytes escritos. */
static int proc_render_net_tcp(char *out, int cap, int want_v6)
{
    int n = 0;
    const char *hdr = want_v6
      ? "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
      : "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
    n += snprintf(out + n, (size_t)(cap - n), "%s", hdr);

    int sl = 0;
    for (int i = 0; i < LUCAS_NET_SOCKS_N && n < cap - 160; ++i) {
        const lucas_net_sock_t *k = &lucas_net_socks[i];
        if (want_v6 != (k->family == 6)) continue;
        /* la IP tal como la guarda la maquina · el kernel vuelca la palabra */
        uint32_t lo = __builtin_bswap32(k->local_ip);
        uint32_t re = __builtin_bswap32(k->remote_ip);
        if (want_v6) {
            n += snprintf(out + n, (size_t)(cap - n),
                "%4d: %08X%08X%08X%08X:%04X %08X%08X%08X%08X:%04X %02X "
                "00000000:00000000 00:00000000 00000000 %5u        0 %lu 1 0000000000000000 100 0 0 10 0\n",
                sl++, 0, 0, 0, lo, k->local_port, 0, 0, 0, re, k->remote_port,
                k->state, k->uid, (unsigned long)k->inode);
        } else {
            n += snprintf(out + n, (size_t)(cap - n),
                "%4d: %08X:%04X %08X:%04X %02X 00000000:00000000 00:00000000 "
                "00000000 %5u        0 %lu 1 0000000000000000 100 0 0 10 0\n",
                sl++, lo, k->local_port, re, k->remote_port, k->state,
                k->uid, (unsigned long)k->inode);
        }
    }
    return n;
}

/* Cuantos procesadores presenta la caja · una sola fuente, truth-core. */
static int truth_cpus_now(void)
{
    struct truth_machine m;
    truth_get_machine(lucas_get_current_caller(), &m);
    return (m.cpus > 0 && m.cpus < 64) ? m.cpus : 1;
}

/* ── /proc/cpuinfo · UN BLOQUE POR PROCESADOR, RENDERIZADO ────────────────
 *
 * Era un bloque fijo con "processor: 0", asi que la caja contestaba UN
 * procesador mientras la persona declaraba cuatro, ocho o dieciseis — y el
 * probe cuenta estas lineas y las cruza contra sysconf y sched_getaffinity.
 *
 * No se arma el archivo entero en memoria: dieciseis bloques son ~19 KB y el
 * buffer del handle son 4 KB.  Agrandarlo a 8 x 24 KB serian ~190 KB de datos
 * estaticos, que es exactamente la escala con la que este arbol ya se colgo
 * en el arranque, sin error y sin aviso.  Se rinde el bloque que el offset
 * pide y se descarta; N <= 63 y las lecturas son pocas, asi que recorrer los
 * anteriores para ubicarse es mas barato que reservar la memoria. */
static int cpuinfo_bloque(char *out, size_t cap, int i)
{
    return snprintf(out, cap,
        "processor\t: %d\n"
        "vendor_id\t: GenuineIntel\n"
        "cpu family\t: 6\n"
        "model\t\t: 85\n"
        "model name\t: " HWID_CPU_MODEL "\n"
        "stepping\t: 7\n"
        "microcode\t: 0x1\n"
        "cpu MHz\t\t: 2500.000\n"
        "cache size\t: " HWID_CPU_CACHE_KB "\n"
        "physical id\t: 0\n"
        "siblings\t: %d\n"
        "core id\t\t: %d\n"
        "cpu cores\t: %d\n"
        "apicid\t\t: %d\n"
        "initial apicid\t: %d\n"
        "fpu\t\t: yes\n"
        "fpu_exception\t: yes\n"
        "cpuid level\t: 13\n"
        "wp\t\t: yes\n"
        "flags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss ht syscall nx pdpe1gb rdtscp lm constant_tsc rep_good nopl xtopology nonstop_tsc cpuid tsc_known_freq pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes xsave avx f16c rdrand hypervisor lahf_lm abm 3dnowprefetch invpcid_single pti fsgsbase tsc_adjust bmi1 avx2 smep bmi2 erms invpcid mpx avx512f avx512dq rdseed adx smap clflushopt clwb avx512cd avx512bw avx512vl xsaveopt xsavec xgetbv1 xsaves ida arat pku ospke\n"
        "bugs\t\t: spectre_v1 spectre_v2 spec_store_bypass l1tf mds swapgs taa itlb_multihit mmio_stale_data retbleed\n"
        "bogomips\t: 5000.00\n"
        "clflush size\t: 64\n"
        "cache_alignment\t: 64\n"
        "address sizes\t: 46 bits physical, 48 bits virtual\n"
        "power management:\n\n",
        i, truth_cpus_now(), i, truth_cpus_now(), i, i);
}


static int64_t op_read(void *backend, void *handle, void *buf,
                        size_t count, int64_t cursor) {
    (void)backend;
    proc_handle_t *h = handle;
    if (!h) return -9;  /* -EBADF */
    if (h->kind == 9) {   /* /proc/cpuinfo · ver cpuinfo_bloque */
        int n = truth_cpus_now();
        int64_t acc = 0;
        for (int i = 0; i < n; ++i) {
            int len = cpuinfo_bloque(h->buf, sizeof(h->buf), i);
            if (len < 0) return 0;
            if (len > (int)sizeof(h->buf) - 1) len = (int)sizeof(h->buf) - 1;
            if (cursor < acc + len) {
                size_t off   = (size_t)(cursor - acc);
                size_t avail = (size_t)len - off;
                size_t cp    = count < avail ? count : avail;
                memcpy(buf, h->buf + off, cp);
                return (int64_t)cp;
            }
            acc += len;
        }
        return 0;   /* pasado el final */
    }
    if (h->kind != 1 && h->kind != 4 && h->kind != 5) return -9;  /* only cmdline/maps/status support read */
    if (cursor >= (int64_t)h->buf_len) return 0;
    size_t avail = h->buf_len - (size_t)cursor;
    size_t to_copy = count < avail ? count : avail;
    memcpy(buf, h->buf + cursor, to_copy);
    return (int64_t)to_copy;
}

static int op_stat(void *backend, const char *path, struct lx_stat *out) {
    char rb[160]; path = proc_route_own_pid(backend, path, rb, sizeof(rb));
    memset(out, 0, sizeof(*out));
    /* clock-fidelity · synthetic /proc nodes carry the wall clock (not 1970) so
     * `ls -la /` doesn't show "Jan  1  1970 proc".  Set before the field stores
     * below (none of which touch the time fields). */
    { int64_t s, n; lucas_now_realtime(&s, &n); (void)n;
      out->st_mtime = (uint64_t)s; out->st_atime = (uint64_t)s; out->st_ctime = (uint64_t)s; }
    if (strcmp(path, "/") == 0 || strcmp(path, "/self") == 0) {
        out->st_mode    = LX_S_IFDIR | 0555;
        out->st_nlink   = 2;
        out->st_blksize = 4096;
        return 0;
    }
    /* Synthetic process · /proc/<pid> dir carries the process's OWNER uid (busybox
     * `ps` reads the dir owner for the USER column); its files are REG. */
    {
        int pid; const char *rest;
        if (proc_parse_pid(path, &pid, &rest)) {
            const synth_proc_t *sp = synth_proc_by_pid(backend, pid);
            if (!sp) {
                /* procfs-live (Task 5) · stat for the caller's OWN session live
                 * procs: /proc/<pid> = DIR, the REG files = REG.  exe/cwd/root/fd
                 * are not exposed (open ENOENTs them) → stat ENOENT too. */
                struct truth_proc_entry le;
                if (!proc_session_live_by_pid(backend, pid, &le)) return -2;
                out->st_uid = 0; out->st_gid = 0;
                out->st_blksize = 4096;
                if (rest[0] == '\0') {               /* the /proc/<pid> directory */
                    out->st_mode = LX_S_IFDIR | 0555;
                    out->st_nlink = 8;
                    return 0;
                }
                if (strcmp(rest, "/cmdline") == 0 || strcmp(rest, "/comm") == 0 ||
                    strcmp(rest, "/stat") == 0 || strcmp(rest, "/status") == 0) {
                    out->st_mode = LX_S_IFREG | 0444;
                    out->st_size = 0;
                    out->st_nlink = 1;
                    return 0;
                }
                return -2;                          /* exe/cwd/root/fd → ENOENT */
            }
            out->st_uid = sp->uid; out->st_gid = sp->uid;
            out->st_blksize = 4096;
            if (rest[0] == '\0' || strcmp(rest, "/fd") == 0) {   /* dirs */
                out->st_mode = LX_S_IFDIR | 0555;
                out->st_nlink = (rest[0] == '\0') ? 8 : 2;
                return 0;
            }
            if (strcmp(rest, "/cwd") == 0 || strcmp(rest, "/exe") == 0 ||
                strcmp(rest, "/root") == 0 ||
                strncmp(rest, "/fd/", 4) == 0) {                 /* symlinks */
                out->st_mode = LX_S_IFLNK | 0777;
                out->st_nlink = 1;
                out->st_size = 1;
                return 0;
            }
            out->st_mode = LX_S_IFREG | 0444;                    /* stat/cmdline/… */
            out->st_size = 0;      /* /proc files lie about size */
            out->st_nlink = 1;
            return 0;
        }
    }
    /* /proc/net and /proc/sys are directories (listed in the root getdents). */
    if (strcmp(path, "/net") == 0 || strcmp(path, "/sys") == 0 ||
        strcmp(path, "/sys/kernel") == 0) {
        out->st_mode    = LX_S_IFDIR | 0555;
        out->st_nlink   = 2;
        out->st_blksize = 4096;
        return 0;
    }
    if (strcmp(path, "/self/cmdline") == 0 ||
        strcmp(path, "/self/status") == 0  ||
        strcmp(path, "/self/maps") == 0     ||
        strcmp(path, "/self/stat") == 0     ||   /* procfs-live · statable (was missing) */
        strcmp(path, "/self/comm") == 0     ||   /* procfs-live · statable (was ENOENT) */
        strcmp(path, "/self/cgroup") == 0   ||   /* procfs-live · statable (was ENOENT) */
        strcmp(path, "/self/statm") == 0    ||
        /* the root-listing REG files (so `ls /proc` stats them OK) */
        strcmp(path, "/cpuinfo") == 0 || strcmp(path, "/meminfo") == 0 ||
        strcmp(path, "/version") == 0 || strcmp(path, "/uptime") == 0  ||
        strcmp(path, "/loadavg") == 0 || strcmp(path, "/mounts") == 0 ||
        strcmp(path, "/cgroups") == 0 || strcmp(path, "/self/mountinfo") == 0) {
        out->st_mode    = LX_S_IFREG | 0444;
        out->st_size    = 0;   /* /proc files lie about size */
        out->st_blksize = 4096;
        out->st_nlink   = 1;
        return 0;
    }
    if (strcmp(path, "/self/exe") == 0 || strcmp(path, "/self/cwd") == 0 || strcmp(path, "/self/root") == 0 ||
        strncmp(path, "/self/fd/", 9) == 0) {
        out->st_mode    = LX_S_IFLNK | 0777;
        out->st_size    = 16;
        out->st_blksize = 4096;
        out->st_nlink   = 1;
        return 0;
    }
    if (strcmp(path, "/self/fd") == 0) {
        out->st_mode    = LX_S_IFDIR | 0555;
        out->st_size    = 0;
        out->st_blksize = 4096;
        out->st_nlink   = 2;
        return 0;
    }
    /* Tier-4 · static /proc files + /self/… extras (REG · /proc lies about size). */
    if (strcmp(path, "/cmdline") == 0 || strcmp(path, "/filesystems") == 0 ||
        strcmp(path, "/stat") == 0 || strcmp(path, "/self/environ") == 0 ||
        strcmp(path, "/self/stat") == 0 || strcmp(path, "/self/statm") == 0 ||
        strcmp(path, "/modules") == 0 || strcmp(path, "/swaps") == 0 ||
        strcmp(path, "/diskstats") == 0 || strcmp(path, "/key-users") == 0 ||
        strcmp(path, "/net/route") == 0 || strcmp(path, "/net/dev") == 0 ||
        strcmp(path, "/net/udp") == 0 || strcmp(path, "/net/tcp") == 0 ||
        strcmp(path, "/net/tcp6") == 0 || strcmp(path, "/net/arp") == 0 ||
        strcmp(path, "/interrupts") == 0 ||
        strncmp(path, "/sys/", 5) == 0) {
        out->st_mode    = LX_S_IFREG | 0444;
        out->st_size    = 0;
        out->st_blksize = 4096;
        out->st_nlink   = 1;
        return 0;
    }
    return -2;
}

static int op_fstat(void *backend, void *handle, struct lx_stat *out) {
    (void)backend;
    proc_handle_t *h = handle;
    if (!h) return -9;
    memset(out, 0, sizeof(*out));
    /* kind 1=cmdline (REG), 3=directory (DIR), 4=maps (REG).  Python's
     * open() in text mode rejects directories (errno EISDIR) when fstat
     * reports S_IFDIR · classify kind 4 (synthetic /self/maps) and kind 5
     * (synthetic /self/status) as REG. */
    if (h->kind == 1 || h->kind == 4 || h->kind == 5) {
        out->st_mode = LX_S_IFREG | 0444;
        out->st_size = (h->buf_len > 0) ? (int64_t)h->buf_len : 0;
    } else {
        out->st_mode = LX_S_IFDIR | 0555;
    }
    out->st_nlink   = 1;
    out->st_blksize = 4096;
    return 0;
}

/* Emit one dirent64 into `out` at `*written`; returns 0 (no room → caller stops)
 * or 1 (emitted, *written advanced). */
static int proc_emit_dirent(uint8_t *out, size_t *written, size_t count,
                            int64_t ino, int64_t off, const char *name, uint8_t type) {
    size_t name_len = strlen(name) + 1;
    size_t reclen = (offsetof(struct lx_dirent64, d_name) + name_len + 7) & ~7UL;
    if (*written + reclen > count) return 0;
    struct lx_dirent64 *de = (struct lx_dirent64 *)(out + *written);
    de->d_ino    = ino;
    de->d_off    = off;
    de->d_reclen = (uint16_t)reclen;
    de->d_type   = type;
    memcpy(de->d_name, name, name_len);
    *written += reclen;
    return 1;
}

static int64_t op_getdents(void *backend, void *handle, void *dirp,
                            size_t count, int64_t *cursor) {
    (void)backend; (void)cursor;
    proc_handle_t *h = handle;
    if (!h || h->kind != 3) return -20;
    uint8_t *out = dirp;
    size_t written = 0;

    /* /proc/<pid>/fd · stdin/out/err + this process's sockets (DT_LNK), so
     * `netstat -tlnp` can resolve socket:[inode] → PID/Program. */
    if (h->inode >= PROC_PID_FD_INODE_BASE) {
        int pid = h->pid;
        /* index 0,1,2 = std fds; then each matching g_proc_socks entry. */
        size_t std_n = 3;
        while (h->cursor_dir < std_n) {
            char nm[8]; snprintf(nm, sizeof(nm), "%zu", h->cursor_dir);
            if (!proc_emit_dirent(out, &written, count, 8000 + (int64_t)h->cursor_dir,
                                  (int64_t)(h->cursor_dir + 1), nm, LX_DT_LNK)) return (int64_t)written;
            ++h->cursor_dir;
        }
        size_t idx = std_n;
        for (size_t i = 0; i < PROC_SOCK_N; ++i) {
            if (g_proc_socks[i].pid != pid) continue;
            if (h->cursor_dir == idx) {
                char nm[8]; snprintf(nm, sizeof(nm), "%d", g_proc_socks[i].fd);
                if (!proc_emit_dirent(out, &written, count, 8100 + (int64_t)i,
                                      (int64_t)(idx + 1), nm, LX_DT_LNK)) return (int64_t)written;
                ++h->cursor_dir;
            }
            ++idx;
        }
        return (int64_t)written;
    }

    /* /proc/<pid> · per-process children (synthetic process table). */
    if (h->inode >= 5000) {
        static const struct { const char *n; uint8_t t; } K[] = {
            { "cmdline", LX_DT_REG }, { "comm", LX_DT_REG }, { "stat", LX_DT_REG },
            { "status",  LX_DT_REG }, { "cwd",  LX_DT_LNK }, { "exe",  LX_DT_LNK },
            { "root",    LX_DT_LNK }, { "fd",   LX_DT_DIR },
        };
        /* A live SESSION pid only exposes cmdline/comm/stat/status (its cwd/exe/
         * root/fd ENOENT · op_open/op_stat return -2) — so list only those 4 for a
         * live pid, else `find /` errors on /proc/<pid>/{cwd,exe,root,fd}.  Synth
         * pids expose all 8 (their symlinks + fd dir are stat-able). */
        size_t N = synth_proc_by_pid(backend, h->pid) ? (sizeof(K) / sizeof(K[0])) : 4;
        while (h->cursor_dir < N) {
            if (!proc_emit_dirent(out, &written, count, 7000 + (int64_t)h->cursor_dir,
                                  (int64_t)(h->cursor_dir + 1), K[h->cursor_dir].n,
                                  K[h->cursor_dir].t)) break;
            ++h->cursor_dir;
        }
        return (int64_t)written;
    }

    /* /proc/net, /proc/sys, /proc/sys/kernel · empty dirs (inode 2500) — nothing
     * to enumerate, so `find` recurses in + back out cleanly (no spurious entry). */
    if (h->inode == 2500) return 0;

    /* /proc root · common files + "self" + every synthetic pid (DT_DIR), so
     * `ls /proc` and `ps`/`netstat`'s /proc scan see a believable process list. */
    if (h->inode == 1000) {
        /* procfs-live · one-shot evidence that truth_list_processes reads the
         * live process directory (procd SHM) — the enumeration a future
         * `sotctl process`/`sotctl sessions` renders.  Fires on the first
         * `ls /proc`/`ps` root scan. */
        static int listed_once = 0;
        if (!listed_once && h->cursor_dir == 0) {
            listed_once = 1;
            struct truth_proc_entry pe[32];
            int npe = truth_list_processes(pe, 32);
            printf("[truth] live processes = %d", npe);
            for (int i = 0; i < npe; ++i)
                printf(" · pid=%d ppid=%d t%u comm=%s sess=%u",
                       pe[i].pid, pe[i].ppid, pe[i].tier,
                       pe[i].comm[0] ? pe[i].comm : "?", pe[i].cow_session);
            printf("\n");
            /* libsot proof · ONLY the lightweight session table here — this fires
             * synchronously inside op_getdents on the first `ls /proc`/`ps`, so a
             * heavy multi-print burst would block the guest's syscall and mangle
             * its listing.  The other sotctl views (process/overlay/anomaly/trace/
             * wal) are operator-invoked + unit-proven; not dumped on this hot path. */
            sot_session_print();
        }
        static const struct { const char *n; uint8_t t; } F[] = {
            { "cpuinfo", LX_DT_REG }, { "meminfo", LX_DT_REG }, { "version", LX_DT_REG },
            { "uptime",  LX_DT_REG }, { "loadavg", LX_DT_REG }, { "stat",    LX_DT_REG },
            { "mounts",  LX_DT_REG }, { "cmdline", LX_DT_REG }, { "filesystems", LX_DT_REG },
            { "swaps",   LX_DT_REG }, { "modules", LX_DT_REG }, { "diskstats", LX_DT_REG },
            { "interrupts", LX_DT_REG }, { "partitions", LX_DT_REG },
            { "net",     LX_DT_DIR }, { "sys",     LX_DT_DIR }, { "self",    LX_DT_DIR },
        };
        size_t NF = sizeof(F) / sizeof(F[0]);
        /* procfs-live (Task 5) · after the static files + synth pids, ALSO emit
         * the CALLER's-session live display pids (their real bash + fork
         * children), EXCLUDING the caller's own pid (reachable via /self) and
         * de-duped against the synth pids.  cow_session==0 callers (operator /
         * non-session) get NOTHING extra → the pure synth persona. */
        struct truth_proc_entry live[64];
        int nlive = 0;
        {
            struct lucas_state *cst = proc_caller_st((proc_state_t *)backend);
            if (cst && cst->cow_session != 0) {
                int own = truth_display_pid(cst);
                int raw = truth_list_session_processes(cst->cow_session, live, 64);
                for (int i = 0; i < raw && nlive < 64; ++i) {
                    if (live[i].pid == own) continue;            /* /self covers it */
                    if (synth_proc_by_pid(backend, live[i].pid)) continue;/* dedup vs synth */
                    if (nlive != i) live[nlive] = live[i];       /* compact */
                    ++nlive;
                }
            }
        }
        size_t SYNTH_PROC_N; const synth_proc_t *synth_tab =
            synth_procs_for(backend, &SYNTH_PROC_N);
        size_t total = NF + SYNTH_PROC_N + (size_t)nlive;
        while (h->cursor_dir < total) {
            size_t i = h->cursor_dir;
            int ok;
            if (i < NF) {
                ok = proc_emit_dirent(out, &written, count, 100 + (int64_t)i,
                                      (int64_t)(i + 1), F[i].n, F[i].t);
            } else if (i < NF + SYNTH_PROC_N) {
                char pidbuf[16];
                int pid = synth_tab[i - NF].pid;
                snprintf(pidbuf, sizeof(pidbuf), "%d", pid);
                ok = proc_emit_dirent(out, &written, count, 5000 + pid,
                                      (int64_t)(i + 1), pidbuf, LX_DT_DIR);
            } else {
                char pidbuf[16];
                int pid = live[i - NF - SYNTH_PROC_N].pid;
                snprintf(pidbuf, sizeof(pidbuf), "%d", pid);
                ok = proc_emit_dirent(out, &written, count, 5000 + pid,
                                      (int64_t)(i + 1), pidbuf, LX_DT_DIR);
            }
            if (!ok) break;
            ++h->cursor_dir;
        }
        return (int64_t)written;
    }

    /* /proc/self/fd (inode 2001) · the CALLER's open fds, one DT_LNK each,
     * rendered from truth-core (the same fd table a future `sotctl fds` reads). */
    if (h->inode == 2001) {
        struct lucas_state *fst = proc_caller_st((proc_state_t *)backend);
        int fmax = truth_proc_fd_max();
        while ((int)h->cursor_dir < fmax) {
            int fd = (int)h->cursor_dir;
            if (truth_proc_fd_open(fst, fd)) {
                char nm[8]; snprintf(nm, sizeof(nm), "%d", fd);
                if (!proc_emit_dirent(out, &written, count, 4000 + (int64_t)fd,
                                      (int64_t)(fd + 1), nm, LX_DT_LNK)) break;
            }
            ++h->cursor_dir;
        }
        return (int64_t)written;
    }

    /* /proc/self (inode 2000) · the self-children. */
    while (h->cursor_dir < PROC_SELF_CHILDREN_N) {
        if (!proc_emit_dirent(out, &written, count, 3000 + (int64_t)h->cursor_dir,
                              (int64_t)(h->cursor_dir + 1),
                              proc_self_children[h->cursor_dir].name,
                              proc_self_children[h->cursor_dir].type)) break;
        ++h->cursor_dir;
    }
    return (int64_t)written;
}

static int op_readlink(void *backend, const char *path, char *buf, size_t size) {
    /* "/proc/self" ES UN ENLACE · apunta al directorio del proceso que
     * pregunta.  Sin esto, lstat("/proc/self") contestaba "directorio" igual
     * que stat, o sea que AT_SYMLINK_NOFOLLOW no cambiaba nada — y esa bandera
     * existe precisamente para distinguir el enlace del destino.
     * (gVisor: StatTest.FstatatSymlink.) */
    if (strcmp(path, "/self") == 0 || strcmp(path, "/self/") == 0) {
        struct lucas_state *cst = proc_caller_st((proc_state_t *)backend);
        int n = snprintf(buf, size, "/proc/%u",
                         cst ? (unsigned)truth_display_pid(cst) : 1u);
        return (n > 0 && (size_t)n < size) ? n : -22;
    }
    char rb[160]; path = proc_route_own_pid(backend, path, rb, sizeof(rb));
    /* Synthetic process · /proc/<pid>/{exe,cwd,root}.  Kernel threads (empty
     * cmdline) have no exe → ENOENT, exactly like real Linux. */
    {
        int pid; const char *rest;
        if (proc_parse_pid(path, &pid, &rest) && rest[0]) {
            const synth_proc_t *sp = synth_proc_by_pid(backend, pid);
            if (!sp) return -2;
            const char *tgt = NULL;
            char sockbuf[32];
            if (strncmp(rest, "/fd/", 4) == 0) {
                int fd = 0; for (const char *c = rest + 4; *c >= '0' && *c <= '9'; ++c) fd = fd * 10 + (*c - '0');
                for (size_t i = 0; i < PROC_SOCK_N; ++i)
                    if (g_proc_socks[i].pid == pid && g_proc_socks[i].fd == fd) {
                        snprintf(sockbuf, sizeof(sockbuf), "socket:[%ld]", g_proc_socks[i].inode);
                        tgt = sockbuf; break;
                    }
                if (!tgt) tgt = "/dev/null";   /* std fds 0/1/2 */
            } else if (strcmp(rest, "/exe") == 0) {
                if (!sp->cmdline[0]) return -2;   /* kthread · no exe */
                static char exe[128];
                size_t n = 0;
                for (const char *c = sp->cmdline; *c && *c != ' ' && n < sizeof(exe) - 1; ++c)
                    exe[n++] = *c;
                exe[n] = '\0';
                tgt = (exe[0] == '/') ? exe : "/bin/busybox";
            } else if (strcmp(rest, "/cwd") == 0) {
                tgt = (sp->uid == 70) ? "/var/lib/postgresql/16/data" : "/";
            } else if (strcmp(rest, "/root") == 0) {
                tgt = "/";
            } else {
                return -22;   /* not a symlink */
            }
            size_t tl = strlen(tgt);
            if (tl > size) tl = size;
            memcpy(buf, tgt, tl);
            return (int)tl;
        }
    }
    /* procfs-live · /proc/self/fd/<n> → the CALLER's real fd target (truth-core). */
    if (strncmp(path, "/self/fd/", 9) == 0) {
        int fd = 0; for (const char *c = path + 9; *c >= '0' && *c <= '9'; ++c) fd = fd * 10 + (*c - '0');
        char tgt[LUCAS_PATH_MAX];
        int tn = truth_proc_fd_target(proc_caller_st((proc_state_t *)backend), fd, tgt, sizeof(tgt));
        if (tn < 0) return -2;   /* -ENOENT · fd not open */
        size_t tl = (size_t)tn; if (tl > size) tl = size;
        memcpy(buf, tgt, tl);
        return (int)tl;
    }
    /* /proc/self/root → "/" (sin chroot) · faltaba: `ls -la /proc/self/root` decia "No such file" (pentest) */
    if (strcmp(path, "/self/root") == 0) {
        if (size < 1) return -22;
        buf[0] = '/';
        return 1;
    }
    /* procfs-live · /proc/self/cwd → the CALLER's real cwd (truth-core). */
    if (strcmp(path, "/self/cwd") == 0) {
        const char *cwd = truth_proc_cwd(proc_caller_st((proc_state_t *)backend));
        size_t tl = strlen(cwd); if (tl > size) tl = size;
        memcpy(buf, cwd, tl);
        return (int)tl;
    }
    if (strcmp(path, "/self/exe") != 0) return -22;
    /* procfs-live · /proc/self/exe renders from truth-core, keyed on the REAL
     * caller (the central dispatch bracket provides it) — COHERENT with
     * /proc/self/maps, which now also shows the real binary.  The old code hid
     * the real exe behind /bin/busybox for untrusted callers, but the Alpine
     * persona runs real distinct binaries (musl bash, the apk-installed nano),
     * so a /bin/busybox-for-everything /proc/self/exe contradicted maps (an
     * analyst diffs the two).  truth_proc_exe still maps non-absolute applet
     * argv[0] → /bin/busybox (what a real Alpine reports for ls/cat). */
    const char *target = truth_proc_exe(proc_caller_st((proc_state_t *)backend));
    size_t tlen = strlen(target);
    if (tlen > size) tlen = size;
    memcpy(buf, target, tlen);
    return (int)tlen;
}

static int64_t op_write_stub(void *backend, void *handle, const void *buf,
                              size_t count, int64_t cursor) {
    (void)backend; (void)handle; (void)buf; (void)count; (void)cursor;
    return -22;
}

const vfs_ops_t vfs_proc_ops = {
    .open     = op_open,
    .close    = op_close,
    .read     = op_read,
    .write    = op_write_stub,
    .stat     = op_stat,
    .fstat    = op_fstat,
    .getdents = op_getdents,
    .readlink = op_readlink,
};

void *vfs_proc_state(struct lucas_state *st) {
    proc_state_singleton.st = st;
    return &proc_state_singleton;
}
