/*
 * sotOs · libsot · sot_session — the operator's session view over truth-core.
 *
 * Reads truth_list_processes (the same procd-backed enumeration the procfs
 * renderer uses) and GROUPS the live sotboxes by their owning cow_session, so
 * the operator sees the real attacker sessions — NOT the persona-curated /proc.
 * No second source of truth: this is truth-core, rendered for the operator.
 *
 * NOTE (architecture): for this first cut libsot runs IN-ORCH (the operator
 * console is orch-side, and truth-core is reachable here directly).  When sotctl
 * becomes a standalone NATIVE binary (sotcrt/sotabi), this same API is reached
 * over a libsot IPC to orch — the accessors below do not change.
 */
#include <libsot/sot_session.h>
#include <persona/sentinel.h>  /* verdad · mostrado · observado */
#include "lucas/testimony.h"
#include <persona/persona.h>   /* los hechos declarativos */
#include <lucas/truth.h>
#include <lucas/persona_session.h>   /* M3 · per-session persona name (sot_session_list) */
#include <lucas/sotfs_session.h>   /* overlay byte accounting + session_owner */
#include <sotfs/graph.h>           /* the sotfs graph · inode→path reverse for overlay diff */
#include <sotfs/wal.h>             /* WAL status (sotctl wal) */
#include <sotfs/layout.h>          /* SOTFS_WAL_OFFSET · WAL bytes-logged */
#include <sottrace/trace.h>        /* the sottrace ring · sotctl trace */
#include <orch/proto.h>            /* the anomaly ring entry + ANOMALY_EV_* kinds */
#include <sotabi/proto.h>          /* SOTABI_OP_* (the render-stream op codes) */
#include <string.h>
#include <stdio.h>
#include <stdarg.h>

/*
 * The dual output sink.  Every sot_*_print below emits through sot_emit (the
 * `printf` macro just below redirects them).  Normally sot_emit goes straight to
 * the operator serial (vprintf).  But when a render buffer is armed (sot_render,
 * for the native sotctl's sotabi render-stream), the SAME formatters append into
 * that buffer instead — ONE formatter, two sinks (no second source of truth).
 */
static char *g_sink;       /* armed buffer · NULL = emit to serial */
static int   g_sink_pos;
static int   g_sink_cap;

static void sot_emit(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    if (g_sink) {
        if (g_sink_pos < g_sink_cap) {
            int w = vsnprintf(g_sink + g_sink_pos, (size_t)(g_sink_cap - g_sink_pos),
                              fmt, ap);
            if (w > 0) g_sink_pos += w;
            if (g_sink_pos > g_sink_cap) g_sink_pos = g_sink_cap;  /* truncated */
        }
    } else {
        vprintf(fmt, ap);
    }
    va_end(ap);
}

/* Redirect every printf in the formatters below to the dual sink.  Defined AFTER
 * sot_emit (which uses vprintf, the real libc), so no recursion. */
#define printf sot_emit

int sot_session_list(struct sot_session *out, int max)
{
    if (!out || max <= 0) return 0;

    static struct truth_proc_entry procs[128];
    int n = truth_list_processes(procs, (int)(sizeof(procs) / sizeof(procs[0])));

    int n_sessions = 0;
    for (int i = 0; i < n; ++i) {
        unsigned sess = procs[i].cow_session;
        if (sess == 0) continue;             /* not an interactive session */

        /* find or create the session bucket */
        struct sot_session *s = 0;
        for (int j = 0; j < n_sessions; ++j)
            if (out[j].session_id == sess) { s = &out[j]; break; }
        if (!s) {
            if (n_sessions >= max) continue;
            s = &out[n_sessions++];
            memset(s, 0, sizeof(*s));
            s->session_id = sess;
            /* M3 · la persona es un hecho POR SESION: se lee de su contexto,
             * que es la unica fuente.
             *
             * EL RESPALDO NO PUEDE SER EL NOMBRE DE OTRA DISTRO.  Decia
             * "alpine-edge" literal «para que la vista del operador nunca
             * muestre una celda vacia» — y asi una sesion Fedora ya reapeada
             * se le reportaba al operador como Alpine.  Medido: con la sesion
             * viva `sotctl sessions` dice `fedora-42`; en cuanto termina y se
             * libera el contexto, la MISMA fila pasa a decir `alpine-edge`.
             *
             * Llenar una celda vacia con el nombre de otra persona es peor que
             * dejarla vacia: el operador no tiene forma de saber que esta
             * leyendo un relleno.  Ahora dice que no sabe. */
            {
                lucas_persona_t pc;
                if (lucas_persona_session_get(sess, &pc) && pc.name[0])
                    strncpy(s->persona, pc.name, sizeof(s->persona) - 1);
                else
                    strncpy(s->persona, "(reaped)", sizeof(s->persona) - 1);
            }
            s->overlay_bytes = lucas_sotfs_session_bytes(sess);  /* contained writes */
        }

        if (procs[i].tier > s->tier) s->tier = procs[i].tier;
        if (s->n_pids < SOT_SESSION_MAX_PIDS)
            s->pids[s->n_pids++] = procs[i].pid;

        /* the session's root shell = the proc whose parent is NOT in this session
         * (its ppid belongs to the persona's sshd, not another session proc). */
        int parent_in_session = 0;
        for (int k = 0; k < n; ++k)
            if (procs[k].cow_session == sess && procs[k].pid == procs[i].ppid) {
                parent_in_session = 1; break;
            }
        if (!parent_in_session && s->shell[0] == '\0')
            strncpy(s->shell, procs[i].comm, sizeof(s->shell) - 1);
    }
    return n_sessions;
}

void sot_session_print(void)
{
    static struct sot_session ss[SOT_SESSION_MAX];
    int n = sot_session_list(ss, SOT_SESSION_MAX);

    printf("[sotctl] SESSION  PERSONA       TIER  SHELL     OVERLAY   PIDS\n");
    if (n == 0) {
        printf("[sotctl]   (no active attacker sessions)\n");
        return;
    }
    for (int i = 0; i < n; ++i) {
        const struct sot_session *s = &ss[i];
        printf("[sotctl]   %-5u  %-12s  %u     %-8s  %6u B  ",
               s->session_id, s->persona, s->tier,
               s->shell[0] ? s->shell : "?", s->overlay_bytes);
        for (int p = 0; p < s->n_pids; ++p)
            printf("%s%d", p ? "," : "", s->pids[p]);
        printf("\n");
    }
}

/* sotctl process · the TRUE live process list (every sotbox · system + attacker),
 * the operator's `ps` over truth-core — distinct from the persona-curated /proc. */
void sot_proc_print(void)
{
    static struct truth_proc_entry procs[128];
    int n = truth_list_processes(procs, (int)(sizeof(procs)/sizeof(procs[0])));
    printf("[sotctl]   PID    PPID   TIER  SESS  COMM\n");
    for (int i = 0; i < n; ++i) {
        const struct truth_proc_entry *p = &procs[i];
        printf("[sotctl]   %-6d %-6d t%-3u  %-4u  %s\n",
               p->pid, p->ppid, p->tier, p->cow_session,
               p->comm[0] ? p->comm : "?");
    }
    printf("[sotctl]   (%d live sotboxes · the TRUTH, not the persona ps)\n", n);
}

/* Reverse-resolve an inode to its path by walking parent edges up to the subtree
 * root (the per-session upper hangs off the mount roots /tmp,/var,/usr,/etc). */
static void sot_inode_path(const struct sotfs_graph *g, int inode_id,
                           char *buf, size_t cap)
{
    char segs[24][SOTFS_MAX_NAME];
    int ns = 0, cur = inode_id, guard = 0;
    while (cur > 0 && cur != g->root_id && ns < 24 && guard++ < 256) {
        int found = -1;
        for (int e = 0; e < SOTFS_MAX_EDGES; ++e)
            if (g->edges[e].child_id == cur && g->edges[e].name[0]) { found = e; break; }
        if (found < 0) break;
        strncpy(segs[ns], g->edges[found].name, SOTFS_MAX_NAME - 1);
        segs[ns][SOTFS_MAX_NAME - 1] = '\0';
        ++ns;
        cur = g->edges[found].parent_id;
    }
    if (ns == 0) { strncpy(buf, "/?", cap - 1); buf[cap - 1] = '\0'; return; }
    size_t pos = 0; buf[0] = '\0';
    for (int i = ns - 1; i >= 0; --i) {
        int w = snprintf(buf + pos, cap - pos, "/%s", segs[i]);
        if (w < 0 || (size_t)w >= cap - pos) break;
        pos += (size_t)w;
    }
}

/* sotctl overlay [--session N] · the per-session contained-write accounting AND
 * the actual FILES the attacker wrote into its session upper (path + size) —
 * resolved from truth-core's sotfs graph (session_owner + the parent edges).
 * The base filesystem is untouched; reaped on disconnect. */
void sot_overlay_print(uint32_t session)
{
    static struct sot_session ss[SOT_SESSION_MAX];
    int n = sot_session_list(ss, SOT_SESSION_MAX);
    extern struct sotfs_graph *backends_sotfs_get_graph(void);
    const struct sotfs_graph *g = backends_sotfs_get_graph();

    printf("[sotctl] OVERLAY (contained writes · base filesystem intact)\n");
    int shown = 0;
    for (int i = 0; i < n; ++i) {
        if (session != 0 && ss[i].session_id != session) continue;
        printf("[sotctl]   session %-4u persona=%-12s overlay=%u bytes (reaped on disconnect)\n",
               ss[i].session_id, ss[i].persona, ss[i].overlay_bytes);
        shown++;
        if (!g) continue;
        /* enumerate the session-owned inodes (the diff) and resolve each path. */
        int files = 0;
        for (int id = 1; id <= SOTFS_MAX_INODES; ++id) {
            if (g->inodes[id - 1].id == 0) continue;
            if (lucas_sotfs_session_owner(id) != ss[i].session_id) continue;
            char path[256];
            sot_inode_path(g, id, path, sizeof(path));
            printf("[sotctl]       %-48s %7u B  %s\n", path, g->inodes[id - 1].size,
                   g->inodes[id - 1].kind == SOTFS_KIND_DIR ? "dir" : "file");
            ++files;
        }
        printf("[sotctl]     (%d session-owned inode(s) · the attacker's contained writes)\n", files);
    }
    if (!shown)
        printf("[sotctl]   (no contained writes%s)\n", session ? " for that session" : "");
}

/* ANOMALY_EV_* → short name (no string table exists upstream). */
static const char *sot_anomaly_kind_name(uint16_t kind)
{
    switch (kind) {
    case ANOMALY_EV_WRITE:            return "WRITE";
    case ANOMALY_EV_OPERATOR_PROMOTE: return "OPERATOR_PROMOTE";
    case ANOMALY_EV_PLEDGE_VIOLATION: return "PLEDGE_VIOLATION";
    case ANOMALY_EV_NET_PRECOMMIT:    return "NET_PRECOMMIT";
    case ANOMALY_EV_CURVATURE:        return "CURVATURE";
    case ANOMALY_EV_DNS_HIT:          return "DNS_HIT";
    case ANOMALY_EV_TCP_OPEN:         return "TCP_OPEN";
    case ANOMALY_EV_MSYSCALL:         return "MSYSCALL";
    case ANOMALY_EV_CRED_ACCESS:      return "CRED_ACCESS";
    case ANOMALY_EV_UNLINK:           return "UNLINK";
    case ANOMALY_EV_EXEC:             return "EXEC";
    case ANOMALY_EV_CONTAINED_WRITE:  return "WRITE_CONTAINED";
    case ANOMALY_EV_LATERAL_PIVOT:    return "LATERAL_PIVOT";
    case ANOMALY_EV_PROCD_PROC_BORN:        return "PROC_BORN";
    case ANOMALY_EV_PROCD_PROC_EXITED:      return "PROC_EXITED";
    case ANOMALY_EV_PROCD_TIER_CHANGED:     return "TIER_CHANGED";
    case ANOMALY_EV_PROCD_FUNCTOR_REBOUND:  return "FUNCTOR_REBOUND";
    case ANOMALY_EV_PROCD_SYNTH_FORK:       return "SYNTH_FORK";
    case ANOMALY_EV_PROCD_DENIED_TIER3:     return "DENIED_TIER3";
    case ANOMALY_EV_PROCD_OTHER:            return "PROCD_OTHER";
    default:                          return "OTHER";
    }
}

/* sotctl anomaly · tail the anomaly ring (the operator's security-event log —
 * tier promotions, contained writes, cred access, TCP opens, package installs).
 * Reads the SAME ring the operator dashboard reads; never /proc. */
void sot_anomaly_print(void)
{
    extern int orch_anomaly_log_snapshot(orch_anomaly_log_entry_t *out, int max);
    static orch_anomaly_log_entry_t ev[ORCH_ANOMALY_LOG_MAX];
    int n = orch_anomaly_log_snapshot(ev, ORCH_ANOMALY_LOG_MAX);
    printf("[sotctl] ANOMALY (security events · oldest→newest)\n");
    if (n == 0) { printf("[sotctl]   (no anomaly events yet)\n"); return; }
    for (int i = 0; i < n; ++i) {
        if (ev[i].path_len != 0) {
            char tail[17];
            uint64_t a[2] = { ev[i].arg0, ev[i].arg1 };
            memcpy(tail, a, 16);
            tail[16] = '\0';
            printf("[sotctl]   seq=%-4u pid=%-6u %-16s path=%s%s\n",
                   ev[i].seq,
                   ev[i].display_pid ? ev[i].display_pid : ev[i].pid,
                   sot_anomaly_kind_name(ev[i].kind),
                   ev[i].path_len > 16 ? "..." : "", tail);
            continue;
        }
        printf("[sotctl]   seq=%-4u pid=%-6u %-16s arg0=0x%llx arg1=0x%llx\n",
               ev[i].seq,
               ev[i].display_pid ? ev[i].display_pid : ev[i].pid,
               sot_anomaly_kind_name(ev[i].kind),
               (unsigned long long)ev[i].arg0,
               (unsigned long long)ev[i].arg1);
    }
}

/* sotctl trace · tail the sottrace ring — the per-syscall/per-event audit stream
 * (FS open/read/write, net connect, DNS, tier transitions, canary reads) the
 * operator's `watch` dashboard reads.  Newest-first. */
void sot_trace_print(void)
{
    static sotguard_event_t ev[32];
    uint32_t total = 0;
    uint32_t n = sottrace_peek_recent(ev, 32, &total);
    printf("[sotctl] TRACE (audit stream · newest-first · %u of %u events)\n", n, total);
    if (n == 0) { printf("[sotctl]   (no trace events yet)\n"); return; }
    for (uint32_t i = 0; i < n; ++i) {
        char line[160];
        sottrace_format_line(line, sizeof(line), &ev[i]);
        /* sottrace_format_line already prefixes "[sottrace] …"; re-tag for sotctl. */
        const char *p = line;
        if (strncmp(p, "[sottrace] ", 11) == 0) p += 11;
        printf("[sotctl]   %s\n", p);
    }
}

/* sotctl wal · the deception-replay log status — how much of the attacker's
 * timeline (creates/renames/synth-net/anomaly) is durably recorded for replay. */
void sot_wal_print(void)
{
    uint64_t cursor = sotfs_wal_cursor();
    uint64_t seq    = sotfs_wal_seq();
    uint64_t logged = (cursor > SOTFS_WAL_OFFSET) ? (cursor - SOTFS_WAL_OFFSET) : 0;
    printf("[sotctl] WAL (deception-replay log · sotfs_blkdev-backed)\n");
    printf("[sotctl]   records=%llu  logged=%llu bytes  region=[%u MiB,+%u MiB)\n",
           (unsigned long long)(seq > 0 ? seq - 1 : 0),
           (unsigned long long)logged,
           (unsigned)(SOTFS_WAL_OFFSET / (1024 * 1024)),
           (unsigned)(SOTFS_WAL_REGION_BYTES / (1024 * 1024)));
    printf("[sotctl]   (per-record tail needs the on-disk WAL parser · follow-up)\n");
}

/* sotctl replay-export · the deception-replay timeline · the PER-RECORD WAL
 * reader (sot_wal_print shows only status).  sotfs_wal_export formats the on-disk
 * records into a local buffer; we re-emit via the sink so it streams to the
 * native sotctl. */
void sot_replay_print(void)
{
    extern int sotfs_wal_export(char *, int, int);
    static char wbuf[6144];
    int n = sotfs_wal_export(wbuf, (int)sizeof(wbuf), 80);
    if (n > 0) printf("%s", wbuf);
    else       printf("[sotctl] REPLAY · (no records)\n");
}

/* sotctl canary list · the honeytoken tripwires that are ARMED (any READ is an
 * IOC) + the LIVE read-hits (which sessions chased the bait · the security
 * signal).  The per-event stream is `sotctl trace` (SG_EV_CANARY_READ); this is
 * the inventory + the per-session hit summary. */
void sot_canary_print(void)
{
    printf("[sotctl] CANARY tripwires armed (any READ of these is an IOC)\n");
    static const char *const inv[] = {
        "/etc/shadow                · password hashes (honey · $6$honey<name>$)",
        "/root/.bash_history        · root command trail (DB creds · S3 · API bearer)",
        "/home/*/.ssh/id_rsa        · SSH private keys (USE = a lateral-move tripwire)",
        "/home/*/.pgpass            · prod DB credentials",
        "/home/*/.bash_history      · per-user command trail",
        "/var/log/auth.log          · fabricated SSH/sudo auth trail",
        "/etc/crontab               · nightly pg_dump -> S3 backup honeytoken",
        "/etc/ssh/sshd_config       · auth-posture recon bait",
        NULL };
    for (int i = 0; inv[i]; ++i) printf("[sotctl]   %s\n", inv[i]);

    struct sot_canary_hit hits[16];
    int n = orch_canary_hits(hits, (int)(sizeof(hits) / sizeof(hits[0])));
    printf("[sotctl] CANARY hits (live · who chased the bait)\n");
    if (n == 0) {
        printf("[sotctl]   (no canary reads yet · no IOC)\n");
    } else {
        int total = 0;
        for (int i = 0; i < n; ++i) {
            printf("[sotctl]   session %-4u pid %-6u · %d canary read(s)  ** IOC **\n",
                   hits[i].session, hits[i].pid, hits[i].reads);
            total += hits[i].reads;
        }
        printf("[sotctl]   (%d session(s) · %d canary read(s) total · see `sotctl trace` "
               "for the per-file SG_EV_CANARY_READ events)\n", n, total);
    }
}


/* ── EL VOLCADO DEL CENTINELA ─────────────────────────────────────────────
 *
 * Tres columnas, y las tres importan por separado: lo que la maquina de abajo
 * sabe, lo que se le mostro a quien pregunto, y por donde pregunto.
 *
 * Las que DIFIEREN se marcan.  Ver solo la ultima columna seria un registro de
 * actividad; ver las tres es lo que permite contestar en que se esta
 * mintiendo — y por lo tanto con que otra cosa tiene que ser coherente. */
/* ── UNA COLUMNA SE MIDE EN LETRAS, NO EN BYTES ───────────────────────────
 *
 * `%-22s` rellena contando bytes, y «señuelo» ocupa ocho letras en nueve
 * bytes: cada acento corria una columna y el volcado salia torcido justo en
 * las filas que mas importan.  Se cuentan los bytes que ARRANCAN una letra
 * (los de continuacion UTF-8 son 10xxxxxx) y se rellena con esa cuenta. */
static void col(const char *s, int ancho)
{
    /* El relleno se ARMA y se imprime de una sola vez.  Primero fue un
     * `putchar(' ')` por espacio y el volcado salio sin ninguna separacion
     * («sotOsdebian-app-01/proc/version»): en esta caja el putchar suelto no
     * llega al serial.  Una sola llamada tambien es una sola salida al UART,
     * que aqui cuesta ~65 µs por caracter. */
    char buf[96];
    int letras = 0, n = 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
        if ((*p & 0xC0) != 0x80) ++letras;
        if (n < (int)sizeof(buf) - 2) buf[n++] = (char)*p;
    }
    while (letras < ancho && n < (int)sizeof(buf) - 2) { buf[n++] = ' '; ++letras; }
    buf[n++] = ' ';
    buf[n]   = '\0';
    printf("%s", buf);
}

void sot_sentinel_print(uint32_t arg)
{
    if (arg == SOTABI_SENTINEL_RESET) {
        sentinel_reset();
        testimony_zero_counters();
        printf("[sentinel] contadores en cero\n");
        return;
    }
    int n = sentinel_count();
    uint32_t tot = sentinel_total(), totd = sentinel_total_divergences();
    printf("[sentinel] vistos=%u · divergencias=%u · en el anillo=%d\n",
           tot, totd, n);
    /* ── LO QUE EL ANILLO SE COMIO SE DICE, NO SE CALLA ───────────────────
     *
     * Antes este renglon decia «N evento(s)» con N = los que sobreviven, y
     * mientras solo se anotaban dos cosas eso era lo mismo que «cuantos
     * hubo».  Desde que queda anotada cada consulta de /proc ya no lo es: una
     * sesion activa desborda las 64 entradas y el mismo numero significa otra
     * cosa.  Un volcado que no avisa de eso invita a concluir que no paso
     * nada mas — que es peor que no volcar. */
    if (tot > (uint32_t)n)
        printf("[sentinel] the ring dropped the %u oldest (capacity %d)\n",
               tot - (uint32_t)n, SENTINEL_MAX_EV);
    /* ── COBERTURA POR DOMINIO · NO SE CUENTA SOBRE EL ANILLO ─────────────
     *
     * Contar renglones del volcado para saber que se cubrio mide la capacidad
     * del anillo: con 64 entradas llenas, las cuentas por dominio suman
     * siempre 64.  Una medicion asi informaba «archivos 47 · tiempo 1» sobre
     * una sesion donde el tiempo se consulto tres veces.  Esto sale de
     * contadores que no se pierden. */
    for (int d = 0; d < sentinel_domain_count(); ++d)
        printf("[sentinel] dominio %-12s %u\n",
               sentinel_domain_name(d), sentinel_domain_events(d));
    /* Lo que el anillo no puede contestar: si lo dicho hasta aca se sostiene. */
    {
        testimony_stats_t ts;
        testimony_stats(&ts);
        printf("[testimony] objetos=%u (opacos=%u) · grupos perdidos=%u · respuestas=%u "
               "coinciden=%u sin decidir=%u CONTRADICEN=%u\n",
               ts.objects, ts.opaque, ts.lost, ts.answers,
               ts.agreed, ts.undecided, ts.contradicted);
    }
    printf("[sentinel] %-4s %-6s %-22s %-22s %-30s %s\n",
           "#", "pid", "ground_truth", "presented", "observation", "dominio");
    for (int i = 0; i < n; ++i) {
        const SentinelEvent *e = sentinel_at(i);
        const char *marca = "";
        { const char *a = e->ground_truth, *b = e->presented;
          while (*a && *a == *b) { ++a; ++b; }
          if (*a || *b) marca = "  <-- DIFIERE"; }
        printf("[sentinel] %-4d %-6d ", i, e->pid);
        col(e->ground_truth, 22); col(e->presented, 22); col(e->observation, 30);
        printf("%s%s\n", e->domain,
               e->kind == SENTINEL_DECOY_TOUCHED ? "  [decoy_touched]" : marca);
    }
}

/* LA UNICA definicion de «fijar la persona».  Mueve el PIN (la identidad de las sesiones NUEVAS) Y los HECHOS (lo que `uname`/`hostname` contestan AHORA):
 * cambiar la proyeccion sin cambiar los hechos deja las dos mitades describiendo maquinas distintas, que es lo primero que un reconocimiento cruzado encuentra.
 * La usan `sotctl persona set` y el motor de transacciones de configuracion (src/orch/mgmt_cfg.c): ninguna de las dos duplica esto, y ninguna imprime desde aca.
 *   idx >= 0 : indice del catalogo · idx < 0 : round-robin (solo el pin; los hechos no cambian)
 * 0 = ok · 1 = el pin quedo puesto pero NO hay hechos declarativos para esa persona · <0 = indice fuera del catalogo (no se cambio nada). */
int sot_persona_apply(int idx)
{
    extern void orch_persona_pin_set(int);
    if (idx < 0) { orch_persona_pin_set(-1); return 0; }
    if (idx >= lucas_persona_count()) return -1;
    orch_persona_pin_set(idx);
    lucas_persona_t pn;
    lucas_persona_for_profile((uint8_t)idx, &pn);
    if (persona_select(pn.host) != 0 && persona_select(pn.os_id) != 0) return 1;
    return 0;
}

/* sotctl persona list/set · la politica de persona para las sesiones NUEVAS +
 * las personas del catalogo + las asignaciones vivas.  `arg` es el INDICE de la
 * distro a fijar, o SOTABI_PERSONA_AUTO / SOTABI_PERSONA_LIST. */
void sot_persona_print(uint32_t arg)
{
    extern void orch_persona_pin_set(int);
    extern int  orch_persona_pin_get(void);
    extern int orch_persona_pin_default(void);
    if (arg == SOTABI_PERSONA_DEFAULT)   orch_persona_pin_set(orch_persona_pin_default());
    else if (arg == SOTABI_PERSONA_AUTO) orch_persona_pin_set(-1);
    else if (arg != SOTABI_PERSONA_LIST) {
        /* Un indice fuera del catalogo se RECHAZA en voz alta · el clamp de
         * orch_persona_pin_set lo llevaria a round-robin, y un operador que
         * pidio una distro y obtuvo «todas por turnos» sin aviso es peor que
         * un error. */
        if ((int)arg >= lucas_persona_count()) {
            printf("[sotctl] persona set: no distro with index %u "
                   "(the catalog has %d) · nothing changed\n",
                   arg, lucas_persona_count());
            arg = SOTABI_PERSONA_LIST;
        } else {
            /* ── Y LOS HECHOS, CON LA MISMA ORDEN ─────────────────────────
             * (sot_persona_apply mueve el pin y los hechos: una sola orden
             * mueve las dos mitades, o no mueve ninguna.) */
            const int rc = sot_persona_apply((int)arg);
            lucas_persona_t pn;
            lucas_persona_for_profile((uint8_t)arg, &pn);
            if (rc != 0)
                printf("[sotctl] persona set: the projection changed to %s but "
                       "there are NO declarative facts for it · the box keeps "
                       "describing %s\n", pn.os_id,
                       persona_active() ? persona_active()->hostname : "nothing");
            else
                printf("[sotctl] persona set: facts installed on %s\n",
                       persona_active()->hostname);
        }
    }

    /* `persona default` RESTAURA TAMBIEN LOS HECHOS, NO SOLO EL PIN.
     *
     * El pin decide la identidad de las sesiones NUEVAS; `persona_select`
     * (g_active en el catalogo) decide lo que `uname`/`hostname` contestan
     * AHORA.  `persona default` solo movia el pin, asi que despues de un
     * `persona fedora` → `persona default`, el pin volvia a Alpine pero el
     * catalogo seguia describiendo Fedora — `hostname` decia `rhel-web-01`
     * en una sesion Alpine, que es justo la contradiccion que este camino
     * existe para no dejar pasar.  Una sola orden mueve las dos mitades, o no
     * mueve ninguna. */
    if (arg == SOTABI_PERSONA_DEFAULT) {
        lucas_persona_t pn;
        lucas_persona_for_profile((uint8_t)orch_persona_pin_default(), &pn);
        if (persona_select(pn.host) != 0 && persona_select(pn.os_id) != 0)
            printf("[sotctl] persona default: there are NO declarative facts for "
                   "the deployment persona (%s)\n", pn.os_id);
        else
            printf("[sotctl] persona default: facts installed on %s\n",
                   persona_active()->hostname);
    }

    /* ── SE RECORRE EL CATALOGO · no se enumeran las distros a mano ──────
     *
     * Esto tenia a Alpine y Debian escritas una por una, y ademas REESCRIBIA
     * «musl / apk / busybox» y «glibc / apt / GNU coreutils» — que ahora son
     * campos de la persona.  Era el TERCER sitio con la misma historia, y el
     * mas facil de olvidar: agregar una distro y que `sotctl persona list`
     * siga mostrando dos no rompe ningun test, solo deja al operador viendo
     * menos maquinas de las que hay.
     *
     * Recorriendo el catalogo, agregar una distro es una fila y esto la
     * muestra sin tocarse. */
    printf("[sotctl] PERSONA definitions (the seeded stories · one per session):\n");
    for (int i = 0; i < lucas_persona_count(); ++i) {
        const lucas_persona_t *p = lucas_persona_at(i);
        if (!p) continue;
        printf("[sotctl]   %-8s · %-14s host=%-14s %s / %s · kernel %s\n",
               p->os_id, p->name, p->host, p->libc, p->pkg, p->kernel_release);
    }
    int pin = orch_persona_pin_get();
    if (pin < 0) {
        printf("[sotctl] PERSONA selection for NEW sessions: round-robin "
               "(alternating · per-session seam DEMO)\n");
    } else {
        /* El nombre sale del catalogo · un `pin == 0 ? "alpine" : "debian"`
         * vuelve a fijar la lista aqui adentro. */
        lucas_persona_t pp;
        lucas_persona_for_profile((uint8_t)pin, &pp);
        printf("[sotctl] PERSONA selection for NEW sessions: PINNED %s\n", pp.os_id);
    }
    /* live per-session assignments (truth-core · grouped by cow_session) */
    static struct sot_session ss[SOT_SESSION_MAX];
    int n = sot_session_list(ss, SOT_SESSION_MAX);
    printf("[sotctl] PERSONA live assignments:\n");
    if (n == 0) printf("[sotctl]   (no active attacker sessions)\n");
    for (int i = 0; i < n; ++i)
        printf("[sotctl]   session %-4u · %s\n", ss[i].session_id, ss[i].persona);
}

void sot_help_print(void)
{
    printf("[sotctl] sotOs native control · reads the truth plane (not /proc)\n"
           "[sotctl]   sotctl sessions            · live attacker sessions\n"
           "[sotctl]   sotctl process             · the TRUE live process list\n"
           "[sotctl]   sotctl overlay [--session N]· contained writes per session\n"
           "[sotctl]   sotctl anomaly             · the security-event ring\n"
           "[sotctl]   sotctl trace               · the sottrace audit stream\n"
           "[sotctl]   sotctl wal                 · the deception-replay log status\n"
           "[sotctl]   sotctl reap <session>      · CONTROL · free a session's overlay\n"
           "[sotctl]   sotctl policy net <on|off> · CONTROL · attacker egress policy\n"
           "[sotctl]   sotctl promote <pid>       · CONTROL · escalate a box's tier\n"
           "[sotctl]   sotctl quarantine <pid>    · CONTROL · max-contain a box\n"
           "[sotctl]   sotctl replay-export       · export the WAL deception timeline\n"
           "[sotctl]   sotctl canary list         · tripwire inventory + live read-hits\n"
           "[sotctl]   sotctl persona list        · personas + selection policy + assignments\n"
           "[sotctl]   sotctl persona set <nombre|auto|default> · CONTROL · pin the persona\n"
           "[sotctl]   sotctl help                · this\n");
    /* LAS PERSONAS SE LISTAN DEL CATALOGO · la ayuda las tenia escritas a mano
     * («alpine|debian|fedora») y quedo vieja al entrar openSUSE.  Una ayuda que
     * enumera lo que hay es un sitio mas que se olvida. */
    printf("[sotctl]   personas: ");
    for (int i = 0; i < lucas_persona_count(); ++i) {
        const lucas_persona_t *q = lucas_persona_at(i);
        if (q) printf("%s%s", i ? ", " : "", q->os_id);
    }
    printf(", auto, default\n");
}

/* sotctl reap <session> · the FIRST native CONTROL op (the plane MUTATES the
 * deception host, not just views it).  Frees a live attacker session's contained
 * overlay — its sotfs upper + COW-lite edits + per-session symlinks — so the
 * operator can wipe an attacker's contained writes ON DEMAND (normally this
 * happens at SSH disconnect).  The BASE filesystem is untouched (deception
 * intact); the session keeps running on the pristine base. */
void sot_reap_print(uint32_t session)
{
    if (session == 0) {
        printf("[sotctl] REAP · session 0 is the operator/base · nothing to reap\n");
        return;
    }
    extern void lucas_cow_reap(uint32_t);
    extern void lucas_symlink_reap(uint32_t);
    uint32_t before = lucas_sotfs_session_bytes(session);
    lucas_sotfs_session_reap(session);   /* sotfs upper · graph + disk blocks */
    lucas_cow_reap(session);             /* the COW-lite :w edits */
    lucas_symlink_reap(session);         /* per-session /tmp symlinks */
    uint32_t after = lucas_sotfs_session_bytes(session);
    printf("[sotctl] REAP · session %u · freed %u B of contained overlay "
           "(was %u B, now %u B) · base filesystem intact, session live on base\n",
           session, before > after ? before - after : before, before, after);
}

/* sotctl policy net <on|off|status|guarded> · CONTROL · the attacker net-egress
 * policy.  OFF = synth-only containment (no real wire); ON = real wire to ANY
 * dst (dev/open); GUARDED = real wire only to allowlisted dsts (+DNS), every
 * other dst SINKHOLED (synthetic success + IOC log, no real packet) — the
 * REQUIRED engagement posture (Gate 0 · no real attacks on third parties from
 * the host).  Does NOT touch the operator's own Tier-0e egress.
 * arg: 0=off, 1=on(open), 2=query, 3=guarded. */
void sot_policy_net_print(uint32_t arg)
{
    extern void lucas_net_policy_set(int);
    extern int  lucas_net_policy_get(void);
    extern void lucas_egress_guarded_set(int);
    extern int  lucas_egress_guarded_get(void);
    if (arg == 0)      { lucas_net_policy_set(0); }                       /* off */
    else if (arg == 1) { lucas_net_policy_set(1); lucas_egress_guarded_set(0); } /* on/open */
    else if (arg == 3) { lucas_net_policy_set(1); lucas_egress_guarded_set(1); } /* guarded */
    extern int lucas_egress_enforce(void);
    const int cut = arg == 2 ? 0 : lucas_egress_enforce();
    int on = lucas_net_policy_get();
    int guarded = lucas_egress_guarded_get();
    const char *mode = !on ? "OFF (synth-only · no real wire)"
                     : guarded ? "GUARDED (real wire → allowlist+DNS only · rest SINKHOLED · IOC'd · engagement-safe)"
                               : "ON/OPEN (real wire → ANY dst · DEV ONLY · not engagement-safe)";
    printf("[sotctl] POLICY net.egress = %s%s\n",
           mode, arg == 2 ? " (query)" : " (set by operator)");
    if (cut) printf("[sotctl]   %d open connection(s) of the attacker cut\n", cut);
    printf("[sotctl]   (operator Tier-0e egress is unaffected · this gates only the "
           "interactive SSH attacker session)\n");
}

/* sotctl policy dave <mascara> · CONTROL (Hito 5) · la politica de deception de las cajas Windows de la sesion: la mascara de features
 * que arma la consola `deception`.  La toma toda caja daVE que se lance sin politica explicita (dave_box.c).  query la muestra. */
#include "../../dave/deception/features.h"
void sot_policy_dave_print(uint32_t arg)
{
    extern void dave_box_session_mask_set(uint32_t);
    extern uint32_t dave_box_session_mask_get(void);
    if (arg != SOTABI_POLICY_DAVE_QUERY) dave_box_session_mask_set(arg);
    uint32_t m = dave_box_session_mask_get();
    printf("[sotctl] POLICY dave = 0x%x%s ·", (unsigned)m, arg == SOTABI_POLICY_DAVE_QUERY ? " (query)" : " (set by operator)");
    int any = 0;
    for (int i = 0; i < dave_feature_count() && i < 32; ++i)
        if (m & (1u << i)) { const dave_feature_meta_t *f = dave_feature_at(i); if (f) { printf(" %s", f->key); any = 1; } }
    printf("%s\n", any ? "" : " (none · Windows boxes tell the truth)");
    printf("[sotctl]   (every new Windows box without an explicit policy takes it · demo/gate runs set their own)\n");
}

/* sotctl policy ssh on|off|status · CONTROL · el SSH del honeypot.  Apagado, el :22 contesta como puerto cerrado (src/sotnet/tcp.c). */
void sot_policy_ssh_print(uint32_t arg)
{
    extern void sotnet_ssh_enable(int);
    extern int  sotnet_ssh_enabled(void);
    if (arg == 0 || arg == 1) sotnet_ssh_enable((int)arg);
    printf("[sotctl] POLICY ssh = %s%s\n", sotnet_ssh_enabled() ? "ON (el :22 atiende al atacante)" : "OFF (el :22 es un puerto cerrado · RST)",
           arg == 2 ? " (query)" : " (set by operator)");
}

/* sotctl promote/quarantine <pid> · CONTROL · escalate a LIVE sotbox's
 * containment tier by its display pid.  promote = +1 tier (capped 2); quarantine
 * = tier 2 (max canary containment).  never-downgrade (orch_tier_control). */
void sot_promote_print(uint32_t pid)
{
    extern int orch_tier_control(uint32_t, int);
    int nt = orch_tier_control(pid, 0);
    if (nt < 0)
        printf("[sotctl] PROMOTE pid=%u · no live sotbox with that pid · no change\n", pid);
    else
        printf("[sotctl] PROMOTE pid=%u · escalated containment → tier %d "
               "(never-downgrade · [trust] logged)\n", pid, nt);
}
void sot_quarantine_print(uint32_t pid)
{
    extern int orch_tier_control(uint32_t, int);
    int nt = orch_tier_control(pid, 1);
    if (nt < 0)
        printf("[sotctl] QUARANTINE pid=%u · no live sotbox with that pid · no change\n", pid);
    else
        printf("[sotctl] QUARANTINE pid=%u · max containment → tier %d "
               "(canary-isolated · its egress/writes are now synth-contained)\n", pid, nt);
}

#undef printf   /* the formatters above are redirected; the API below is not */

/*
 * sot_render — render one op's truth-plane table into `buf` (for the native
 * sotctl's sotabi render-stream).  Arms the dual sink, runs the SAME formatter
 * the in-orch path uses, returns the byte length written (clamped to cap).  The
 * native binary reaches this over IPC; orch calls it directly.
 */
int sot_render(int op, uint32_t arg, char *buf, int cap)
{
    if (!buf || cap <= 0) return 0;
    g_sink = buf;
    g_sink_pos = 0;
    g_sink_cap = cap;
    switch (op) {
    case SOTABI_OP_SESSIONS: sot_session_print();      break;
    case SOTABI_OP_PROCESS:  sot_proc_print();         break;
    case SOTABI_OP_OVERLAY:  sot_overlay_print(arg);   break;
    case SOTABI_OP_ANOMALY:  sot_anomaly_print();      break;
    case SOTABI_OP_TRACE:    sot_trace_print();        break;
    case SOTABI_OP_WAL:      sot_wal_print();           break;
    case SOTABI_OP_REAP:       sot_reap_print(arg);       break;
    case SOTABI_OP_POLICY_NET: sot_policy_net_print(arg); break;
    case SOTABI_OP_POLICY_DAVE: sot_policy_dave_print(arg); break;
    case SOTABI_OP_POLICY_SSH:  sot_policy_ssh_print(arg);  break;
    case SOTABI_OP_PROMOTE:    sot_promote_print(arg);    break;
    case SOTABI_OP_QUARANTINE: sot_quarantine_print(arg); break;
    case SOTABI_OP_REPLAY:     sot_replay_print();        break;
    case SOTABI_OP_CANARY:     sot_canary_print();        break;
    case SOTABI_OP_PERSONA:    sot_persona_print(arg);    break;
    case SOTABI_OP_SENTINEL:   sot_sentinel_print(arg);   break;
    default:                 sot_help_print();          break;
    }
    int n = g_sink_pos;
    g_sink = 0;             /* disarm · subsequent prints go to serial again */
    return n;
}
