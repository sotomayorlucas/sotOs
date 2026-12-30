/* sotOs · sottrace · native observability plane (v0).
 *
 * Per-sandbox lock-free rings of sotguard_event_t, written by a non-blocking
 * trace_emit (ring store only — NO printf/malloc/lock/sot_Call/WAL). Single
 * writer = the orch thread, so the SPSC discipline (procd_event_ring_t) is
 * race-free. Consumers: a gated live serial drain + an on-demand snapshot.
 */
#ifndef SOTTRACE_TRACE_H
#define SOTTRACE_TRACE_H

#include <stdint.h>
#include <stddef.h>
#include <sotguard/event.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- Forensic per-connection payload capture store ---- */
/* 64 KiB/direction · the interactive SSH session transcript (keystrokes IN +
 * shell output OUT) is appended here byte-by-byte for the post-engagement debrief.
 * 4 KiB lost almost everything (one `ls -la /` overflowed it); 64 KiB holds a
 * useful window (drops past CAP are counted).  Full multi-MB sessions still want
 * the sotfs/WAL spill (follow-up).  8 slots × 2 dirs × 64 KiB ≈ 1 MiB BSS. */
#define SOTTRACE_CAPTURE_CAP   65536
#define SOTTRACE_CAPTURE_SLOTS 8          /* last 8 sessions (an LRU) */
#define SOTTRACE_DIR_IN  0                /* request bytes (peer -> honeypot) */
#define SOTTRACE_DIR_OUT 1                /* reply bytes (honeypot -> peer, wire) */
typedef struct {
    uint16_t conn_id;     /* 0 = free */
    uint16_t _pad;
    uint32_t len;         /* IN bytes stored (<= CAP) */
    uint32_t dropped;     /* IN bytes seen past CAP */
    uint32_t bound;       /* monotonic LAST-USE stamp, for LRU eviction (0 = free).
                           * Was bind-order only, which made the eviction a FIFO
                           * and put the longest-lived session first in line —
                           * see the comment in sottrace/capture.c. Refreshed on
                           * every append; read nowhere but that file. */
    uint8_t  buf[SOTTRACE_CAPTURE_CAP];        /* IN stream */
    uint32_t len_out;     /* OUT bytes stored (<= CAP) */
    uint32_t dropped_out; /* OUT bytes seen past CAP */
    uint8_t  buf_out[SOTTRACE_CAPTURE_CAP];    /* OUT stream */
} sottrace_capture_t;
void     sottrace_capture_append(uint16_t conn_id, int dir, const uint8_t *data, uint32_t len);
void     sottrace_capture_release(uint16_t conn_id);   /* explicit free (NOT wired to conn_free) */
const sottrace_capture_t *sottrace_capture_get(uint16_t conn_id);  /* NULL if none */

/* Must stay a power of two (index = seq & (N-1)).
 *
 * 1024, not 128.  The forensic footer printed at slot teardown made the cost of
 * 128 visible for the first time and it was not small: a busy session emitted
 * 24 006 events and retained 128 of them -- 0.5%.  Ordinary sessions emitted
 * 32, 69, 117, 237, 476, so 128 was losing real forensic material on anything
 * past a trivial visit, silently, while the ring's whole claim was that the
 * record survives the guest.
 *
 * 1024 entries x 96 B x 9 rings = 885 KB, paid out of the 9.6 MB the demo-box
 * pooling returned.  It covers every session shape observed here except the
 * per-syscall ENTER/EXIT flood, which is observability volume rather than
 * forensic material and is what the critical_latest mirror exists for.
 *
 * Losing the tail of a very long session is inherent to a bounded ring.  What
 * is NOT acceptable is losing it without saying so, which is what the footer
 * and the integrity chain now prevent. */
#define SOTTRACE_RING_N      1024
/* One ring per sotbox slot + one "system" ring for unattributed events
 * (DNS resolved in the poll loop, future system lifecycle). Keep
 * SOTTRACE_MAX_SLOTS == SOTBOX_MAX_SLOTS (include/orch/sotbox.h); a
 * _Static_assert in src/orch/main.c pins this equality. */
#define SOTTRACE_MAX_SLOTS   16
#define SOTTRACE_NRINGS      (SOTTRACE_MAX_SLOTS + 1)
#define SOTTRACE_SYS_RING    SOTTRACE_MAX_SLOTS   /* index of the system ring */
_Static_assert((uint64_t)SOTTRACE_NRINGS * SOTTRACE_RING_N <= 0xFFFFFFFFull,
               "trace ring total must fit in uint32_t");

typedef struct {
    volatile uint64_t head_seq;          /* writer cursor; monotonic */
    /* Rolling integrity chain over EVERY event ever published to this ring,
     * including the ones since overwritten.  Folded at publish time, so a
     * consumer that recomputes it over the events it received and compares
     * against this value learns whether that run was altered.
     *
     * This is what the ring was missing to support the claim made for it.  The
     * capability boundary already means a compromised guest cannot pause or
     * erase its own record -- that part comes from seL4.  What it could not do
     * was DETECT alteration, or state how much it had lost: a 128-entry ring
     * silently drops the 129th-oldest event and nothing said so unless the live
     * drain happened to be on, which in a normal boot it is not.
     *
     * head_seq answers "how many existed", entries[] holds "the most recent
     * SOTTRACE_RING_N", and chain answers "was any of it changed".  The three
     * together are what a forensic reader needs; one of them alone is not. */
    uint64_t          chain;
    /* Ancla de verificacion · el fold sobre los eventos YA DESALOJADOS.
     *
     * `chain` pliega TODOS los eventos, incluidos los que el ring sobrescribio.
     * Con el ring lleno eso lo vuelve inverificable: un lector tiene las
     * ultimas SOTTRACE_RING_N entradas y le faltan las entradas anteriores,
     * asi que no puede recomputar el fold y comparar. Medido en una sesion de
     * atacante real:
     *
     *     [forensic] slot=0 pid=1 · events=1364 retained=1024 lost=340
     *
     * El gap estaba declarado -- `lost=` se imprime a proposito -- pero la
     * cadena quedaba como un ancla contra la que no se puede anclar nada,
     * justamente en las sesiones largas, que son las que importan.
     *
     * Con chain_evicted el lector arranca de este valor, pliega las entradas
     * retenidas en orden, y tiene que llegar a `chain`. Eso devuelve la
     * propiedad que este comentario afirma, sin agrandar el ring: la ventana
     * que SI se tiene vuelve a ser verificable. */
    uint64_t          chain_evicted;
    uint64_t          _pad[6];           /* cacheline separation */
    uint8_t           critical_valid;    /* latest critical event mirror is populated */
    uint8_t           _critical_pad[7];
    sotguard_event_t  critical_latest;   /* preserved across noisy ring overwrite */
    sotguard_event_t  entries[SOTTRACE_RING_N];
} sottrace_ring_t;

/* ---- Ring FORENSE · el material, sin el caudal ------------------------------
 *
 * POR QUE EXISTE. El ring de arriba guarda todo, y por eso el material forense
 * se pierde debajo del flood de ENTER/EXIT por syscall. Medido en un arranque:
 *
 *     [forensic] slot=0 pid=1 · events=48006 retained=1024 lost=46982
 *
 * y el material forense de esa misma sesion -- canary, isolated-write,
 * persistence-install, cambios de estado y de tier -- eran 34 eventos. O sea
 * 0,07%. El ring de 1024 es TREINTA VECES mas grande de lo que el material
 * necesita y aun asi lo pierde, porque comparte espacio con volumen de
 * observabilidad que el propio header ya distingue como otra cosa.
 *
 * Este ring recibe solo lo que NO es ENTER/EXIT. Con 256 entradas tiene 7x
 * margen sobre el maximo observado, y en las sesiones medidas no desborda: el
 * pie forense lo reporta igual, asi que si algun dia desborda se sabe.
 *
 * ES ADITIVO A PROPOSITO. El ring de arriba no cambia: mismos consumidores,
 * misma cadena, mismo comportamiento. Un evento forense queda en los dos. Eso
 * cuesta 256 x 96 B x 9 rings = 221 KB y no arriesga nada de lo que ya andaba,
 * que es el mismo criterio con el que se arreglo el execve: equivocarse hacia
 * este lado no puede romper un camino existente. */
#define SOTTRACE_FORENSIC_N  256
typedef struct {
    volatile uint64_t head_seq;
    uint64_t          chain;
    uint64_t          chain_evicted;
    sotguard_event_t  entries[SOTTRACE_FORENSIC_N];
} sottrace_forensic_ring_t;

/* Mismo contrato que sottrace_ring_integrity, sobre el ring forense. */
void sottrace_forensic_integrity(int ring_idx, uint64_t *emitted,
                                 uint64_t *retained, uint64_t *chain,
                                 uint64_t *chain_evicted);

/* Live serial drain toggle. Default 0 (OFF) so a normal boot is
 * byte-identical to an untraced boot. Flipped by `sottrace on`/`off`. */
extern int g_trace_live;
/* v2.8 · when set (with g_trace_live), the live drain ALSO renders a clean,
 * severity-tagged dashboard line per event to the framebuffer (operator `watch`). */
extern int g_trace_to_fb;
/* v2.9 · operator `watch` quiet mode: gate the high-volume per-packet/per-syscall/
 * per-mmap debug printfs so the deception feed (serial + fb) is readable.  Off by
 * default → headless gates keep their full verbose markers. */
extern int g_orch_quiet;

/* Integrity snapshot for one ring.  `emitted` is every event ever published,
 * `retained` is how many are still readable (min(emitted, SOTTRACE_RING_N)), and
 * `chain` is the rolling fold.  emitted > retained is not an error -- it is the
 * ring being a ring -- but it is the number a report has to carry rather than
 * imply. */
void sottrace_ring_integrity(int ring_idx, uint64_t *emitted,
                             uint64_t *retained, uint64_t *chain,
                             uint64_t *chain_evicted);

/* The same fold the writer applies, exposed so a consumer can recompute it over
 * events it received and compare.  Pure. */
uint64_t sottrace_chain_fold(uint64_t prev, const sotguard_event_t *ev);

/* --- producers (all called on the orch thread, mid-fault-safe) --- */
void trace_emit_enter(int slot, uint32_t synthetic_pid, uint32_t sysno,
                      const uint64_t args[6], uint64_t rip);
void trace_emit_exit (int slot, uint32_t synthetic_pid, uint32_t sysno,
                      int64_t ret, uint64_t rip);
/* ── EL LARGO DE UNA LINEA NDJSON ─────────────────────────────────────────────────────────────────────────────────
 *
 * Toda linea que sale en modo JSON TIENE que ser JSON valido: una linea cortada a mitad no es un evento perdido, es
 * un evento que MIENTE (o que rompe al consumidor).  Con el buffer de 512 B que usaba el drenaje, el atacante podia
 * provocarlo con un nombre de archivo: cada byte de control se escapa a 6 caracteres (`\u0001`), asi que 63 de esos
 * dan ~380 B solo de ruta, la linea pasa de ~900 B y el corte se come el bloque `unmapped` del FINAL -- `sot_kind`,
 * `conn_id`, `parent_uid`.  Un `touch $'\x01...'` le borraba a su propio evento los atributos forenses.
 *
 * 1024 sale de MEDIR el peor caso de los 30 tipos con todos los campos en su maximo y la peor cadena que puede
 * elegir el atacante (894-908 B), mas margen.  El test de sottrace_unit repite esa medicion y falla si el peor caso
 * pasa de SOTTRACE_JSON_LINE_MAX - 64: asi un campo nuevo que lo acerque al limite rompe el test ANTES que la linea. */
#define SOTTRACE_JSON_LINE_MAX 1024

/* ── CAUSALIDAD ──────────────────────────────────────────────────────────────────────────────────────────────────
 *
 * `sottrace_set_slot_conn` le dice a sottrace a que CONEXION pertenece una celda, y desde ahi todos sus eventos la
 * llevan -- no solo los 8 emisores que la reciben por parametro.  Sin esto la cadena causal (`parent` = el ultimo
 * evento de la misma conexion) solo encadenaria los eventos de red, y lo que el atacante HACE (archivos, syscalls,
 * el canario) quedaria sin padre.  `conn_id` 0 limpia la celda.
 *
 * `sottrace_conn_chain_breaks` son las cadenas CORTADAS por colision de ranura en la tabla de ultimos.  Se expone
 * porque una cadena cortada en silencio hace que el grafo mienta: si esto no es 0, hay eventos cuyo padre existe y
 * no se registro. */
void sottrace_set_slot_conn(int slot, uint16_t conn_id);

/* Y la PERSONALIDAD de la celda (SOTGUARD_OS_*): lucAs (Linux) o daVE (Windows).  Desde ahi sottrace sella `os` en cada evento que la celda publica, y
 * el serializador lo escribe como `device.os.type_id`.  Una celda que nadie etiqueto es Linux. */
void sottrace_set_slot_os(int slot, unsigned os);
uint64_t sottrace_conn_chain_breaks(void);

void trace_emit_tier (int slot, uint32_t synthetic_pid, uint32_t old_tier,
                      uint32_t new_tier);
/* SONDEO DEL ENTORNO · lo que el hilo le pregunto al procesador sobre el hipervisor, ACUMULADO (lo lee
 * SOT_OBJ_TCB_PROBES).  El llamador emite solo cuando alguna de las dos cuentas crecio; el evento lleva el total y
 * no el delta, para que un consumidor que llegue tarde reconstruya la cuenta sin haber visto los anteriores. */
void trace_emit_env_probe(int slot, uint32_t synthetic_pid, uint32_t rdtsc,
                          uint32_t cpuid);
/* NACE UN PROCESO · `parent_pid` es el pid del evento (el sujeto); `synth` = 1 para el fork FANTASMA de una celda de tier 2. */
void trace_emit_dns_tunnel(int slot, uint32_t synthetic_pid, uint32_t queries, uint32_t bytes);
void trace_emit_proc_spawn(int slot, uint32_t parent_pid, uint32_t child_pid, int synth);
/* PROCEDENCIA DE daVE · una accion de una caja NT.  Los campos son los de `dave_prov_event_t` (el nivel 2 de caps viaja como id). */
void trace_emit_dave_prov(int slot, uint32_t synthetic_pid, uint64_t dseq, uint32_t nt_id, uint32_t pred, uint32_t objkind,
                          uint32_t status, uint64_t object, uint64_t capset, uint64_t extra, uint32_t npid, uint32_t tid, uint64_t plost);
void trace_emit_lifecycle_state(int slot, uint32_t synthetic_pid,
                                uint32_t old_state, uint32_t new_state);
void trace_emit_canary(int slot, uint32_t synthetic_pid, const char *path);
void trace_emit_dns  (uint32_t pid, const char *domain, uint32_t ip_be);
void trace_emit_accept(int slot, uint32_t synthetic_pid, uint16_t conn_id,
                       uint32_t remote_ip_be, uint16_t remote_port_be,
                       uint16_t local_port_be);
void trace_emit_close (int slot, uint32_t synthetic_pid, uint16_t conn_id,
                       uint64_t rx_bytes, uint64_t tx_bytes);
/* sottrace · an inbound response_profile reply (HTTP/SSH/HTTPS) was served on conn_id.
 * local_port is host-order (80/22/443); reply_len is the bytes handed to TCP. */
void trace_emit_response_profile(int slot, uint16_t conn_id, uint16_t local_port, uint32_t reply_len);
/* sottrace · L14a · a canary screenshot view was mapped RO into a Tier-2 client. */
void trace_emit_canary_screenshot(int slot, uint16_t conn_id, uint32_t reply_len);
/* sottrace · L14b · synthetic input event(s) injected into a Tier-2 wl_seat client.
 * n_events is the count of wl_pointer/wl_keyboard/wl_touch events injected. */
void trace_emit_input_inject(int slot, uint16_t conn_id, uint32_t n_events);
/* sottrace · P2b · a fork-bomb cell was detected and quarantined/terminated.
 * synthetic_pid is the offending cell's display pid; attempts is its fork/clone count. */
void trace_emit_forkbomb_quarantined(int slot, uint32_t synthetic_pid, uint32_t attempts);
/* sottrace · Hito 1 · one attacker input LINE plus the shape of how it was typed
 * (see include/sottrace/cadence.h for why this is the classifier's raw signal).
 * Carries no content — the transcript is captured separately. */
/* La huella del cliente SSH (net-synth → orch, BYTEPIPE_PORT_SSH_CLIENT) · `fp` son los 80 bytes de ssh_client_fp. */
void trace_emit_ssh_client(uint16_t conn_id, const uint8_t *fp, uint32_t len);
void trace_emit_input_cadence(uint16_t conn_id, uint64_t bytes, uint64_t span_ticks,
                              uint64_t max_gap_ticks, uint64_t idle_ticks,
                              uint32_t backspaces, uint32_t flags);
/* sottrace · the attacker tried to move sideways.  `decoy` is the persona they
 * landed on, or "" when the target was not a known neighbour and got the
 * locked-down answer instead.  Either way the ATTEMPT is the finding. */
void trace_emit_lateral_pivot(uint16_t conn_id, const char *target, const char *decoy);
void trace_emit_isolated_write_drop(int slot, uint32_t synthetic_pid, const char *path);
/* sottrace · a Tier-2 sotbox opened a persistence-sensitive path (crontab, init,
 * cron.d, …) write-intent — the install is contained; surfaced distinctly in the
 * operator monitor so the persistence attempt reads as more than a generic FS open. */
void trace_emit_persistence(int slot, uint32_t synthetic_pid, const char *path);
/* sottrace · P3 · a backend FS op (open/read/write) with the resolved VFS path.
 * op = SG_EV_FS_OPEN / SG_EV_FS_READ / SG_EV_FS_WRITE. Read/write callers guard
 * on cursor==0 so it fires once per open (not per chunk). */
void trace_emit_fs(int slot, uint32_t pid, uint16_t op, uint64_t bytes,
                   const char *path);
/* sottrace · P3a · a network connection event into the trace rings. type =
 * SG_EV_NET_CONNECT (egress connect; SEND/RECV reserved). ip_be/port_be are
 * network byte order; conn_id is 0 for egress conns (no conn_id allocated). */
void trace_emit_net(int slot, uint32_t pid, uint16_t conn_id, uint16_t type,
                    uint32_t ip_be, uint16_t port_be, uint64_t bytes);

/* --- slot lifecycle --- */
void sottrace_reset_slot(int slot);      /* zero a reused slot's ring, after both of its readers have seen it */

/* Para el segundo lector, el que resume (sottrace/commit.h): el anillo de una celda, el ultimo id dado, y un aviso
 * antes de que una celda reusada borre su anillo. */
const sottrace_ring_t *sottrace_ring(int ring_idx);
uint64_t sottrace_last_id(void);
void sottrace_set_reset_hook(void (*before_reset)(int ring_idx));

/* --- consumers --- */
/* Snapshot: fill out[] with the newest min(max,total) events across all
 * rings, NEWEST-FIRST by global seq. Returns count; sets *total_available
 * (so the caller can report truncation). Does NOT advance any cursor.
 * out must have room for at least max entries. */
uint32_t sottrace_peek_recent(sotguard_event_t *out, uint32_t max,
                              uint32_t *total_available);

/* Live: drain each ring's new entries (advancing per-ring owned tails) and
 * print one "[sottrace] ...\n" line per event. No-op when g_trace_live==0. */
void sottrace_drain_to_serial(void);

/* Format ONE event into buf as a single line (no trailing newline).
 * Shared by the live drain; exposed for the host unit test. */
void sottrace_format_line(char *buf, size_t n, const sotguard_event_t *e);

/* Structured-export toggle for the live drain. Default 0 → the human-readable
 * line above (a normal boot stays byte-identical). Flipped by `sottrace json
 * on`/`off`; the drain then renders sottrace_format_json instead, so the same
 * ring feeds an operator terminal OR a SIEM/provenance ingest with no second
 * producer and no extra copy of the event. */
extern int g_trace_json;

/* Format ONE event as a single OCSF-shaped JSON object (NDJSON: no trailing
 * newline, no embedded newline). Exposed for the host unit test.
 *
 * Deliberately NOT emitting an OCSF `time`: the ring carries a monotonic TSC,
 * not wall-clock, so the raw counter goes to `unmapped.tsc` and the host-side
 * consumer stamps `time` from the periodic "[sottrace] tsc-anchor" line
 * (sottrace_emit_tsc_anchor). Inventing an epoch here would be a lie a SIEM
 * would happily index. */
void sottrace_format_json(char *buf, size_t n, const sotguard_event_t *e);

/* v2.8 · clean, severity-tagged dashboard line for the operator `watch` monitor
 * (no raw tsc/hex).  Sets buf[0]='\0' for events not worth surfacing. */
void sottrace_format_dashboard_line(char *buf, size_t n, const sotguard_event_t *e);

/* v2.8 · register a framebuffer sink for the dashboard feed (orch sets one that
 * paints to the console framebuffer).  Keeps trace.c free of orch symbols. */
void sottrace_set_fb_sink(void (*fn)(const char *line));

/* Register a sink for the LIVE serial drain's text lines (default → COM1 printf).
 * orch points this at COM2 (com2_trace_sink) so the audit stream gets its own
 * terminal instead of interleaving with the operator console on COM1. */
void sottrace_set_text_sink(void (*fn)(const char *line));

/* Non-zero when a dedicated sink is registered (COM2). With no sink the drain
 * falls back to printf on COM1, which sotshell and the guest also write to —
 * and the serial is NOT atomic between processes, so a long line can be cut in
 * half by another process's printf. A mangled human line is merely ugly; a
 * mangled JSON line does not parse, so the structured export checks this and
 * warns the operator instead of quietly producing a corrupt stream. */
int sottrace_has_text_sink(void);

/* Emit a "[sottrace] tsc-anchor tsc=<TSC>\n" serial line. The host stamps it
 * with its own wall-clock on read, giving a coarse per-boot TSC<->wall map. */
void sottrace_emit_tsc_anchor(void);

/* Build a process->file graph into out (cap bytes): "G pid= tier= op= bytes=
 * path=\n" lines. all=0: sotboxes only, one line per (pid, op, path), oldest-
 * first, canary reads and contained writes included. all=1: every
 * SG_EV_FS_OPEN/READ/WRITE event of every ring, newest-first. Returns bytes
 * written. Consumed by tools/sottrace_graph.py. */
size_t sottrace_graph_build(char *out, size_t cap, int all);

/* Tier of the sotbox currently in `slot` (weak 0 in sottrace; orch overrides). */
int sottrace_slot_tier(int slot);

#ifdef __cplusplus
}
#endif

#endif /* SOTTRACE_TRACE_H */
