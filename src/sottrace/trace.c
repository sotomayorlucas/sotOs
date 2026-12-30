/* sotOs · sottrace · ring + non-blocking emit + consumers. sotKernel-free. */
#include <sot/io.h>
#include <sottrace/trace.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>

int g_trace_live = 0;
int g_trace_to_fb = 0;   /* live drain also renders the clean dashboard to the framebuffer */
int g_orch_quiet = 0;    /* v2.9 · suppress the per-packet/syscall/mmap debug firehose (operator `watch`) */

/* Optional framebuffer sink for the dashboard feed.  trace.c stays sotKernel-/orch-free
 * (so the host unit test links): orch registers a sink that paints the line to the
 * framebuffer console.  NULL → no fb render (host test, or before registration). */
static void (*g_trace_fb_sink)(const char *line) = 0;
void sottrace_set_fb_sink(void (*fn)(const char *line)) { g_trace_fb_sink = fn; }

/* Optional text-line sink for the LIVE serial drain.  Default NULL → printf to
 * COM1 (unchanged · interleaved with the operator console).  orch registers a
 * sink that writes each audit line to COM2 (its own terminal) so the trace stream
 * stops sharing COM1 with the operator.  The sink receives the bare line and owns
 * its line-termination. */
static void (*g_trace_text_sink)(const char *line) = 0;
void sottrace_set_text_sink(void (*fn)(const char *line)) { g_trace_text_sink = fn; }
int  sottrace_has_text_sink(void) { return g_trace_text_sink != 0; }

static void sottrace_emit_line(const char *line) {
    if (g_trace_text_sink) g_trace_text_sink(line);
    else printf("%s\n", line);   /* default · COM1 (orch stdio → sot_putc) */
}

/* TSC cycle clock. The =A form bootstrap.c uses is 32-bit (EAX:EDX); use the
 * explicit =a/=d 64-bit form so the full counter is captured on x86_64. */
#ifdef SOTOS_DETERMINISM_SEED
/* The trace timestamp is logical too under a fixed seed · see src/lucas/clock.c.
 * Without this the events are reproducible but their timestamps are not, and a
 * diff of two runs drowns in tsc= noise that says nothing. */
static uint64_t g_trace_logical_tsc;
static inline uint64_t sottrace_rdtsc(void) {
    g_trace_logical_tsc += 2500000ULL;
    return g_trace_logical_tsc;
}
#else
static inline uint64_t sottrace_rdtsc(void) {
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}
#endif

static sottrace_ring_t g_trace_rings[SOTTRACE_NRINGS];

/* El tier de la caja que emitio cada entrada, tomado al publicarla.  Va
 * aparte del evento (que tiene que seguir midiendo 96 B) y solo lo lee el
 * grafo: sin esto el grafo buscaba un SG_EV_TIER_ASSIGN del pid, que no
 * existe para una caja que NACE en Tier 2 (la shell del atacante), y la
 * mostraba en tier 0. */
static uint8_t g_trace_tier[SOTTRACE_NRINGS][SOTTRACE_RING_N];

/* orch la reemplaza (sotbox_table.c): el tier vigente de la caja en esa
 * ranura.  Ring == ranura; el ring del sistema no tiene caja. */
__attribute__((weak)) int sottrace_slot_tier(int slot) { (void)slot; return 0; }
static uint64_t        g_trace_tail[SOTTRACE_NRINGS];   /* live-drain owned cursors */
/* ── CAUSALIDAD · el id propio y el ultimo evento de cada conexion ───────────────────────────────────────────────
 *
 * `g_trace_seq` estaba declarado `unused` con el comentario «no reader yet»: existia el contador y no lo usaba
 * nadie, asi que el evento salia sin id y sin padre. Ahora es la fuente de ids. Arranca en 0 y se PRE-incrementa,
 * o sea que el primer id es 1 y el 0 queda libre para significar «sin padre».
 *
 * La tabla de ultimos es de mapeo directo por `conn_id` y guarda el conn_id en la ranura para DETECTAR la colision:
 * dos conexiones vivas cuyos ids difieran en un multiplo de SOTTRACE_CONN_SLOTS caerian en la misma ranura, y
 * encadenar una a la otra seria peor que no encadenar nada -- cruzaria dos conversaciones distintas. Cuando pasa, la
 * cadena de la conexion desalojada se corta (su proximo evento queda sin padre) y se CUENTA: una cadena cortada en
 * silencio es justo lo que hace que un grafo mienta. 64 ranuras porque una sesion de honeypot tiene un puñado de
 * conexiones, y la tabla entra en 1 KiB. */
#define SOTTRACE_CONN_SLOTS 64u
static uint64_t g_trace_seq;                    /* fuente de ids · 0 nunca es un id valido */
static struct { uint16_t conn; uint64_t last; } g_conn_last[SOTTRACE_CONN_SLOTS];
static uint64_t g_conn_chain_breaks;            /* cadenas cortadas por colision de ranura */
/* La conexion de cada celda · lo que el emisor no dice, lo pone la celda: solo 8 de los 19 emisores llevan
 * `conn_id`, asi que sin esto los eventos que importan (archivos, syscalls, el canario) saldrian sin conexion y la
 * cadena solo tendria los de red.  Lo setea orch desde `cow_session`, que ES el conn_id de la sesion SSH. */
static uint16_t g_slot_conn[SOTTRACE_NRINGS];
static uint8_t  g_slot_os[SOTTRACE_NRINGS];      /* SOTGUARD_OS_*: 0 = Linux · lo sella stamp_causal, junto con la conexion */

/* Map any slot to a valid ring index; out-of-range → system ring. */
static int ring_of(int slot) {
    if (slot < 0 || slot >= SOTTRACE_MAX_SLOTS) return SOTTRACE_SYS_RING;
    return slot;
}

static int sottrace_event_is_critical(uint16_t type) {
    switch (type) {
    case SG_EV_LIFECYCLE_STATE:
    case SG_EV_TIER_ASSIGN:
    case SG_EV_CANARY_READ:
    case SG_EV_ISOLATED_WRITE_DROP:
    case SG_EV_PERSISTENCE_INSTALL:
    case SG_EV_FORKBOMB_QUARANTINED:
    case SG_EV_DNS_LOOKUP:
    case SG_EV_NET_CONNECT:
    /* Un sondeo del entorno es de los que NO pueden perderse en una inundacion: llega poquisimo y vale mucho
     * (quien pregunta por el hipervisor es un humano o un agente, no una carga normal). */
    case SG_EV_ENV_PROBE:
    case SG_EV_DNS_TUNNEL:
        return 1;
    default:
        return 0;
    }
}

static int sottrace_same_event(const sotguard_event_t *a, const sotguard_event_t *b) {
    return a->timestamp == b->timestamp &&
           a->type == b->type &&
           a->pid == b->pid &&
           a->conn_id == b->conn_id;
}

static int sottrace_snapshot_contains(const sotguard_event_t *out, uint32_t count,
                                      const sotguard_event_t *ev) {
    for (uint32_t i = 0; i < count; ++i)
        if (sottrace_same_event(&out[i], ev)) return 1;
    return 0;
}

static void sottrace_snapshot_sort(sotguard_event_t *out, uint32_t count) {
    for (uint32_t i = 1; i < count; ++i) {
        sotguard_event_t key = out[i];
        uint32_t j = i;
        while (j > 0 && key.timestamp > out[j - 1].timestamp) {
            out[j] = out[j - 1];
            --j;
        }
        out[j] = key;
    }
}

static void sottrace_snapshot_insert(sotguard_event_t *out, uint32_t max,
                                     uint32_t *count,
                                     const sotguard_event_t *ev,
                                     int force_critical) {
    if (!out || !count || !ev || max == 0) return;
    if (sottrace_snapshot_contains(out, *count, ev)) return;
    if (*count < max) {
        out[(*count)++] = *ev;
        sottrace_snapshot_sort(out, *count);
        return;
    }
    if (!force_critical) {
        if (ev->timestamp <= out[*count - 1].timestamp) return;
        out[*count - 1] = *ev;
        sottrace_snapshot_sort(out, *count);
        return;
    }

    int victim = -1;
    for (uint32_t i = *count; i > 0; --i) {
        if (!sottrace_event_is_critical(out[i - 1].type)) {
            victim = (int)(i - 1);
            break;
        }
    }
    if (victim < 0) {
        if (ev->timestamp <= out[*count - 1].timestamp) return;
        victim = (int)(*count - 1);
    }
    out[victim] = *ev;
    sottrace_snapshot_sort(out, *count);
}

/* SPSC publish (procd_event_publish pattern): RELAXED-load head, write the
 * entry, RELEASE-store head+1 so a reader sees the payload before the bump.
 * NO printf/malloc/lock/sot_Call/WAL — this is the mid-fault-safe invariant. */
/* Fold one event into the chain.  Twelve 64-bit words, not 96 bytes: this runs
 * on every trace event including the per-syscall flood, and ring_publish is the
 * mid-fault-safe path -- no printf, no allocation, no lock, and no loop long
 * enough to matter.  FNV-1a constants over word-sized reads. */
uint64_t sottrace_chain_fold(uint64_t prev, const sotguard_event_t *ev)
{
    const uint64_t P = 1099511628211ULL;
    uint64_t h = prev ? prev : 14695981039346656037ULL;
    const uint64_t *w = (const uint64_t *)(const void *)ev;
    for (unsigned i = 0; i < sizeof(sotguard_event_t) / sizeof(uint64_t); ++i)
        h = (h ^ w[i]) * P;
    return h;
}

void sottrace_ring_integrity(int ring_idx, uint64_t *emitted,
                             uint64_t *retained, uint64_t *chain,
                             uint64_t *chain_evicted)
{
    if (ring_idx < 0 || ring_idx >= SOTTRACE_NRINGS) return;
    const sottrace_ring_t *r = &g_trace_rings[ring_idx];
    uint64_t h = __atomic_load_n(&r->head_seq, __ATOMIC_ACQUIRE);
    if (emitted)  *emitted  = h;
    if (retained) *retained = h < SOTTRACE_RING_N ? h : SOTTRACE_RING_N;
    if (chain)    *chain    = r->chain;
    if (chain_evicted) *chain_evicted = r->chain_evicted;
}

static sottrace_forensic_ring_t g_forensic_rings[SOTTRACE_NRINGS];

/* El caudal, separado del material.  ENTER/EXIT por syscall es volumen de
 * observabilidad: util con el drain vivo, y lo que ahoga al ring general. */
static int sottrace_event_is_flood(uint16_t type) {
    return type == SG_EV_SYSCALL_ENTER || type == SG_EV_SYSCALL_EXIT;
}

static void forensic_publish(int ring_idx, const sotguard_event_t *ev) {
    sottrace_forensic_ring_t *f = &g_forensic_rings[ring_idx];
    uint64_t head = __atomic_load_n(&f->head_seq, __ATOMIC_RELAXED);
    f->chain = sottrace_chain_fold(f->chain, ev);
    if (head >= SOTTRACE_FORENSIC_N)
        f->chain_evicted = sottrace_chain_fold(
            f->chain_evicted, &f->entries[head & (SOTTRACE_FORENSIC_N - 1)]);
    f->entries[head & (SOTTRACE_FORENSIC_N - 1)] = *ev;
    __atomic_store_n(&f->head_seq, head + 1, __ATOMIC_RELEASE);
}

void sottrace_forensic_integrity(int ring_idx, uint64_t *emitted,
                                 uint64_t *retained, uint64_t *chain,
                                 uint64_t *chain_evicted)
{
    if (ring_idx < 0 || ring_idx >= SOTTRACE_NRINGS) return;
    const sottrace_forensic_ring_t *f = &g_forensic_rings[ring_idx];
    uint64_t h = __atomic_load_n(&f->head_seq, __ATOMIC_ACQUIRE);
    if (emitted)  *emitted  = h;
    if (retained) *retained = h < SOTTRACE_FORENSIC_N ? h : SOTTRACE_FORENSIC_N;
    if (chain)    *chain    = f->chain;
    if (chain_evicted) *chain_evicted = f->chain_evicted;
}

/* Le pone al evento su conexion (si el emisor no la dijo), su id y su padre.  Corre dentro de ring_publish, que es
 * el camino seguro-en-media-falta: solo aritmetica sobre arrays, sin printf, sin reserva, sin lock. */
static void stamp_causal(int ring_idx, sotguard_event_t *ev) {
    if (ev->conn_id == 0 && ring_idx >= 0 && ring_idx < SOTTRACE_NRINGS)
        ev->conn_id = g_slot_conn[ring_idx];
    if (ev->os == SOTGUARD_OS_LINUX && ring_idx >= 0 && ring_idx < SOTTRACE_NRINGS)
        ev->os = g_slot_os[ring_idx];          /* la personalidad la pone la CELDA, no el emisor; ANTES del fold, que cubre todo el evento */
    /* ATOMICO · si dos hilos emiten a la vez, un `++` comun les puede dar el MISMO id y el grafo se corrompe en
     * silencio (dos eventos distintos con un solo nodo).  Cuesta un `lock xadd`.  No se pudo demostrar que orch
     * emita desde un solo hilo (sotnet_poll se llama desde el loop principal y desde fault_loop.c), asi que no se
     * apuesta a eso para los ids.  La TABLA DE ULTIMOS de abajo si lo supone: dos hilos sobre la misma conexion
     * podrian perder un enlace (no cruzarlo), y eso queda anotado en docs/management-plane.md. */
    ev->id = __atomic_add_fetch(&g_trace_seq, 1, __ATOMIC_RELAXED);
    if (ev->conn_id == 0) {
        ev->parent = 0;                 /* sin conexion no hay cadena · no se le inventa un padre */
        return;
    }
    unsigned i = (unsigned)ev->conn_id & (SOTTRACE_CONN_SLOTS - 1u);
    if (g_conn_last[i].conn == ev->conn_id) {
        ev->parent = g_conn_last[i].last;
    } else {
        if (g_conn_last[i].conn != 0)
            g_conn_chain_breaks++;      /* otra conexion ocupaba la ranura: su cadena se corta, y se cuenta */
        ev->parent = 0;                 /* primero de esta conexion */
        g_conn_last[i].conn = ev->conn_id;
    }
    g_conn_last[i].last = ev->id;
}

void sottrace_set_slot_os(int slot, unsigned os) {
    int r = ring_of(slot);
    if (r >= 0 && r < SOTTRACE_NRINGS)
        g_slot_os[r] = (uint8_t)(os <= SOTGUARD_OS_MACOS ? os : SOTGUARD_OS_LINUX);
}

void sottrace_set_slot_conn(int slot, uint16_t conn_id) {
    int r = ring_of(slot);
    if (r >= 0 && r < SOTTRACE_NRINGS)
        g_slot_conn[r] = conn_id;
}

uint64_t sottrace_conn_chain_breaks(void) { return g_conn_chain_breaks; }

static void ring_publish(int ring_idx, sotguard_event_t *ev) {
    sottrace_ring_t *r = &g_trace_rings[ring_idx];
    stamp_causal(ring_idx, ev);         /* ANTES del fold: el id y el padre son parte de lo que la cadena protege */
    /* Aditivo: el ring general sigue recibiendo todo, sin cambios. El forense
     * recibe ademas lo que no es caudal, para que el material no dependa de
     * cuantas syscalls hizo el invitado. */
    if (!sottrace_event_is_flood(ev->type))
        forensic_publish(ring_idx, ev);
    uint64_t head = __atomic_load_n(&r->head_seq, __ATOMIC_RELAXED);
    r->chain = sottrace_chain_fold(r->chain, ev);   /* before the release-store */
    /* Antes de pisar una entrada, plegarla en el ancla de desalojo.
     *
     * Solo corre con el ring ya lleno (head >= N), o sea que hasta el primer
     * wrap no cuesta nada y chain_evicted queda en 0 -- que es exactamente el
     * valor inicial correcto para un lector que los tiene a todos. Ver el
     * comentario de chain_evicted en trace.h.
     *
     * (Ojo al escribir comentarios en castellano: tools/tidy-gate.sh cuenta
     * marcadores de trabajo pendiente por palabra completa, y la palabra
     * castellana para "everything" en mayusculas es uno de ellos. En plural no,
     * porque la S rompe el word-boundary. Escribirla en minuscula alcanza.) */
    if (head >= SOTTRACE_RING_N)
        r->chain_evicted = sottrace_chain_fold(
            r->chain_evicted, &r->entries[head & (SOTTRACE_RING_N - 1)]);
    r->entries[head & (SOTTRACE_RING_N - 1)] = *ev;   /* POD struct copy */
    g_trace_tier[ring_idx][head & (SOTTRACE_RING_N - 1)] =
        ring_idx == SOTTRACE_SYS_RING ? 0 : (uint8_t)sottrace_slot_tier(ring_idx);
    if (sottrace_event_is_critical(ev->type)) {
        r->critical_latest = *ev;
        r->critical_valid = 1;
    }
    __atomic_store_n(&r->head_seq, head + 1, __ATOMIC_RELEASE);
}

void trace_emit_enter(int slot, uint32_t synthetic_pid, uint32_t sysno,
                      const uint64_t args[6], uint64_t rip) {
    sotguard_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.pid = synthetic_pid;
    ev.type = SG_EV_SYSCALL_ENTER;
    ev.timestamp = sottrace_rdtsc();
    ev.detail.syscall.sysno = sysno;
    ev.detail.syscall.ret = 0;
    ev.detail.syscall.rip = rip;
    for (int i = 0; i < 6; ++i) ev.detail.syscall.args[i] = args ? args[i] : 0;
    ring_publish(ring_of(slot), &ev);
}

void trace_emit_exit(int slot, uint32_t synthetic_pid, uint32_t sysno,
                     int64_t ret, uint64_t rip) {
    sotguard_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.pid = synthetic_pid;
    ev.type = SG_EV_SYSCALL_EXIT;
    ev.timestamp = sottrace_rdtsc();
    ev.detail.syscall.sysno = sysno;
    ev.detail.syscall.ret = ret;
    ev.detail.syscall.rip = rip;
    ring_publish(ring_of(slot), &ev);
}

void trace_emit_tier(int slot, uint32_t synthetic_pid, uint32_t old_tier,
                     uint32_t new_tier) {
    sotguard_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.pid = synthetic_pid;
    ev.type = SG_EV_TIER_ASSIGN;
    ev.timestamp = sottrace_rdtsc();
    ev.detail.tier.old_tier = old_tier;
    ev.detail.tier.new_tier = new_tier;
    ring_publish(ring_of(slot), &ev);
}

void trace_emit_env_probe(int slot, uint32_t synthetic_pid, uint32_t rdtsc,
                          uint32_t cpuid) {
    sotguard_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.pid = synthetic_pid;
    ev.type = SG_EV_ENV_PROBE;
    ev.timestamp = sottrace_rdtsc();
    ev.detail.probe.rdtsc = rdtsc;
    ev.detail.probe.cpuid = cpuid;
    ring_publish(ring_of(slot), &ev);
}

void trace_emit_dns_tunnel(int slot, uint32_t synthetic_pid, uint32_t queries, uint32_t bytes) {
    sotguard_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.pid = synthetic_pid;
    ev.type = SG_EV_DNS_TUNNEL;
    ev.timestamp = sottrace_rdtsc();
    ev.detail.tunnel.queries = queries;
    ev.detail.tunnel.bytes = bytes;
    ring_publish(ring_of(slot), &ev);
}

void trace_emit_proc_spawn(int slot, uint32_t parent_pid, uint32_t child_pid, int synth) {
    sotguard_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.pid = parent_pid;
    ev.type = SG_EV_PROC_SPAWN;
    ev.timestamp = sottrace_rdtsc();
    ev.detail.spawn.child_pid = child_pid;
    ev.detail.spawn.synth = synth ? 1u : 0u;
    ring_publish(ring_of(slot), &ev);
}

void trace_emit_dave_prov(int slot, uint32_t synthetic_pid, uint64_t dseq, uint32_t nt_id, uint32_t pred, uint32_t objkind,
                          uint32_t status, uint64_t object, uint64_t capset, uint64_t extra, uint32_t npid, uint32_t tid, uint64_t plost) {
    sotguard_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.pid = synthetic_pid;
    ev.type = SG_EV_DAVE_PROV;
    ev.timestamp = sottrace_rdtsc();
    ev.detail.dprov.dseq = dseq;
    ev.detail.dprov.nt_id = (uint16_t)nt_id;
    ev.detail.dprov.pred = (uint8_t)pred;
    ev.detail.dprov.objkind = (uint8_t)objkind;
    ev.detail.dprov.status = status;
    ev.detail.dprov.object = object;
    ev.detail.dprov.capset = capset;
    ev.detail.dprov.extra = extra;
    ev.detail.dprov.npid = npid;
    ev.detail.dprov.tid = tid;
    ev.detail.dprov.plost = plost;
    ev.os = SOTGUARD_OS_WINDOWS;          /* la procedencia de daVE es, por definicion, de una personalidad Windows (la celda tambien lo sella) */
    ring_publish(ring_of(slot), &ev);
}

void trace_emit_lifecycle_state(int slot, uint32_t synthetic_pid,
                                uint32_t old_state, uint32_t new_state) {
    sotguard_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.pid = synthetic_pid;
    ev.type = SG_EV_LIFECYCLE_STATE;
    ev.timestamp = sottrace_rdtsc();
    ev.detail.tier.old_tier = old_state;
    ev.detail.tier.new_tier = new_state;
    ring_publish(ring_of(slot), &ev);
}

void trace_emit_canary(int slot, uint32_t synthetic_pid, const char *path) {
    sotguard_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.pid = synthetic_pid;
    ev.type = SG_EV_CANARY_READ;
    ev.timestamp = sottrace_rdtsc();
    if (path) strncpy(ev.detail.fs.path, path, sizeof(ev.detail.fs.path) - 1);
    ring_publish(ring_of(slot), &ev);
}

void trace_emit_dns(uint32_t pid, const char *domain, uint32_t ip_be) {
    sotguard_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.pid = pid;
    ev.type = SG_EV_DNS_LOOKUP;
    ev.timestamp = sottrace_rdtsc();
    if (domain) strncpy(ev.detail.dns.domain, domain, sizeof(ev.detail.dns.domain) - 1);
    ev.detail.dns.ip_be = ip_be;
    ring_publish(SOTTRACE_SYS_RING, &ev);   /* unattributed → system ring */
}

void trace_emit_accept(int slot, uint32_t synthetic_pid, uint16_t conn_id,
                       uint32_t remote_ip_be, uint16_t remote_port_be,
                       uint16_t local_port_be) {
    sotguard_event_t ev; memset(&ev, 0, sizeof(ev));
    ev.pid = synthetic_pid; ev.type = SG_EV_INBOUND_ACCEPT;
    ev.conn_id = conn_id; ev.timestamp = sottrace_rdtsc();
    ev.detail.net.ip_be = remote_ip_be;
    ev.detail.net.port_be = remote_port_be;
    ev.detail.net.pad = local_port_be;     /* reuse pad to carry the local port */
    ring_publish(ring_of(slot), &ev);
}
void trace_emit_close(int slot, uint32_t synthetic_pid, uint16_t conn_id,
                      uint64_t rx_bytes, uint64_t tx_bytes) {
    sotguard_event_t ev; memset(&ev, 0, sizeof(ev));
    ev.pid = synthetic_pid; ev.type = SG_EV_CONN_CLOSE;
    ev.conn_id = conn_id; ev.timestamp = sottrace_rdtsc();
    ev.detail.net.len = rx_bytes;              /* rx (full u64) in net.len */
    ev.detail.net.ip_be = (uint32_t)tx_bytes;  /* tx low-32 in net.ip_be (>4GB truncated · fine for canary sessions) */
    ring_publish(ring_of(slot), &ev);
}
void trace_emit_response_profile(int slot, uint16_t conn_id, uint16_t local_port, uint32_t reply_len) {
    sotguard_event_t ev; memset(&ev, 0, sizeof(ev));
    ev.type = SG_EV_RESPONSE_PROFILE_SERVED;
    ev.conn_id = conn_id; ev.timestamp = sottrace_rdtsc();
    ev.detail.net.port_be = local_port;        /* host-order local port, stored as-is */
    ev.detail.net.len = reply_len;             /* bytes served back to the adversary */
    ring_publish(ring_of(slot), &ev);
}
/* La huella del cliente SSH · por conn_id, al anillo del sistema como la cadencia (net-synth no tiene sotbox). */
void trace_emit_ssh_client(uint16_t conn_id, const uint8_t *fp, uint32_t len) {
    if (!fp || len < 80) return;
    sotguard_event_t ev; memset(&ev, 0, sizeof(ev));
    ev.type = SG_EV_SSH_CLIENT;
    ev.conn_id = conn_id; ev.timestamp = sottrace_rdtsc();
    ev.detail.sshcli.flags = fp[0];
    ev.detail.sshcli.cols  = (uint16_t)(fp[2] | (fp[3] << 8));
    ev.detail.sshcli.rows  = (uint16_t)(fp[4] | (fp[5] << 8));
    ev.detail.sshcli.dsr   = (uint16_t)(fp[6] | (fp[7] << 8));
    ev.detail.sshcli.winch = (uint16_t)(fp[8] | (fp[9] << 8));
    ev.detail.sshcli.dsrq  = (uint16_t)(fp[10] | (fp[11] << 8));
    memcpy(ev.detail.sshcli.hassh, fp + 12, 16);
    memcpy(ev.detail.sshcli.term, fp + 28, 15);
    memcpy(ev.detail.sshcli.version, fp + 44, 35);
    ring_publish(ring_of(-1), &ev);
}
/* Hito 1 · one attacker input LINE and the shape of how it was typed.  Keyed by
 * conn_id only (the cadence aggregator has no sotbox slot), so it rides the
 * system ring. */
void trace_emit_input_cadence(uint16_t conn_id, uint64_t bytes, uint64_t span_ticks,
                              uint64_t max_gap_ticks, uint64_t idle_ticks,
                              uint32_t backspaces, uint32_t flags) {
    sotguard_event_t ev; memset(&ev, 0, sizeof(ev));
    ev.type = SG_EV_INPUT_CADENCE;
    ev.conn_id = conn_id; ev.timestamp = sottrace_rdtsc();
    ev.detail.cadence.bytes = bytes;
    ev.detail.cadence.span_ticks = span_ticks;
    ev.detail.cadence.max_gap_ticks = max_gap_ticks;
    ev.detail.cadence.idle_ticks = idle_ticks;
    ev.detail.cadence.backspaces = backspaces;
    ev.detail.cadence.flags = flags;
    ring_publish(ring_of(-1), &ev);
}

void trace_emit_lateral_pivot(uint16_t conn_id, const char *target, const char *decoy) {
    sotguard_event_t ev; memset(&ev, 0, sizeof(ev));
    ev.type = SG_EV_LATERAL_PIVOT;
    ev.conn_id = conn_id; ev.timestamp = sottrace_rdtsc();
    /* one field, both ends: "10.0.4.12->debian-app-01", or just the target when
     * the pivot was refused */
    if (decoy && decoy[0])
        snprintf(ev.detail.fs.path, sizeof(ev.detail.fs.path), "%s->%s",
                 target ? target : "?", decoy);
    else
        snprintf(ev.detail.fs.path, sizeof(ev.detail.fs.path), "%s",
                 target ? target : "?");
    ev.detail.fs.bytes = (decoy && decoy[0]) ? 1 : 0;   /* 1 = landed, 0 = refused */
    ring_publish(ring_of(-1), &ev);
}

void trace_emit_canary_screenshot(int slot, uint16_t conn_id, uint32_t reply_len) {
    sotguard_event_t ev; memset(&ev, 0, sizeof(ev));
    ev.type = SG_EV_CANARY_SCREENSHOT;
    ev.conn_id = conn_id; ev.timestamp = sottrace_rdtsc();
    ev.detail.net.len = reply_len;             /* bytes of canary pixels exposed to the client */
    ring_publish(ring_of(slot), &ev);
}
void trace_emit_input_inject(int slot, uint16_t conn_id, uint32_t n_events) {
    sotguard_event_t ev; memset(&ev, 0, sizeof(ev));
    ev.type = SG_EV_INPUT_INJECT;
    ev.conn_id = conn_id; ev.timestamp = sottrace_rdtsc();
    ev.detail.net.len = n_events;              /* event count injected into the Tier-2 seat */
    ring_publish(ring_of(slot), &ev);
}
void trace_emit_forkbomb_quarantined(int slot, uint32_t synthetic_pid, uint32_t attempts) {
    sotguard_event_t ev; memset(&ev, 0, sizeof(ev));
    ev.pid = synthetic_pid; ev.type = SG_EV_FORKBOMB_QUARANTINED;
    ev.timestamp = sottrace_rdtsc();
    ev.detail.net.len = attempts;              /* cumulative fork/clone attempts at quarantine */
    ring_publish(ring_of(slot), &ev);
}
void trace_emit_isolated_write_drop(int slot, uint32_t synthetic_pid, const char *path) {
    sotguard_event_t ev; memset(&ev, 0, sizeof(ev));
    ev.pid = synthetic_pid; ev.type = SG_EV_ISOLATED_WRITE_DROP;
    ev.timestamp = sottrace_rdtsc();
    if (path) strncpy(ev.detail.fs.path, path, sizeof(ev.detail.fs.path) - 1);
    ring_publish(ring_of(slot), &ev);
}
void trace_emit_persistence(int slot, uint32_t synthetic_pid, const char *path) {
    sotguard_event_t ev; memset(&ev, 0, sizeof(ev));
    ev.pid = synthetic_pid; ev.type = SG_EV_PERSISTENCE_INSTALL;
    ev.timestamp = sottrace_rdtsc();
    if (path) strncpy(ev.detail.fs.path, path, sizeof(ev.detail.fs.path) - 1);
    ring_publish(ring_of(slot), &ev);
}

/* sottrace · P3 · a backend FS operation (open/read/write) with the resolved
 * VFS path attached. op is one of SG_EV_FS_OPEN / SG_EV_FS_READ / SG_EV_FS_WRITE.
 * Emitted from the sotfs/static backend ops (the handle carries the path);
 * read/write callers guard on cursor==0 so it fires once per open, not per
 * chunk (a 128-entry ring would otherwise lap and evict the conn's ACCEPT). */
void trace_emit_fs(int slot, uint32_t pid, uint16_t op, uint64_t bytes,
                   const char *path) {
    sotguard_event_t ev; memset(&ev, 0, sizeof(ev));
    ev.pid = pid; ev.type = op;
    ev.timestamp = sottrace_rdtsc();
    ev.detail.fs.bytes = bytes;
    if (path) strncpy(ev.detail.fs.path, path, sizeof(ev.detail.fs.path) - 1);
    ring_publish(ring_of(slot), &ev);
}

/* sottrace · P3a · a network connection event (egress CONNECT primarily; SEND/
 * RECV reserved). ip_be/port_be are network byte order (as stored on the wire /
 * in sockaddr_in); the formatter decomposes them LSB-first like the ACCEPT case.
 * conn_id is 0 for egress conns (tcp_active_open conns carry no conn_id). */
void trace_emit_net(int slot, uint32_t pid, uint16_t conn_id, uint16_t type,
                    uint32_t ip_be, uint16_t port_be, uint64_t bytes) {
    sotguard_event_t ev; memset(&ev, 0, sizeof(ev));
    ev.pid = pid; ev.type = type;
    ev.conn_id = conn_id; ev.timestamp = sottrace_rdtsc();
    ev.detail.net.ip_be = ip_be;
    ev.detail.net.port_be = port_be;
    ev.detail.net.pad = 0;
    ev.detail.net.len = bytes;
    ring_publish(ring_of(slot), &ev);
}

const sottrace_ring_t *sottrace_ring(int ring_idx) { return &g_trace_rings[ring_idx]; }
uint64_t sottrace_last_id(void) { return __atomic_load_n(&g_trace_seq, __ATOMIC_RELAXED); }
static void (*g_before_reset)(int ring_idx);
void sottrace_set_reset_hook(void (*before_reset)(int ring_idx)) { g_before_reset = before_reset; }

void sottrace_reset_slot(int slot) {
    int idx = ring_of(slot);
    if (idx == SOTTRACE_SYS_RING && (slot < 0 || slot >= SOTTRACE_MAX_SLOTS)) return;
    /* Lo que la celda anterior conto despues de la ultima pasada se perdia aca, sin aviso. */
    sottrace_drain_to_serial();
    if (g_before_reset) g_before_reset(idx);
    memset(&g_trace_rings[idx], 0, sizeof(g_trace_rings[idx]));
    g_trace_tail[idx] = 0;
}

uint32_t sottrace_peek_recent(sotguard_event_t *out, uint32_t max,
                              uint32_t *total_available) {
    uint32_t count = 0;
    uint64_t total = 0;
    if (max == 0) { if (total_available) *total_available = 0; return 0; }
    for (int rdx = 0; rdx < SOTTRACE_NRINGS; ++rdx) {
        sottrace_ring_t *r = &g_trace_rings[rdx];
        uint64_t head = __atomic_load_n(&r->head_seq, __ATOMIC_ACQUIRE);
        uint64_t used = head < SOTTRACE_RING_N ? head : SOTTRACE_RING_N;
        total += used;
        for (uint64_t s = head - used; s < head; ++s) {
            const sotguard_event_t *e = &r->entries[s & (SOTTRACE_RING_N - 1)];
            sottrace_snapshot_insert(out, max, &count, e, 0);
        }
        if (r->critical_valid) {
            sottrace_snapshot_insert(out, max, &count, &r->critical_latest, 1);
        }
    }
    if (total_available) *total_available = (uint32_t)total; /* total <= NRINGS*RING_N = 1152, fits u32 */
    return count;
}

/* Emit a serial line carrying the current TSC. The host stamps it with its own
 * wall-clock on read, giving a coarse TSC<->wall reference per boot. */
void sottrace_emit_tsc_anchor(void) {
    printf("[sottrace] tsc-anchor tsc=%llu\n", (unsigned long long)sottrace_rdtsc());
}

void sottrace_format_line(char *buf, size_t n, const sotguard_event_t *e) {
    switch (e->type) {
        case SG_EV_SYSCALL_ENTER:
            snprintf(buf, n,
                "[sottrace] tsc=%llu pid=%u ENTER sys=%u args=%llx,%llx,%llx,%llx,%llx,%llx rip=0x%llx",
                (unsigned long long)e->timestamp, e->pid, e->detail.syscall.sysno,
                (unsigned long long)e->detail.syscall.args[0],
                (unsigned long long)e->detail.syscall.args[1],
                (unsigned long long)e->detail.syscall.args[2],
                (unsigned long long)e->detail.syscall.args[3],
                (unsigned long long)e->detail.syscall.args[4],
                (unsigned long long)e->detail.syscall.args[5],
                (unsigned long long)e->detail.syscall.rip);
            break;
        case SG_EV_SYSCALL_EXIT:
            snprintf(buf, n, "[sottrace] tsc=%llu pid=%u EXIT  sys=%u ret=%lld rip=0x%llx",
                (unsigned long long)e->timestamp, e->pid, e->detail.syscall.sysno,
                (long long)e->detail.syscall.ret,
                (unsigned long long)e->detail.syscall.rip);
            break;
        case SG_EV_TIER_ASSIGN:
            snprintf(buf, n, "[sottrace] tsc=%llu pid=%u TIER  %u->%u",
                (unsigned long long)e->timestamp, e->pid,
                e->detail.tier.old_tier, e->detail.tier.new_tier);
            break;
        case SG_EV_PROC_SPAWN:
            snprintf(buf, n, "[sottrace] tsc=%llu pid=%u SPAWN child=%u%s",
                (unsigned long long)e->timestamp, e->pid, e->detail.spawn.child_pid,
                e->detail.spawn.synth ? " (fantasma)" : "");
            break;
        case SG_EV_DAVE_PROV:
            snprintf(buf, n, "[sottrace] tsc=%llu pid=%u PROV  nt=%u pred=%u obj=%llx",
                (unsigned long long)e->timestamp, e->pid, e->detail.dprov.nt_id, e->detail.dprov.pred,
                (unsigned long long)e->detail.dprov.object);
            break;
        case SG_EV_DNS_TUNNEL:
            snprintf(buf, n, "[sottrace] tsc=%llu pid=%u DNS TUNNEL CUT queries=%u bytes=%u",
                (unsigned long long)e->timestamp, e->pid, e->detail.tunnel.queries, e->detail.tunnel.bytes);
            break;
        case SG_EV_ENV_PROBE:
            snprintf(buf, n, "[sottrace] tsc=%llu pid=%u PROBE rdtsc=%u cpuid=%u",
                (unsigned long long)e->timestamp, e->pid,
                e->detail.probe.rdtsc, e->detail.probe.cpuid);
            break;
        case SG_EV_LIFECYCLE_STATE:
            snprintf(buf, n, "[sottrace] tsc=%llu pid=%u STATE  %u->%u",
                (unsigned long long)e->timestamp, e->pid,
                e->detail.tier.old_tier, e->detail.tier.new_tier);
            break;
        case SG_EV_CANARY_READ:
            snprintf(buf, n, "[sottrace] tsc=%llu pid=%u CANARY path=%s",
                (unsigned long long)e->timestamp, e->pid, e->detail.fs.path);
            break;
        case SG_EV_DNS_LOOKUP:
            snprintf(buf, n, "[sottrace] tsc=%llu pid=%u DNS   %s -> 0x%x",
                (unsigned long long)e->timestamp, e->pid,
                e->detail.dns.domain, e->detail.dns.ip_be);
            break;
        case SG_EV_INBOUND_ACCEPT: {
            uint32_t ip = e->detail.net.ip_be;
            snprintf(buf, n, "[sottrace] tsc=%llu pid=%u conn=%u ACCEPT from %u.%u.%u.%u:%u -> :%u",
                (unsigned long long)e->timestamp, e->pid, e->conn_id,
                ip&0xFF,(ip>>8)&0xFF,(ip>>16)&0xFF,(ip>>24)&0xFF,
                __builtin_bswap16(e->detail.net.port_be), __builtin_bswap16(e->detail.net.pad));
            break; }
        case SG_EV_NET_CONNECT:
        case SG_EV_NET_SEND:
        case SG_EV_NET_RECV: {
            const char *op = e->type == SG_EV_NET_CONNECT ? "CONNECT" :
                             e->type == SG_EV_NET_SEND     ? "SEND"    : "RECV";
            uint32_t ip = e->detail.net.ip_be;
            snprintf(buf, n,
                "[sottrace] tsc=%llu pid=%u NET %s %u.%u.%u.%u:%u bytes=%llu conn=%u",
                (unsigned long long)e->timestamp, e->pid, op,
                ip&0xFF,(ip>>8)&0xFF,(ip>>16)&0xFF,(ip>>24)&0xFF,
                __builtin_bswap16(e->detail.net.port_be),
                (unsigned long long)e->detail.net.len, e->conn_id);
            break; }
        case SG_EV_CONN_CLOSE:
            snprintf(buf, n, "[sottrace] tsc=%llu pid=%u conn=%u CLOSE rx=%llu tx=%u",
                (unsigned long long)e->timestamp, e->pid, e->conn_id,
                (unsigned long long)e->detail.net.len, e->detail.net.ip_be);
            break;
        case SG_EV_ISOLATED_WRITE_DROP:
            snprintf(buf, n, "[sottrace] tsc=%llu pid=%u ISOLATED_WRITE_DROP path=%s",
                (unsigned long long)e->timestamp, e->pid, e->detail.fs.path);
            break;
        case SG_EV_PERSISTENCE_INSTALL:
            snprintf(buf, n, "[sottrace] tsc=%llu pid=%u PERSISTENCE_INSTALL path=%s",
                (unsigned long long)e->timestamp, e->pid, e->detail.fs.path);
            break;
        case SG_EV_FS_OPEN:
        case SG_EV_FS_READ:
        case SG_EV_FS_WRITE: {
            const char *fop = e->type == SG_EV_FS_OPEN  ? "OPEN"  :
                              e->type == SG_EV_FS_READ   ? "READ"  : "WRITE";
            snprintf(buf, n, "[sottrace] tsc=%llu pid=%u FS %s bytes=%llu path=%s",
                (unsigned long long)e->timestamp, e->pid, fop,
                (unsigned long long)e->detail.fs.bytes, e->detail.fs.path);
            break; }
        case SG_EV_RESPONSE_PROFILE_SERVED: {
            const char *proto = e->detail.net.port_be == 80  ? "HTTP"  :
                                e->detail.net.port_be == 22  ? "SSH"   :
                                e->detail.net.port_be == 443 ? "HTTPS" : "?";
            snprintf(buf, n, "[sottrace] tsc=%llu conn=%u RESPONSE_PROFILE %s :%u served %llu bytes",
                (unsigned long long)e->timestamp, e->conn_id, proto,
                e->detail.net.port_be, (unsigned long long)e->detail.net.len);
            break; }
        case SG_EV_CANARY_SCREENSHOT:
            snprintf(buf, n, "[sottrace] tsc=%llu conn=%u CANARY_SCREENSHOT served %llu bytes",
                (unsigned long long)e->timestamp, e->conn_id,
                (unsigned long long)e->detail.net.len);
            break;
        case SG_EV_INPUT_INJECT:
            snprintf(buf, n, "[sottrace] tsc=%llu conn=%u INPUT_INJECT %llu events",
                (unsigned long long)e->timestamp, e->conn_id,
                (unsigned long long)e->detail.net.len);
            break;
        case SG_EV_FORKBOMB_QUARANTINED:
            snprintf(buf, n, "[sottrace] tsc=%llu pid=%u FORKBOMB_QUARANTINED attempts=%llu",
                (unsigned long long)e->timestamp, e->pid,
                (unsigned long long)e->detail.net.len);
            break;
        case SG_EV_LATERAL_PIVOT:
            snprintf(buf, n, "[sottrace] tsc=%llu conn=%u LATERAL_PIVOT %s (%s)",
                (unsigned long long)e->timestamp, e->conn_id, e->detail.fs.path,
                e->detail.fs.bytes ? "landed on decoy" : "refused");
            break;
        case SG_EV_SSH_CLIENT: {
            char hx[33]; for (int i = 0; i < 16; ++i) snprintf(hx + 2 * i, 3, "%02x", e->detail.sshcli.hassh[i]);
            snprintf(buf, n, "[sottrace] tsc=%llu conn=%u SSH_CLIENT %s hassh=%s term=%s %ux%u dsr=%u/%u winch=%u%s%s%s",
                (unsigned long long)e->timestamp, e->conn_id, e->detail.sshcli.version, hx, e->detail.sshcli.term,
                e->detail.sshcli.cols, e->detail.sshcli.rows, e->detail.sshcli.dsr, e->detail.sshcli.dsrq, e->detail.sshcli.winch,
                (e->detail.sshcli.flags & SOT_SSHCLI_F_PTY) ? " pty" : "", (e->detail.sshcli.flags & SOT_SSHCLI_F_EXEC) ? " exec" : "",
                (e->detail.sshcli.flags & SOT_SSHCLI_F_FINAL) ? " final" : "");
            break; }
        case SG_EV_INPUT_CADENCE:
            snprintf(buf, n, "[sottrace] tsc=%llu conn=%u INPUT_LINE bytes=%llu span=%llu "
                             "maxgap=%llu idle=%llu bs=%u flags=0x%x",
                (unsigned long long)e->timestamp, e->conn_id,
                (unsigned long long)e->detail.cadence.bytes,
                (unsigned long long)e->detail.cadence.span_ticks,
                (unsigned long long)e->detail.cadence.max_gap_ticks,
                (unsigned long long)e->detail.cadence.idle_ticks,
                e->detail.cadence.backspaces, e->detail.cadence.flags);
            break;
        default:
            snprintf(buf, n, "[sottrace] tsc=%llu pid=%u kind=%u",
                (unsigned long long)e->timestamp, e->pid, e->type);
            break;
    }
}

/* ---- structured export · NDJSON in OCSF shape -------------------------
 *
 * One JSON object per event, rendered from the SAME ring the human drain
 * reads.  No allocation, no JSON library: a cursor plus snprintf, the same
 * discipline as sottrace_format_line above.
 *
 * Mapping notes (OCSF 1.3.0 class/activity ids):
 *   File System Activity 1001 · activity 2=Read 3=Update 14=Open
 *   Network Activity     4001 · activity 1=Open 2=Close 6=Traffic
 *   DNS Activity         4003 · activity 1=Query
 *   Process Activity     1007 · activity 6=Other
 *   Detection Finding    2004 · deception state changes and containment
 * `type_uid` is class_uid*100 + activity_id, per the OCSF rule.
 * Everything sotOS-specific (tsc, conn_id, tier, syscall detail) rides in
 * `unmapped`, which is where OCSF puts vendor fields.
 */
int g_trace_json = 0;

/* El bloque `metadata` del sobre, en UN sitio: lo usan el serializador de eventos y los avisos del canal.  Un %llu: el
 * id propio (`metadata.uid`). */
#define OCSF_METADATA \
    "\"metadata\":{\"uid\":%llu,\"version\":\"1.3.0\",\"product\":{\"name\":\"sotOS\"," \
    "\"vendor_name\":\"BASE4\",\"feature\":{\"name\":\"sottrace\"}}}"

/* Un AVISO del canal de auditoria: algo que el pipe quiere decir de si mismo, no un evento del invitado.  Va como
 * JSON valido (clase 0, `sot_kind` 0) para que el flujo NDJSON sea PURO: antes el aviso de perdida y el ancla de
 * reloj salian como texto plano, y el ancla ni siquiera salia por este canal (printf a COM1), asi que quien leia solo
 * el archivo de auditoria no podia fijar la hora.  `extra` es un fragmento `,"k":v` ya formateado. */
__attribute__((format(printf, 7, 8)))
static void notice_json(char *buf, size_t n, unsigned act, const char *aname, unsigned sev, uint64_t tsc,
                        const char *extra, ...) {
    char tail[96];
    tail[0] = '\0';
    if (extra) {
        va_list ap;
        va_start(ap, extra);
        vsnprintf(tail, sizeof tail, extra, ap);
        va_end(ap);
    }
    snprintf(buf, n,
             "{\"class_uid\":0,\"class_name\":\"Base Event\",\"activity_id\":%u,\"activity_name\":\"%s\","
             "\"category_uid\":0,\"type_uid\":%u,\"severity_id\":%u," OCSF_METADATA ","
             "\"actor\":{\"process\":{\"pid\":0}},"
             "\"unmapped\":{\"tsc\":%llu,\"sot_kind\":0,\"conn_id\":0,\"parent_uid\":0%s}}",
             act, aname, act, sev, (unsigned long long)__atomic_add_fetch(&g_trace_seq, 1, __ATOMIC_RELAXED),
             (unsigned long long)tsc, tail);
}

/* Append `src` JSON-escaped, reading at most `cap` bytes of a possibly
 * unterminated fixed char array.  Truncates rather than overflowing. */
/* Cuantos bytes mide la secuencia UTF-8 BIEN FORMADA que empieza en s[i], o 0 si no lo es.  Estricta: rechaza los
 * continuadores sueltos, los largos no minimales (C0/C1, E0 80..9F, F0 80..8F), los sustitutos (U+D800..DFFF) y lo
 * que pase de U+10FFFF -- que es lo que RFC 3629 llama no valido, y lo que un parser estricto va a rechazar. */
static size_t j_u8len(const unsigned char *s, size_t i, size_t cap) {
    unsigned char c = s[i];
    size_t need, k;
    uint32_t cp;
    if (c < 0x80) return 1;
    if      (c >= 0xC2 && c <= 0xDF) { need = 2; cp = c & 0x1Fu; }
    else if (c >= 0xE0 && c <= 0xEF) { need = 3; cp = c & 0x0Fu; }
    else if (c >= 0xF0 && c <= 0xF4) { need = 4; cp = c & 0x07u; }
    else return 0;
    if (i + need > cap) return 0;
    for (k = 1; k < need; ++k) {
        if ((s[i + k] & 0xC0u) != 0x80u) return 0;      /* incluye el NUL: 0x00 & 0xC0 != 0x80 */
        cp = (cp << 6) | (s[i + k] & 0x3Fu);
    }
    if (need == 3 && (cp < 0x800u || (cp >= 0xD800u && cp <= 0xDFFFu))) return 0;
    if (need == 4 && (cp < 0x10000u || cp > 0x10FFFFu)) return 0;
    return need;
}

/* Append `src` as the BODY of a JSON string (no surrounding quotes), reading at most `cap` bytes of a possibly
 * unterminated fixed char array.  Truncates rather than overflowing.
 *
 * Lo que sale es SIEMPRE un string JSON valido Y UTF-8 valido, sea lo que sea que el atacante haya puesto en un
 * nombre de archivo o de dominio: comillas, barras y bytes de control se escapan; una secuencia UTF-8 bien formada
 * pasa tal cual (un archivo llamado «café» se lee «café», no mojibake); y un byte que NO forma UTF-8 valido --
 * legal en Linux, y lo primero que prueba quien quiere romper un parser -- sale como U+FFFD.  Se pierde el valor
 * del byte; a cambio la linea nunca deja de ser JSON.  El peor caso por byte de entrada son 6 bytes de salida
 * (`\u0001`, `\ufffd`), el mismo que ya cubria SOTTRACE_JSON_LINE_MAX. */
static void j_str(char *buf, size_t n, size_t *off, const char *src, size_t cap) {
    const unsigned char *u = (const unsigned char *)src;
    size_t i = 0;
    while (i < cap && u[i]) {
        unsigned char c = u[i];
        char esc[8];
        const char *rep = esc;
        size_t rl, adv = 1;
        if (c == '"')       { rep = "\\\""; rl = 2; }
        else if (c == '\\') { rep = "\\\\"; rl = 2; }
        else if (c < 0x20 || c == 0x7F) {
            int w = snprintf(esc, sizeof(esc), "\\u%04x", c);
            rl = (w > 0) ? (size_t)w : 0;
        } else if (c < 0x80) { esc[0] = (char)c; rl = 1; }
        else {
            size_t l = j_u8len(u, i, cap);
            if (l) { rep = src + i; rl = l; adv = l; }
            else   { rep = "\\ufffd"; rl = 6; }         /* un byte suelto: no es UTF-8 */
        }
        if (rl == 0 || *off + rl + 1 >= n) return;   /* leave room for the NUL */
        memcpy(buf + *off, rep, rl);
        *off += rl;
        buf[*off] = '\0';
        i += adv;
    }
}

/* printf-append at the cursor; silently stops once the buffer is full. */
static void j_add(char *buf, size_t n, size_t *off, const char *fmt, ...) {
    if (*off + 1 >= n) return;
    va_list ap;
    va_start(ap, fmt);
    int w = vsnprintf(buf + *off, n - *off, fmt, ap);
    va_end(ap);
    if (w < 0) return;
    *off = ((size_t)w >= n - *off) ? n - 1 : *off + (size_t)w;
}

/* "1.2.3.4" from the little-endian-stored network-order word the text
 * formatter above also decodes byte-by-byte. */
static void j_ip(char *buf, size_t n, size_t *off, uint32_t ip) {
    j_add(buf, n, off, "%u.%u.%u.%u",
          ip & 0xFF, (ip >> 8) & 0xFF, (ip >> 16) & 0xFF, (ip >> 24) & 0xFF);
}

void sottrace_format_json(char *buf, size_t n, const sotguard_event_t *e) {
    if (!buf || n == 0) return;
    buf[0] = '\0';
    if (!e) return;
    size_t off = 0;

    uint32_t cls = 1007, act = 6, sev = 1;
    const char *cname = "Process Activity", *aname = "Other";

    switch (e->type) {
        case SG_EV_FS_OPEN:
            cls = 1001; cname = "File System Activity"; act = 14; aname = "Open"; break;
        case SG_EV_FS_READ:
            cls = 1001; cname = "File System Activity"; act = 2;  aname = "Read"; break;
        case SG_EV_FS_WRITE:
        case SG_EV_PACKAGE_INSTALL:
            cls = 1001; cname = "File System Activity"; act = 3;  aname = "Update"; break;
        case SG_EV_CANARY_READ:
            cls = 1001; cname = "File System Activity"; act = 2;  aname = "Read"; sev = 4; break;
        case SG_EV_ISOLATED_WRITE_DROP:
            cls = 1001; cname = "File System Activity"; act = 3;  aname = "Update"; sev = 3; break;
        case SG_EV_PERSISTENCE_INSTALL:
            cls = 1001; cname = "File System Activity"; act = 3;  aname = "Update"; sev = 4; break;
        case SG_EV_NET_CONNECT:
            cls = 4001; cname = "Network Activity"; act = 1; aname = "Open"; sev = 2; break;
        case SG_EV_INBOUND_ACCEPT:
            cls = 4001; cname = "Network Activity"; act = 1; aname = "Open"; sev = 2; break;
        case SG_EV_CONN_CLOSE:
            cls = 4001; cname = "Network Activity"; act = 2; aname = "Close"; break;
        case SG_EV_NET_SEND:
        case SG_EV_NET_RECV:
        case SG_EV_RESPONSE_PROFILE_SERVED:
        case SG_EV_CANARY_SCREENSHOT:
        case SG_EV_INPUT_INJECT:
            cls = 4001; cname = "Network Activity"; act = 6; aname = "Traffic"; break;
        case SG_EV_DNS_LOOKUP:
            cls = 4003; cname = "DNS Activity"; act = 1; aname = "Query"; sev = 2; break;
        case SG_EV_TIER_ASSIGN:
            cls = 2004; cname = "Detection Finding"; act = 1; aname = "Create";
            sev = e->detail.tier.new_tier >= 2 ? 4 : 2; break;
        case SG_EV_FORKBOMB_QUARANTINED:
            cls = 2004; cname = "Detection Finding"; act = 1; aname = "Create"; sev = 4; break;
        case SG_EV_DNS_TUNNEL:
            cls = 2004; cname = "Detection Finding"; act = 1; aname = "Create"; sev = 4; break;
        case SG_EV_LATERAL_PIVOT:
            /* this one IS a finding, not raw input: someone tried to move
             * sideways, which is a stage of an intrusion, not a measurement */
            cls = 2004; cname = "Detection Finding"; act = 1; aname = "Create"; sev = 4; break;
        case SG_EV_ENV_PROBE:
            /* Tambien es un HALLAZGO, no una medicion: preguntarle al procesador si hay un hipervisor no es algo
             * que haga una carga de trabajo normal.  Severidad alta siempre -- el valor de la senal no esta en
             * CUANTAS veces pregunto sino en QUE pregunto. */
            cls = 2004; cname = "Detection Finding"; act = 1; aname = "Create"; sev = 4; break;
        case SG_EV_PROC_SPAWN:
            /* Process Activity / Launch: el estandar de OCSF para «un proceso lanzo otro».  El hijo va en `process.pid`, el padre en `actor.process.pid`. */
            cls = 1007; cname = "Process Activity"; act = 1; aname = "Launch"; sev = 1; break;
        case SG_EV_DAVE_PROV:
            /* OCSF no tiene una clase para «un sujeto actuo sobre un objeto» a este nivel; forzarla en Process Activity o File System Activity
             * describiria mal acciones sobre handles, mapas de memoria y STOs.  Base Event es el hogar honesto (como INPUT_CADENCE): el sobre sigue valido
             * y los campos de procedencia van en `unmapped`, donde OCSF pone los del fabricante. */
            cls = 0; cname = "Base Event"; act = 4; aname = "Provenance"; sev = 1; break;
        case SG_EV_SSH_CLIENT:
            /* Como la cadencia: la ENTRADA del clasificador, no un hallazgo.  Base Event y los campos en su bloque propio. */
            /* actividad propia: en OCSF un numero nombra una sola cosa, y el 1 de Base Event es la linea tecleada */
            cls = 0; cname = "Base Event"; act = 5; aname = "SSH Client"; sev = 1; break;
        case SG_EV_INPUT_CADENCE:
            /* OCSF has no class for "the shape of how a line was typed", and
             * forcing it into Network Activity would misdescribe it.  Base Event
             * (class_uid 0) is the honest home: the envelope stays valid and the
             * features ride in `unmapped`, where vendor fields belong.  It is not
             * a Detection Finding either — the classifier downstream makes the
             * finding; this is only its input. */
            cls = 0; cname = "Base Event"; act = 1; aname = "Input Line"; sev = 1; break;
        default: break;
    }

    j_add(buf, n, &off,
          "{\"class_uid\":%u,\"class_name\":\"%s\","
          "\"activity_id\":%u,\"activity_name\":\"%s\","
          "\"category_uid\":%u,\"type_uid\":%u,\"severity_id\":%u,"
          OCSF_METADATA ","
          "\"actor\":{\"process\":{\"pid\":%u}},"
          /* La personalidad es el SO que la celda afirma ser, en el campo estandar de OCSF (`device.os.type_id`): Windows 100, Linux 200, macOS 300. */
          "\"device\":{\"os\":{\"type_id\":%u}}",
          cls, cname, act, aname, cls / 1000, cls * 100 + act, sev,
          (unsigned long long)e->id, e->pid,
          e->os == SOTGUARD_OS_WINDOWS ? 100u : e->os == SOTGUARD_OS_MACOS ? 300u : 200u);

    switch (e->type) {
        case SG_EV_FS_OPEN: case SG_EV_FS_READ: case SG_EV_FS_WRITE:
        case SG_EV_CANARY_READ: case SG_EV_ISOLATED_WRITE_DROP:
        case SG_EV_PERSISTENCE_INSTALL: case SG_EV_PACKAGE_INSTALL:
            j_add(buf, n, &off, ",\"file\":{\"type_id\":1,\"path\":\"");
            j_str(buf, n, &off, e->detail.fs.path, sizeof(e->detail.fs.path));
            j_add(buf, n, &off, "\"},\"count\":%llu",
                  (unsigned long long)e->detail.fs.bytes);
            /* the attacker's write landed in the per-session overlay, not on
             * the base image — OCSF action_id 2 = Denied says that plainly */
            if (e->type == SG_EV_ISOLATED_WRITE_DROP)
                j_add(buf, n, &off, ",\"action_id\":2,\"action\":\"Denied\"");
            else
                j_add(buf, n, &off, ",\"action_id\":1,\"action\":\"Allowed\"");
            break;
        case SG_EV_NET_CONNECT: case SG_EV_NET_SEND: case SG_EV_NET_RECV:
            j_add(buf, n, &off, ",\"dst_endpoint\":{\"ip\":\"");
            j_ip(buf, n, &off, e->detail.net.ip_be);
            j_add(buf, n, &off, "\",\"port\":%u},"
                  "\"connection_info\":{\"direction_id\":2,\"direction\":\"Outbound\"},"
                  "\"traffic\":{\"bytes\":%llu}",
                  __builtin_bswap16(e->detail.net.port_be),
                  (unsigned long long)e->detail.net.len);
            break;
        case SG_EV_INBOUND_ACCEPT:
            j_add(buf, n, &off, ",\"src_endpoint\":{\"ip\":\"");
            j_ip(buf, n, &off, e->detail.net.ip_be);
            j_add(buf, n, &off, "\",\"port\":%u},\"dst_endpoint\":{\"port\":%u},"
                  "\"connection_info\":{\"direction_id\":1,\"direction\":\"Inbound\"}",
                  __builtin_bswap16(e->detail.net.port_be),
                  __builtin_bswap16(e->detail.net.pad));
            break;
        case SG_EV_CONN_CLOSE:
            j_add(buf, n, &off, ",\"traffic\":{\"bytes_in\":%llu,\"bytes_out\":%u}",
                  (unsigned long long)e->detail.net.len, e->detail.net.ip_be);
            break;
        case SG_EV_DNS_LOOKUP:
            j_add(buf, n, &off, ",\"query\":{\"hostname\":\"");
            j_str(buf, n, &off, e->detail.dns.domain, sizeof(e->detail.dns.domain));
            j_add(buf, n, &off, "\"},\"answers\":[{\"rdata\":\"");
            j_ip(buf, n, &off, e->detail.dns.ip_be);
            j_add(buf, n, &off, "\"}]");
            break;
        case SG_EV_TIER_ASSIGN:
            j_add(buf, n, &off,
                  ",\"finding_info\":{\"title\":\"deception tier %u->%u\","
                  "\"types\":[\"deception-tier\"]}",
                  e->detail.tier.old_tier, e->detail.tier.new_tier);
            break;
        case SG_EV_FORKBOMB_QUARANTINED:
            j_add(buf, n, &off,
                  ",\"finding_info\":{\"title\":\"fork bomb quarantined\","
                  "\"types\":[\"resource-abuse\"]}");
            break;
        case SG_EV_DNS_TUNNEL:
            j_add(buf, n, &off, ",\"finding_info\":{\"title\":\"DNS tunnel cut: %u queries, %u bytes\",\"types\":[\"data-exfiltration\"]}",
                  e->detail.tunnel.queries, e->detail.tunnel.bytes);
            break;
        case SG_EV_PROC_SPAWN:
            j_add(buf, n, &off, ",\"process\":{\"pid\":%u}", e->detail.spawn.child_pid);
            break;
        case SG_EV_ENV_PROBE:
            /* Las dos cuentas van en el cuerpo del hallazgo y tambien crudas en `unmapped`: el titulo es para que
             * un analista lo lea de un vistazo, los numeros son para que una regla los compare. */
            j_add(buf, n, &off,
                  ",\"finding_info\":{\"title\":\"hypervisor probing: %u rdtsc, %u cpuid\","
                  "\"types\":[\"sandbox-evasion\"]}",
                  e->detail.probe.rdtsc, e->detail.probe.cpuid);
            break;
        case SG_EV_SYSCALL_ENTER:
            j_add(buf, n, &off, ",\"syscall\":{\"nr\":%u,\"args\":["
                  "%llu,%llu,%llu,%llu,%llu,%llu],\"rip\":%llu}",
                  e->detail.syscall.sysno,
                  (unsigned long long)e->detail.syscall.args[0],
                  (unsigned long long)e->detail.syscall.args[1],
                  (unsigned long long)e->detail.syscall.args[2],
                  (unsigned long long)e->detail.syscall.args[3],
                  (unsigned long long)e->detail.syscall.args[4],
                  (unsigned long long)e->detail.syscall.args[5],
                  (unsigned long long)e->detail.syscall.rip);
            break;
        case SG_EV_SYSCALL_EXIT:
            j_add(buf, n, &off, ",\"syscall\":{\"nr\":%u,\"ret\":%lld,\"rip\":%llu}",
                  e->detail.syscall.sysno, (long long)e->detail.syscall.ret,
                  (unsigned long long)e->detail.syscall.rip);
            break;
        case SG_EV_LATERAL_PIVOT:
            /* El destino y si «aterrizo» van en `unmapped`, no aca: antes salian como claves de PRIMER NIVEL
             * (`unmapped_target`, `landed`), que no son OCSF y ensuciaban el sobre justo donde ya existe el
             * bloque para los campos de fabricante.  Se movieron ANTES de congelar el esquema v1 porque no las
             * leia nadie (se busco en todo el arbol) y despues de congelarlo habria costado un v2. */
            j_add(buf, n, &off, ",\"finding_info\":{\"title\":\"lateral movement attempt\","
                  "\"types\":[\"lateral-movement\"]}");
            break;
        case SG_EV_SSH_CLIENT: {
            char hx[33]; for (int i = 0; i < 16; ++i) snprintf(hx + 2 * i, 3, "%02x", e->detail.sshcli.hassh[i]);
            char ver[40], term[18]; size_t k = 0;
            /* la version y el TERM los eligio el cliente: solo imprimibles, sin comillas ni barras (van dentro de una cadena JSON) */
            for (size_t i = 0; i < sizeof e->detail.sshcli.version && e->detail.sshcli.version[i] && k < sizeof ver - 1; ++i) {
                char ch = e->detail.sshcli.version[i]; ver[k++] = (ch >= 0x20 && ch < 0x7f && ch != '"' && ch != '\\') ? ch : '?'; }
            ver[k] = 0; k = 0;
            for (size_t i = 0; i < sizeof e->detail.sshcli.term && e->detail.sshcli.term[i] && k < sizeof term - 1; ++i) {
                char ch = e->detail.sshcli.term[i]; term[k++] = (ch >= 0x20 && ch < 0x7f && ch != '"' && ch != '\\') ? ch : '?'; }
            term[k] = 0;
            j_add(buf, n, &off,
                  ",\"ssh_client\":{\"version\":\"%s\",\"hassh\":\"%s\",\"term\":\"%s\",\"cols\":%u,\"rows\":%u,"
                  "\"dsr_replies\":%u,\"dsr_queries\":%u,\"window_changes\":%u,\"pty\":%s,\"exec\":%s,\"final\":%s}",
                  ver, hx, term, e->detail.sshcli.cols, e->detail.sshcli.rows, e->detail.sshcli.dsr, e->detail.sshcli.dsrq, e->detail.sshcli.winch,
                  (e->detail.sshcli.flags & SOT_SSHCLI_F_PTY) ? "true" : "false",
                  (e->detail.sshcli.flags & SOT_SSHCLI_F_EXEC) ? "true" : "false",
                  (e->detail.sshcli.flags & SOT_SSHCLI_F_FINAL) ? "true" : "false");
            break; }
        case SG_EV_INPUT_CADENCE:
            /* raw ticks: a ratio of two is TSC-frequency independent, so the
             * classifier needs no calibration (see include/sottrace/cadence.h) */
            j_add(buf, n, &off,
                  ",\"cadence\":{\"bytes\":%llu,\"span_ticks\":%llu,"
                  "\"max_gap_ticks\":%llu,\"idle_ticks\":%llu,"
                  "\"backspaces\":%u,\"line_end\":%s,\"sample\":\"%s\"}",
                  (unsigned long long)e->detail.cadence.bytes,
                  (unsigned long long)e->detail.cadence.span_ticks,
                  (unsigned long long)e->detail.cadence.max_gap_ticks,
                  (unsigned long long)e->detail.cadence.idle_ticks,
                  e->detail.cadence.backspaces,
                  (e->detail.cadence.flags & SOT_CAD_F_LINE_END) ? "true" : "false",
                  /* which clock the sample came off — they are NOT comparable */
                  (e->detail.cadence.flags & SOT_CAD_F_SEGMENT) ? "arrival" : "consumption");
            break;
        default: break;
    }

    /* vendor block: the monotonic TSC (see the header on why no OCSF `time`),
     * the raw sotOS event kind, and the connection it belongs to. */
    /* `parent_uid` va en `unmapped` y no en una clave OCSF: OCSF no tiene causalidad evento-a-evento (su
     * `metadata.correlation_uid` agrupa, no ordena), y forzarla en un campo que significa otra cosa seria describir
     * mal el dato.  `metadata.uid` si es estandar y es el id propio.  parent 0 = sin padre. */
    j_add(buf, n, &off, ",\"unmapped\":{\"tsc\":%llu,\"sot_kind\":%u,\"conn_id\":%u,\"parent_uid\":%llu",
          (unsigned long long)e->timestamp, e->type, e->conn_id,
          (unsigned long long)e->parent);
    if (e->type == SG_EV_TIER_ASSIGN || e->type == SG_EV_LIFECYCLE_STATE)
        j_add(buf, n, &off, ",\"old\":%u,\"new\":%u",
              e->detail.tier.old_tier, e->detail.tier.new_tier);
    if (e->type == SG_EV_CANARY_READ)
        j_add(buf, n, &off, ",\"honeytoken\":true");
    if (e->type == SG_EV_PERSISTENCE_INSTALL)
        j_add(buf, n, &off, ",\"contained\":true");
    if (e->type == SG_EV_LATERAL_PIVOT) {
        j_add(buf, n, &off, ",\"target\":\"");
        j_str(buf, n, &off, e->detail.fs.path, sizeof(e->detail.fs.path));
        j_add(buf, n, &off, "\",\"landed\":%s", e->detail.fs.bytes ? "true" : "false");
    }
    if (e->type == SG_EV_PROC_SPAWN)
        j_add(buf, n, &off, ",\"synth\":%s", e->detail.spawn.synth ? "true" : "false");
    if (e->type == SG_EV_DAVE_PROV)
        /* Sujeto-predicado-objeto de daVE, crudo.  `object` es un handle, un id de STO, el hash de un camino (el texto no entra) o una direccion segun
         * `objk`; `capset` es el id (ranura+generacion) del conjunto de capabilities, no su contenido. */
        j_add(buf, n, &off, ",\"dseq\":%llu,\"nt\":%u,\"pred\":%u,\"objk\":%u,\"status\":%u,\"object\":%llu,\"capset\":%llu,\"extra\":%llu,\"npid\":%u,\"tid\":%u,\"plost\":%llu",
              (unsigned long long)e->detail.dprov.dseq, (unsigned)e->detail.dprov.nt_id, (unsigned)e->detail.dprov.pred,
              (unsigned)e->detail.dprov.objkind, e->detail.dprov.status, (unsigned long long)e->detail.dprov.object,
              (unsigned long long)e->detail.dprov.capset, (unsigned long long)e->detail.dprov.extra, e->detail.dprov.npid,
              e->detail.dprov.tid, (unsigned long long)e->detail.dprov.plost);
    if (e->type == SG_EV_DNS_TUNNEL)
        j_add(buf, n, &off, ",\"dns_queries\":%u,\"dns_bytes\":%u", e->detail.tunnel.queries, e->detail.tunnel.bytes);
    if (e->type == SG_EV_ENV_PROBE)
        /* Crudas, ademas del titulo del hallazgo · una regla compara numeros, no texto. */
        j_add(buf, n, &off, ",\"probe_rdtsc\":%u,\"probe_cpuid\":%u",
              e->detail.probe.rdtsc, e->detail.probe.cpuid);
    j_add(buf, n, &off, "}}");
}

/* v2.8 · the DECEPTION MONITOR view: a clean, severity-tagged one-liner per
 * forensic event (no raw tsc/hex), for the operator `watch` dashboard rendered
 * to the framebuffer.  Sets buf[0]='\0' for events not worth surfacing.
 *
 * v2.9 · ANSI-colored by severity (the console_fb framebuffer parses SGR), so
 * the live monitor reads as a threat feed: RED = attacker hit something it
 * shouldn't (containment / C2 / isolation), YELLOW = bait taken (canary /
 * honey), CYAN = recon (fs/dns), GREEN = a new inbound connection.  Only the FB
 * sink consumes this formatter, so the codes never reach the serial. */
#define DASH_RED    "\033[91m"   /* bright red · contained / C2 / isolated      */
#define DASH_YELLOW "\033[33m"   /* bait taken · canary read / honey served     */
#define DASH_CYAN   "\033[36m"   /* recon · fs open/read, dns                    */
#define DASH_GREEN  "\033[32m"   /* a new attacker connection                    */
#define DASH_RST    "\033[0m"
void sottrace_format_dashboard_line(char *buf, size_t n, const sotguard_event_t *e) {
    switch (e->type) {
        case SG_EV_CANARY_READ:
            snprintf(buf, n, DASH_YELLOW "  CANARY READ    pid=%-3u %s" DASH_RST, e->pid, e->detail.fs.path);
            break;
        case SG_EV_ISOLATED_WRITE_DROP:
            snprintf(buf, n, DASH_RED "  CONTAINED      pid=%-3u write denied: %s" DASH_RST, e->pid, e->detail.fs.path);
            break;
        case SG_EV_PERSISTENCE_INSTALL:
            snprintf(buf, n, DASH_RED "  PERSIST        pid=%-3u install contained: %s" DASH_RST, e->pid, e->detail.fs.path);
            break;
        case SG_EV_TIER_ASSIGN:
            snprintf(buf, n, "%s  TIER           pid=%-3u %u -> %u%s" DASH_RST,
                     e->detail.tier.new_tier >= 2 ? DASH_RED : DASH_CYAN, e->pid,
                     e->detail.tier.old_tier, e->detail.tier.new_tier,
                     e->detail.tier.new_tier >= 2 ? "  (ISOLATED)" : "");
            break;
        case SG_EV_LIFECYCLE_STATE:
            snprintf(buf, n, DASH_CYAN "  LIFECYCLE     pid=%-3u state %u -> %u" DASH_RST,
                     e->pid, e->detail.tier.old_tier, e->detail.tier.new_tier);
            break;
        case SG_EV_INBOUND_ACCEPT: {
            uint32_t ip = e->detail.net.ip_be;
            snprintf(buf, n, DASH_GREEN "  INBOUND        conn=%-2u %u.%u.%u.%u:%u -> :%u" DASH_RST, e->conn_id,
                     ip & 0xFF, (ip >> 8) & 0xFF, (ip >> 16) & 0xFF, (ip >> 24) & 0xFF,
                     __builtin_bswap16(e->detail.net.port_be), __builtin_bswap16(e->detail.net.pad));
            break; }
        case SG_EV_FS_OPEN:
            snprintf(buf, n, DASH_CYAN "  RECON open     pid=%-3u %s" DASH_RST, e->pid, e->detail.fs.path);
            break;
        case SG_EV_FS_READ:
            snprintf(buf, n, DASH_CYAN "  RECON read     pid=%-3u %s (%llu B)" DASH_RST, e->pid,
                     e->detail.fs.path, (unsigned long long)e->detail.fs.bytes);
            break;
        case SG_EV_FS_WRITE:
            snprintf(buf, n, DASH_YELLOW "  WRITE          pid=%-3u %s (%llu B)" DASH_RST, e->pid,
                     e->detail.fs.path, (unsigned long long)e->detail.fs.bytes);
            break;
        case SG_EV_DNS_LOOKUP:
            snprintf(buf, n, DASH_CYAN "  DNS            pid=%-3u %s" DASH_RST, e->pid, e->detail.dns.domain);
            break;
        case SG_EV_NET_CONNECT: {
            uint32_t ip = e->detail.net.ip_be;
            snprintf(buf, n, DASH_RED "  EGRESS (C2?)   pid=%-3u %u.%u.%u.%u:%u" DASH_RST, e->pid,
                     ip & 0xFF, (ip >> 8) & 0xFF, (ip >> 16) & 0xFF, (ip >> 24) & 0xFF,
                     __builtin_bswap16(e->detail.net.port_be));
            break; }
        /* SG_EV_RESPONSE_PROFILE_SERVED + SG_EV_CONN_CLOSE are transport, not
         * attacker actions (every SSH keystroke echo is a tiny response) — they'd
         * flood the monitor, so they fall through to the default (not surfaced). */
        case SG_EV_CANARY_SCREENSHOT:
            snprintf(buf, n, DASH_YELLOW "  HONEY SCREEN   conn=%-2u served %llu B" DASH_RST, e->conn_id,
                     (unsigned long long)e->detail.net.len);
            break;
        case SG_EV_INPUT_INJECT:
            snprintf(buf, n, DASH_CYAN "  INPUT INJECT   conn=%-2u %llu events" DASH_RST, e->conn_id,
                     (unsigned long long)e->detail.net.len);
            break;
        case SG_EV_DNS_TUNNEL:
            snprintf(buf, n, DASH_RED "  DNS TUNNEL     pid=%-3u cut after %u queries, %u B" DASH_RST,
                     e->pid, e->detail.tunnel.queries, e->detail.tunnel.bytes);
            break;
        case SG_EV_FORKBOMB_QUARANTINED:
            snprintf(buf, n, DASH_RED "  FORKBOMB       pid=%-3u quarantined (%llu attempts)" DASH_RST,
                     e->pid, (unsigned long long)e->detail.net.len);
            break;
        default:
            if (n) buf[0] = '\0';   /* syscall flood / unknown → not surfaced */
            break;
    }
}

/* ANCLA DE RELOJ por el canal de auditoria.  El host sella cada evento con SU reloj (la verdad autoritativa: el TSC
 * del invitado se manipula a proposito), y para estimar CUANDO paso un evento -- no cuando llego -- necesita pares
 * (tsc, hora del host).  Hasta aca el ancla era un printf a COM1 emitido DOS veces por boot: medido, el archivo de
 * auditoria (COM2) no traia ninguna, asi que el consejo de `just sensor` («stamp it with wall-clock») no podia
 * funcionar, y en una corrida de 60 minutos dos anclas dejan el ajuste flojo.  Ahora sale una al encender el export
 * y despues cada 2^35 ticks (~11 s a 3 GHz).
 *
 * MEDIDO, y por eso no es cada 3 s como fue la primera vez: con 2^33 el gate de NDJSON paso de 337 a 386 lineas, o sea 49
 * anclas = ~12% de un canal casi ocioso.  El TSC es lineal e invariante, asi que lo que mejora el ajuste es la LONGITUD
 * de la linea de base, no la densidad de puntos: cada ~11 s son ~330 B (~30 B/s), nada frente a una sesion activa. */
#define SOTTRACE_ANCHOR_TICKS (1ULL << 35)
static uint64_t g_anchor_last;
static void sottrace_anchor_json(void) {
    uint64_t now = sottrace_rdtsc();
    if (g_anchor_last != 0 && now - g_anchor_last < SOTTRACE_ANCHOR_TICKS) return;
    g_anchor_last = now;
    char a[SOTTRACE_JSON_LINE_MAX];
    notice_json(a, sizeof a, 3, "Clock Anchor", 1, now, NULL);
    sottrace_emit_line(a);
}

void sottrace_drain_to_serial(void) {
    if (!g_trace_live) return;
    if (g_trace_json) sottrace_anchor_json();
    /* text ENTER worst-case ~201 chars; the JSON envelope plus an escaped 64-byte path runs far longer, so size for
     * the wider of the two -- and for the JSON one MEASURED, not guessed: ver SOTTRACE_JSON_LINE_MAX. */
    char line[SOTTRACE_JSON_LINE_MAX];
    for (int rdx = 0; rdx < SOTTRACE_NRINGS; ++rdx) {
        sottrace_ring_t *r = &g_trace_rings[rdx];
        uint64_t head = __atomic_load_n(&r->head_seq, __ATOMIC_ACQUIRE);
        uint64_t *tail = &g_trace_tail[rdx];
        if (*tail > head) { *tail = head; continue; }
        uint64_t lag = head - *tail;
        if (lag > SOTTRACE_RING_N) {
            /* consumer lapped · snap to the freshest N and report the drop */
            uint64_t dropped = lag - SOTTRACE_RING_N;
            char lost[SOTTRACE_JSON_LINE_MAX];
            if (g_trace_json) {
                /* En modo JSON el aviso de perdida TAMBIEN es JSON. Antes salia como texto plano
                 * («[sottrace] (lost N events on ring R)») dentro del flujo NDJSON: justo la linea que dice que se
                 * perdieron eventos no parseaba.  Es un aviso del CANAL (clase 0, actividad 2), no un hallazgo. */
                notice_json(lost, sizeof lost, 2, "Events Lost", 3, sottrace_rdtsc(),
                            ",\"lost\":%llu,\"ring\":%d", (unsigned long long)dropped, rdx);
            } else {
                snprintf(lost, sizeof(lost), "[sottrace] (lost %llu events on ring %d)",
                         (unsigned long long)dropped, rdx);
            }
            sottrace_emit_line(lost);
            *tail = head - SOTTRACE_RING_N;
        }
        while (*tail < head) {
            const sotguard_event_t *e = &r->entries[*tail & (SOTTRACE_RING_N - 1)];
            /* live drain emits only forensic events — skip the per-syscall flood
             * (it would swamp the serial and stall the boot demo). `sottrace
             * recent` still shows ENTER/EXIT from the snapshot path. */
            if (e->type == SG_EV_SYSCALL_ENTER || e->type == SG_EV_SYSCALL_EXIT) {
                (*tail)++;
                continue;
            }
            /* La procedencia de daVE sale en el flujo JSON (Fase 3), no en el texto: es una por llamada NT y el texto va a la consola compartida (COM1), donde
             * se mezclaba, caracter a caracter, con la salida de un PE.  Sigue en el anillo (`sottrace recent`). */
            if (e->type == SG_EV_DAVE_PROV && !g_trace_json) {
                (*tail)++;
                continue;
            }
            /* quiet (operator `watch`): the per-keystroke SSH response-profile +
             * conn-close are transport noise — skip the raw serial line for them
             * (they are already dropped from the dashboard).  The structured
             * export keeps them: its digest already left the machine
             * (sottrace/commit.h), and a missing line reads as a removed one. */
            int noisy = !g_trace_json && (e->type == SG_EV_RESPONSE_PROFILE_SERVED || e->type == SG_EV_CONN_CLOSE);
            if (!(g_orch_quiet && noisy)) {
                if (g_trace_json) sottrace_format_json(line, sizeof(line), e);
                else              sottrace_format_line(line, sizeof(line), e);
                sottrace_emit_line(line); /* COM1 printf by default · COM2 sink when registered */
            }
            /* v2.8 · the operator `watch` dashboard: render the clean tagged view
             * to the framebuffer (GTK window) via the registered sink, so the
             * operator sees the attacker's actions live without the raw tsc/hex. */
            if (g_trace_to_fb && g_trace_fb_sink) {
                char dl[160];
                sottrace_format_dashboard_line(dl, sizeof(dl), e);
                if (dl[0]) g_trace_fb_sink(dl);
            }
            (*tail)++;
        }
    }
}

static int graph_put(char *out, size_t cap, size_t *used, uint32_t pid,
                     int tier, const char *op, uint64_t bytes, const char *path) {
    char line[160];
    int ln = snprintf(line, sizeof(line),
        "G pid=%u tier=%d op=%s bytes=%llu path=%s\n",
        pid, tier, op, (unsigned long long)bytes, path);
    if (ln < 0) return 0;
    if (*used + (size_t)ln >= cap) return -1;          /* leave room for NUL */
    memcpy(out + *used, line, (size_t)ln);
    *used += (size_t)ln;
    return 0;
}

static const char *graph_op_name(uint16_t type) {
    switch (type) {
    case SG_EV_FS_OPEN:             return "OPEN";
    case SG_EV_FS_READ:             return "READ";
    case SG_EV_FS_WRITE:            return "WRITE";
    case SG_EV_CANARY_READ:         return "CANARY";
    case SG_EV_ISOLATED_WRITE_DROP: return "CONTAINED";
    default:                        return NULL;
    }
}

/* Process->file graph, one "G pid= tier= op= bytes= path=" line per edge
 * (the format tools/sottrace_graph.py parses).
 *
 * all != 0: the raw dump, one line per FS_OPEN/READ/WRITE event, newest-first,
 * system ring included.
 *
 * all == 0 (what the operator sees): only the sotboxes (pid != 0), one line per
 * (pid, op, path) with the bytes summed, oldest-first, plus the canary reads and
 * the contained writes.  OPEN only survives where nothing else touched that
 * file (an exec).  Measured on the Arsenal take: the raw dump was 26 KB, led by
 * the attacker's last commands and closed by pid 0's boot writes (CA certs,
 * dpkg), so the screen ended on the system instead of on the attacker. */
size_t sottrace_graph_build(char *out, size_t cap, int all) {
    if (!out || cap == 0) return 0;
    size_t used_out = 0;
    out[0] = '\0';
    if (all) {
        for (int rdx = 0; rdx < SOTTRACE_NRINGS; ++rdx) {
            sottrace_ring_t *r = &g_trace_rings[rdx];
            uint64_t head = __atomic_load_n(&r->head_seq, __ATOMIC_ACQUIRE);
            uint64_t ring_used = head < SOTTRACE_RING_N ? head : SOTTRACE_RING_N;
            for (uint64_t k = 0; k < ring_used; ++k) {
                uint64_t s = head - 1 - k;
                const sotguard_event_t *e = &r->entries[s & (SOTTRACE_RING_N - 1)];
                if (e->type != SG_EV_FS_OPEN && e->type != SG_EV_FS_READ &&
                    e->type != SG_EV_FS_WRITE) continue;
                if (graph_put(out, cap, &used_out, e->pid,
                              g_trace_tier[rdx][s & (SOTTRACE_RING_N - 1)],
                              graph_op_name(e->type), e->detail.fs.bytes,
                              e->detail.fs.path) < 0)
                    goto done;
            }
        }
        goto done;
    }

    enum { GRAPH_EDGES = 96 };
    static struct {
        uint32_t pid; uint16_t type; uint8_t tier; uint64_t bytes, first;
        char path[sizeof(((sotguard_event_t *)0)->detail.fs.path)];
    } edge[GRAPH_EDGES];
    int ne = 0;
    for (int rdx = 0; rdx < SOTTRACE_NRINGS; ++rdx) {
        sottrace_ring_t *r = &g_trace_rings[rdx];
        uint64_t head = __atomic_load_n(&r->head_seq, __ATOMIC_ACQUIRE);
        uint64_t ring_used = head < SOTTRACE_RING_N ? head : SOTTRACE_RING_N;
        for (uint64_t s = head - ring_used; s < head; ++s) {
            const sotguard_event_t *e = &r->entries[s & (SOTTRACE_RING_N - 1)];
            if (e->pid == 0 || !graph_op_name(e->type) || !e->detail.fs.path[0])
                continue;
            uint8_t tier = g_trace_tier[rdx][s & (SOTTRACE_RING_N - 1)];
            int k = 0;
            while (k < ne && !(edge[k].pid == e->pid && edge[k].type == e->type &&
                               strcmp(edge[k].path, e->detail.fs.path) == 0))
                ++k;
            if (k == ne) {
                if (ne == GRAPH_EDGES) continue;
                ++ne;
                edge[k].pid = e->pid; edge[k].type = e->type;
                edge[k].tier = tier; edge[k].bytes = 0;
                edge[k].first = e->timestamp;
                memcpy(edge[k].path, e->detail.fs.path, sizeof(edge[k].path));
                edge[k].path[sizeof(edge[k].path) - 1] = '\0';
            }
            edge[k].bytes += e->type == SG_EV_FS_READ || e->type == SG_EV_FS_WRITE
                             ? e->detail.fs.bytes : 0;
            if (tier > edge[k].tier) edge[k].tier = tier;
            if (e->timestamp < edge[k].first) edge[k].first = e->timestamp;
        }
    }
    for (int k = 1; k < ne; ++k)                       /* oldest-first; ne <= 96 */
        for (int m = k; m > 0 && edge[m - 1].first > edge[m].first; --m) {
            __typeof__(edge[0]) t = edge[m]; edge[m] = edge[m - 1]; edge[m - 1] = t;
        }
    for (int k = 0; k < ne; ++k) {
        if (edge[k].type == SG_EV_FS_OPEN) {
            int other = 0;
            for (int m = 0; m < ne && !other; ++m)
                other = m != k && edge[m].pid == edge[k].pid &&
                        strcmp(edge[m].path, edge[k].path) == 0;
            if (other) continue;
        }
        if (graph_put(out, cap, &used_out, edge[k].pid, edge[k].tier,
                      graph_op_name(edge[k].type), edge[k].bytes, edge[k].path) < 0)
            break;
    }
done:
    out[used_out] = '\0';
    return used_out;
}
