/*
 * sotGuard · centralized correlation event bus.
 *
 * Foundation for the v0.22.0+ policy engine.  Producers (lucas fault
 * triggers, sotnet, sotfs, graph_curvature heuristics, canary-file readers) emit
 * `sotguard_event_t` records into a bounded ring buffer; consumers
 * (policy engine, telemetry, post-mortem dumps) read recent events to
 * evaluate temporal correlation rules.
 *
 * Design notes:
 *   - Single-producer / multi-consumer.  The orch is single-threaded so
 *     no locking is required in this batch.
 *   - Lossy: when the ring is full, the oldest event is overwritten.
 *     Correlation rules MUST tolerate dropped tail entries.
 *   - No malloc.  Static storage only.  Bounded path/domain fields use
 *     plain char arrays to keep events POD and copyable.
 *   - `timestamp` is stamped by the bus at emit time from the clock
 *     registered with sotguard_set_clock() (orch: raw TSC), so rules that
 *     measure time (the burst-write window) measure time.  What the
 *     producer wrote there is overwritten; with no clock registered it
 *     is kept as is (a per-site counter: order, not time).
 *
 * This batch only introduces the bus.  No producers are wired in yet;
 * sibling unit G2 adds the policy engine and future batches migrate
 * existing trigger sites to emit events.
 */
#ifndef SOTGUARD_EVENT_H
#define SOTGUARD_EVENT_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    SG_EV_NONE         = 0,
    SG_EV_FS_READ      = 1,
    SG_EV_FS_WRITE     = 2,
    SG_EV_FS_OPEN      = 3,
    SG_EV_NET_CONNECT  = 4,
    SG_EV_NET_SEND     = 5,
    SG_EV_NET_RECV     = 6,
    SG_EV_DNS_LOOKUP   = 7,
    SG_EV_PLEDGE_VIOL  = 8,
    SG_EV_FAULT_SYSCALL= 9,
    SG_EV_GRAPH_CURVATURE_RANSOM = 10,
    SG_EV_GRAPH_CURVATURE_LATERAL= 11,
    SG_EV_CANARY_READ   = 12,
    SG_EV_SYSCALL_ENTER= 13,   /* sottrace · syscall decoded (args known) */
    SG_EV_SYSCALL_EXIT = 14,   /* sottrace · syscall return (ret known)  */
    SG_EV_TIER_ASSIGN  = 15,   /* sottrace · trust-tier transition       */
    SG_EV_INBOUND_ACCEPT = 16,  /* sottrace · inbound connection accepted */
    SG_EV_CONN_CLOSE     = 17,  /* sottrace · connection closed (byte totals) */
    SG_EV_ISOLATED_WRITE_DROP    = 18,  /* sottrace · Tier-2 shadow write silently dropped */
    SG_EV_RESPONSE_PROFILE_SERVED = 19,  /* sottrace · inbound response_profile reply served (HTTP/SSH/HTTPS) */
    SG_EV_CANARY_SCREENSHOT = 20, /* sottrace · L14a canary screenshot view mapped RO into a Tier-2 client */
    SG_EV_INPUT_INJECT     = 21, /* sottrace · L14b synthetic input event(s) injected into a Tier-2 seat */
    SG_EV_FORKBOMB_QUARANTINED  = 22, /* sottrace · P2b fork-bomb detected → quarantined + terminated */
    SG_EV_PERSISTENCE_INSTALL   = 23, /* sottrace · Tier-2 persistence-path install (crontab/etc) contained */
    SG_EV_PACKAGE_INSTALL       = 24, /* sottrace · Tier-2 apk/pkg install into the contained per-session upper */
    SG_EV_LIFECYCLE_STATE       = 25, /* sottrace · sotbox lifecycle state old->new */
    SG_EV_INPUT_CADENCE         = 26, /* sottrace · one attacker input LINE, with its typing shape */
    SG_EV_LATERAL_PIVOT         = 27, /* sottrace · attacker pivoted to a neighbour (decoy host) */
    SG_EV_PRIVOP_ATTEMPT        = 28, /* lucas · guest reached for the kernel surface (module load, mount, ptrace, bpf, reboot) */
    SG_EV_CRED_CHANGE           = 29, /* lucas · guest changed credentials (the setuid / setgid / setgroups family) */
    /* El SONDEO DEL ENTORNO · el programa le pregunto al procesador si esta en un hipervisor (RDTSC/RDTSCP para
     * medir el costo de una trampa, CPUID para el bit 31 de la hoja 1 o la hoja 0x40000000).  El kernel ya atrapaba
     * las dos y las contestaba en silencio: la pregunta mas delatora que hace un atacante era la unica que no
     * quedaba registrada.  Es senal de operador humano o de agente sofisticado -- nada legitimo pregunta eso. */
    SG_EV_ENV_PROBE             = 30, /* lucas · cuantas veces pregunto por el hipervisor (acumulado del hilo) */
    /* NACE UN PROCESO · lo que hace CRECER el grafo.  Un fork/vfork de una celda lucAs: el padre es el `pid` del evento, el hijo va en `detail.spawn`.
     * `synth` distingue el FORK FANTASMA (celda de tier 2: el hijo es una identidad sintetica de procd, no hay TCB) del real.  Sin esto el grafo
     * de procedencia solo veia archivos y red: un atacante que bifurca no dejaba rastro de la bifurcacion. */
    SG_EV_PROC_SPAWN            = 31, /* lucas · una celda creo un proceso hijo (real o fantasma) */
    /* LA PROCEDENCIA DE daVE, hacia el mismo pipe · una accion de una caja NT sobre un objeto (abrir, leer, escribir, crear, mapear, duplicar...), o
     * «una politica transformo el resultado».  Se exporta lo que un grafo usa -- las acciones, no cada CALL/RETURN de una Nt* -- y se cuenta lo que no
     * llego a salir.  Es la mitad Windows de la decision de que daVE entra como una personalidad mas (docs/management-plane.md §1.8). */
    SG_EV_DAVE_PROV             = 32, /* dave · una accion de una caja NT sobre un objeto */
    /* LA HUELLA DEL CLIENTE SSH · lo que separa un terminal de un programa sin mirar el reloj (la cadencia se evade al 100 %, medido):
     * la implementacion (HASSH y version), el pty-req (TERM, tamaño) y si el emulador de terminal contesto la consulta de cursor (DSR).
     * Una al abrir la shell y otra al cerrar (flags & SOT_SSHCLI_F_FINAL) con los contadores finales.  Ver src/net-synth/ssh_transport.c. */
    SG_EV_SSH_CLIENT            = 33, /* net-synth · la huella del cliente SSH de una conexion */
    SG_EV_DNS_TUNNEL            = 34, /* lucas · con la salida guardada, el señuelo pregunto por DNS mas de lo que pregunta nadie: se corto */
} sotguard_event_type_t;

/* SG_EV_SSH_CLIENT flags (detail.sshcli.flags) · los mismos bits que net-synth (SSH_FP_F_*). */
#define SOT_SSHCLI_F_PTY   0x01u
#define SOT_SSHCLI_F_EXEC  0x02u
#define SOT_SSHCLI_F_FINAL 0x04u
#define SOT_SSHCLI_F_SHELL 0x08u

/* SG_EV_INPUT_CADENCE flags (detail.cadence.flags). */
#define SOT_CAD_F_LINE_END   0x1u   /* the line was terminated by CR/LF (a submitted command) */
#define SOT_CAD_F_TRUNCATED  0x2u   /* flushed on the byte cap, not on a line end */
#define SOT_CAD_F_CTRL       0x4u   /* carried a control byte other than CR/LF/backspace */
/* ARRIVAL-side sample: one inbound TCP segment of attacker input, stamped when
 * it landed on the wire.  Without this flag the event is a CONSUMPTION-side line,
 * stamped when the canary shell got around to reading it — which measures the
 * shell's schedule, not the attacker's.  Measured: consumption-side pacing has a
 * ~4.2 ms/byte floor (the per-read fault round-trip) that compresses the
 * human/agent separation from ~10^5 down to ~36x, and reports a 2 s pause
 * between commands as 0.16 s.  Timing features belong on the arrival samples;
 * corrections and line boundaries only exist on the consumption ones. */
#define SOT_CAD_F_SEGMENT    0x8u

/* sotguard_emit accepts ONLY kinds 1..SG_EV_CANARY_READ (the security/
 * correlation + WAL ring). The sottrace kinds (SG_EV_SYSCALL_ENTER/EXIT/
 * TIER_ASSIGN, lifecycle, and related higher-numbered events) are
 * observability-plane-only: they are published via sottrace's trace_emit into
 * its own non-blocking rings and must NEVER be passed to sotguard_emit (which
 * would route them through blocking WAL I/O).
 * The validity gate in sotguard_emit rejects anything above this ceiling. */
#define SOTGUARD_EMIT_MAX_KIND  SG_EV_CANARY_READ

/*  · PR 9 · v0.26.0-persistence-substrate · audit event kinds.
 *
 * These reuse the uint16_t `kind` field in orch_anomaly_log_entry_t · the
 * values are picked at 0x70+ to leave 1..15 (existing ANOMALY_EV_*) and
 * the procd PR 15 block (9..15) untouched.  They surface in the
 * anomaly-log view via sotshell's anomaly_kind_label switch and let
 * an operator triage WAL exhaustion / torn records / simreboot cycles
 * from the same chronological audit dump as the rest of the security
 * events.  No producer-side wiring beyond the WAL/simreboot emit sites
 * is required · these are pure audit signals. */
typedef enum {
    SOTGUARD_KIND_WAL_FULL_DROP    = 0x70,
    SOTGUARD_KIND_WAL_TORN_RECORD  = 0x71,
    SOTGUARD_KIND_WAL_REPLAY_DONE  = 0x72,
    SOTGUARD_KIND_SIMREBOOT_BEGIN  = 0x73,
    SOTGUARD_KIND_SIMREBOOT_END    = 0x74,

    /*  · PR 11 · v0.27.0-init-cron · audit event kinds.
     *
     * These extend the 0x70+ block (PR 9 added WAL/simreboot at 0x70-0x74)
     * with one sub-block per init-cron-scheduler subsystem:
     *   0x90-0x94 · sotinit lifecycle (service start/exit/failed,
     *                                  cycle-detected, unit-invalid)
     *   0xA0-0xA1 · sotcron fire / fire-failed
     *   0xB0-0xB2 · lucas shellhook fired / skipped / failed
     *
     * Producer-side wiring lives in sotinit / sotcron / lucas (printf
     * audit lines today · routed into orch_anomaly_log_append once the
     * cross-process audit IPC channel lands ·  PR 4 deferred work).
     * The anomaly_kind_label switch in sotshell decodes them so the
     * unified `sotos> anomaly-log` view surfaces a readable label as
     * soon as the routing arrives.  Scope-reduction note: the values are
     * stable contract today even though only the labels (and the printf
     * lines that mention them) are externally observable. */
    SOTGUARD_KIND_SOTINIT_SERVICE_START   = 0x90,
    SOTGUARD_KIND_SOTINIT_SERVICE_EXIT    = 0x91,
    SOTGUARD_KIND_SOTINIT_SERVICE_FAILED  = 0x92,
    SOTGUARD_KIND_SOTINIT_CYCLE_DETECTED  = 0x93,
    SOTGUARD_KIND_SOTINIT_UNIT_INVALID    = 0x94,
    SOTGUARD_KIND_SOTCRON_FIRE            = 0xA0,
    SOTGUARD_KIND_SOTCRON_FIRE_FAILED     = 0xA1,
    SOTGUARD_KIND_SHELLHOOK_FIRED         = 0xB0,
    SOTGUARD_KIND_SHELLHOOK_SKIPPED       = 0xB1,
    SOTGUARD_KIND_SHELLHOOK_FAILED        = 0xB2,
    SOTGUARD_KIND_PERSISTENCE_INSTALL         = 0xC0,
    SOTGUARD_KIND_PERSISTENCE_NEVER_ACTIVATE  = 0xC1,
    SOTGUARD_KIND_PERSISTENCE_NEVER_FIRE      = 0xC2,
    SOTGUARD_KIND_PACKAGE_INSTALL             = 0xC3, /* apk add into the per-session upper (contained) */
} sotguard_kind_t;

/* LA PERSONALIDAD que origino el evento: el sistema operativo que la CELDA dice ser (no el del sensor).  0 es Linux a proposito: todo emisor que no
 * lo diga -- y todo evento puesto en cero -- es lucAs, que es lo que era cada evento hasta que daVE entro al pipe.  Sale como OCSF `device.os.type_id`
 * (Windows 100 · Linux 200 · macOS 300).  Lo sella sottrace al publicar, segun la celda (`sottrace_set_slot_os`): el emisor no tiene que acordarse. */
#define SOTGUARD_OS_LINUX   0
#define SOTGUARD_OS_WINDOWS 1
#define SOTGUARD_OS_MACOS   2

typedef struct {
    uint32_t pid;
    uint8_t  type;          /* sotguard_event_type_t (todos los valores caben en 8 bits) */
    uint8_t  os;            /* SOTGUARD_OS_*: la personalidad de la celda que lo origino */
    uint16_t conn_id;
    uint64_t timestamp;     /* clock ticks stamped by the bus (orch: TSC) · not wall-clock */
    /* ── CAUSALIDAD · el id propio y el del evento que lo PRECEDE en su conexion ─────────────────────────────────
     *
     * Hasta aca el evento no tenia id ni padre: lo unico que relacionaba dos eventos era compartir `pid` (que es
     * agrupacion, no causa) o `conn_id` (la clave de join que ya usan los consumidores de host), y el orden era por
     * TSC, que ADMITE EMPATES -- el propio test lo dice. Un consumidor no podia reconstruir «esto paso por causa de
     * aquello», que es lo que necesita un grafo de procedencia.
     *
     * `id` es global y monotonico: 0 no es un id valido, asi que `parent == 0` significa «no tiene padre» sin
     * necesitar un centinela aparte.
     *
     * `parent` es EL ULTIMO EVENTO DE LA MISMA CONEXION. La conexion es el hilo de la historia de un atacante: se
     * conecta, teclea, lee archivos, se mueve de lado. Por eso la cadena se arma por `conn_id` y no por hilo ni por
     * pid -- un fork hereda la sesion y su cadena sigue siendo la misma conversacion. Un evento SIN conexion
     * (arranque, servicios, lo que no nace de una sesion) no tiene padre, y eso se dice con 0 en vez de inventarle
     * uno. Quien la arma es `ring_publish`, que es el unico punto por donde pasan todos los eventos. */
    uint64_t id;
    uint64_t parent;
    union {
        struct { uint64_t fd; uint64_t bytes; char path[64]; } fs;
        struct { uint32_t ip_be; uint16_t port_be; uint16_t pad; uint64_t len; } net;
        struct { uint32_t syscall_nr; uint64_t rip; } fault;
        struct { uint32_t rule_kind; uint32_t severity; } graph_curvature;
        /* Acumulado del hilo, no un delta · el consumidor saca la diferencia contra lo que ya vio, y asi un
         * muestreo de a saltos no pierde ninguna pregunta.  8B: no mueve el tamaño de la union. */
        struct { uint32_t rdtsc; uint32_t cpuid; } probe;
        struct { uint32_t queries; uint32_t bytes; } tunnel;     /* lo que habia salido desde el corte anterior · 8B */
        /* Un hijo nacido · 8B.  `synth` = 1 si es el fork fantasma de una celda de tier 2 (sin TCB). */
        struct { uint32_t child_pid; uint32_t synth; } spawn;
        /* Procedencia de daVE (dave_prov_event_t, sin el nivel 2 de caps: viaja el id del conjunto, no su contenido).  `plost` = eventos de ESTA caja que el anillo de daVE sobreescribio antes de exportarse (acumulado): un hueco en `dseq` NO sirve de aviso porque CALL/RETURN no se exportan. */
        struct { uint64_t dseq; uint64_t object; uint64_t capset; uint64_t extra; uint64_t plost;
                 uint32_t status; uint32_t tid; uint32_t npid; uint16_t nt_id; uint8_t pred; uint8_t objkind; } dprov;   /* 56B */
        struct { char domain[64]; uint32_t ip_be; } dns;
        struct { uint32_t sysno; int64_t ret; uint64_t rip; uint64_t args[6]; } syscall; /* 72B < fs's 80B */
        struct { uint32_t old_tier; uint32_t new_tier; } tier;                            /* 8B */
        /* One attacker input line and the SHAPE of how it was typed.  Every
         * duration is raw TSC ticks: a ratio of two of them (max_gap/span) is
         * independent of the TSC frequency, so the classifier never has to know
         * it.  A human leaves real gaps between keystrokes because the ring is
         * empty between them; an agent's whole line is already in the ring, so
         * span and max_gap collapse toward zero. */
        struct {
            uint64_t bytes;        /* bytes in the line (backspaces included)   */
            uint64_t span_ticks;   /* first byte -> last byte of THIS line      */
            uint64_t max_gap_ticks;/* largest inter-byte gap inside the line    */
            uint64_t idle_ticks;   /* previous line's last byte -> this first   */
            uint32_t backspaces;   /* DEL/BS seen in the line                   */
            uint32_t flags;        /* SOT_CAD_F_*                               */
        } cadence;                                                                        /* 40B */
        struct {
            uint8_t  flags;        /* SOT_SSHCLI_F_* */
            uint8_t  _pad;
            uint16_t cols, rows;   /* del pty-req (o el ultimo window-change) */
            uint16_t dsr;          /* respuestas a la consulta de cursor · solo las da un emulador de terminal */
            uint16_t winch;        /* window-change */
            uint16_t dsrq;         /* consultas de cursor que SALIERON (sin consulta, la falta de respuesta no dice nada) */
            uint8_t  hassh[16];    /* md5("kex;enc_c2s;mac_c2s;cmp_c2s") */
            char     term[16];     /* TERM del pty-req */
            char     version[36];  /* la linea de version del cliente (SSH-2.0-…), cortada */
        } sshcli;                                                                         /* 80B */
    } detail;
} sotguard_event_t;

_Static_assert(offsetof(sotguard_event_t, conn_id) == 6, "`os` entra en el hueco de `type`: la cabecera no crece");
_Static_assert(sizeof(sotguard_event_t) == 112,
    "sotguard_event_t must stay 112B (32B header + 80B fs/dns union arm); "
    "the sottrace syscall arm is 72B and must NOT grow the union.  Era 96B antes de los campos de causalidad "
    "(id/parent): el anillo general son 9x1024 entradas y el forense 9x256, asi que cada byte de aqui son ~11 KiB "
    "de orch -- por eso la union no crece y por eso `probe` entra en 8B");

#define SOTGUARD_RING_CAPACITY 256

/* Initialize the ring buffer (zeroed).  Called once at orch startup. */
void sotguard_event_init(void);

/* Emit an event into the ring.  Single-producer / multi-consumer.
 * If the ring is full, the oldest event is overwritten (lossy).
 * Returns 0 on success, -1 on bad event (NULL or invalid type). */
int sotguard_emit(const sotguard_event_t *ev);

/* Peek the most-recent N events.  Returns count filled.  Used by
 * the policy engine to evaluate temporal correlation rules. */
size_t sotguard_recent(sotguard_event_t *out, size_t want);

/* Total events emitted since init (monotonic). */
uint64_t sotguard_total_emitted(void);

/* Clock the bus stamps every event with (H5).  NULL = keep the producer's
 * timestamp.  Monotonic, in ticks; the engine is told ticks per ms. */
void sotguard_set_clock(uint64_t (*now)(void));

/* Events emitted after *cursor, OLDEST first, at most `max`; advances
 * *cursor past what it returns.  A consumer that keeps its cursor sees each
 * event exactly once.  If the ring lapped the cursor, the overwritten events
 * are skipped and counted in *lost (may be NULL).  Start with cursor = 0. */
size_t sotguard_since(uint64_t *cursor, sotguard_event_t *out, size_t max,
                      uint64_t *lost);

#ifdef __cplusplus
}
#endif

#endif /* SOTGUARD_EVENT_H */
