/* SPDX-License-Identifier: MIT
 * mercury_shadow · Shadow Twin: auditoría diferencial en vivo.
 *
 * mercury_gate decide con un contrato. Shadow Twin pregunta, fuera del camino
 * de datos, si esa decisión coincide con lo que haría el código legado. Para
 * eso toma cada mensaje del tap y hace dos cosas:
 *
 *  1. Oráculo. Recalcula el veredicto con comic-vm sobre el contenedor .cvm1
 *     del mismo contrato. El gate usa el reconocedor C generado; si los dos
 *     backends de comic no coinciden, el defecto es del compilador.
 *
 *  2. Gemelo. Le da el mismo mensaje a una segunda instancia del programa
 *     legado que corre en un sotBox desechable (`twin_slot_0`, el mismo
 *     servidor LucAs y el mismo ELF que el slot real) y mira qué contesta.
 *     Los mensajes que el gate rechazó TAMBIÉN se le dan: el gemelo está para
 *     eso, y después se lo reinicia desde la imagen.
 *
 * Clasificación (la de MercuriOS v0.5):
 *   Tipo I    comic rechaza y el legado contesta normalmente
 *             -> sin la frontera, el legado habría actuado sobre ese mensaje
 *   Tipo II   comic acepta y el legado rechaza o no contesta
 *   Tipo III  los dos aceptan pero el legado leyó distinto un campo
 *   Tipo IV   el legado falta en el dominio desechable
 *
 * Cómo se observa al legado. En MercuriOS el sandbox corría un arnés que
 * proyectaba los campos tal como libmodbus los había parseado. Acá el gemelo
 * es el binario sin instrumentar, así que la proyección sale de su respuesta:
 * Modbus devuelve en eco la dirección y el valor de las escrituras, y la
 * cantidad de bytes de una lectura es función de la cantidad pedida. La
 * dirección de una lectura NO se puede observar así (OPEN_PROBLEMS P-06).
 *
 * Watchdog (v0.3). Cada muestra entregada al gemelo tiene un plazo. El tiempo
 * lo marca `shadow_tick` (tick.c), un PD sin dispositivo cuyo período de
 * planificación hace de reloj; este PD cuenta ticks. Si el gemelo no cierra la
 * muestra en TWIN_TIMEOUT_TICKS, se cuenta el vencimiento, se emite una alerta
 * y se lo reinicia desde la imagen, igual que después de un mensaje fuera de
 * contrato. Mientras tanto el slot real no se entera: este PD está fuera del
 * camino de datos, y lo que el gate no puede dejar en el tap lo descarta y lo
 * cuenta.
 *
 * `.mrepro` (v0.3). Por cada hallazgo (Tipo I a IV, o un vencimiento) se le
 * manda a mercury_gate un veredicto (sot/verdict.h): la clase, lo que hizo el
 * gemelo y lo que contestó. El artefacto lo arma y lo persiste el gate, que
 * tiene la entrada cruda. Este PD no tiene camino hacia el almacenamiento.
 *
 * Límites:
 *  - El plazo es una cota inferior en ticks de planificación, no un reloj
 *    (tick.c). Un gemelo lento por falta de CPU puede vencer sin estar colgado.
 *  - Reiniciar es pedírselo a `twin_slot_0`, el servidor de ABI del gemelo, que
 *    es código nuestro. Si ese PD dejara de contestar, se reintenta cada plazo
 *    y se cuenta, pero no hay quien lo reemplace.
 *  - No se minimizan los casos como hacía el oráculo de MercuriOS.
 *    TODO(clementina).
 *  - Las respuestas del slot real (muestras SOT_TAP_RESPONSE) se cuentan pero
 *    todavía no se comparan con las del gemelo. TODO(clementina).
 */
#include <microkit.h>
#include <string.h>
#include <sddf/util/printf.h>
#include <sot/ring.h>
#include <sot/ctl.h>
#include <sot/stream.h>
#include <sot/mercury_events.h>
#include <sot/shadow_tap.h>
#include <sot/shadow_ctl.h>
#include <sot/verdict.h>
#include <sot/evidence.h>
#include "layout.h"
#include "capsule.h"
#include "shadow_twin0_sk.h"    /* semilla del enlace shadow -> gemelo */
#include "modbus_tcp_request.h"

#define CH_GATE 1
#define CH_SHELL 2
#define CH_TWIN_STREAM 3
#define CH_TWIN_CTL 4
#define CH_UI 5
#define CH_TICK 6

#define ADU_MAX 260u
/* Plazo de una muestra (y de un reinicio), en ticks de shadow_tick (100 ms cada uno). */
#define TWIN_TIMEOUT_TICKS 30u

/* comic-vm (Rust, mercury/shadow_twin/cvm_ffi.rs) */
int mc_cvm_load(const uint8_t *bytes, size_t len, uint8_t *hash_out);
int mc_cvm_accepts(const uint8_t *msg, size_t len);
extern const uint8_t request_cvm1[], request_cvm1_end[];

/* setvar_vaddr en el SDF */
uintptr_t tap_vaddr, events_vaddr, twin_stream_vaddr, twin_ctl_vaddr, ctl_vaddr, verdict_vaddr;

/* ------------------------------------------------------------------ */
/* Estado                                                              */
/* ------------------------------------------------------------------ */

typedef enum {
    TWIN_RESETTING,   /* se pidió reiniciar el gemelo; se espera su confirmación */
    TWIN_READY,       /* gemelo limpio, sin muestra en curso */
    TWIN_BUSY,        /* muestra entregada; se espera que el gemelo cierre */
} twin_state_t;

typedef struct sample {
    sot_tap_hdr_t hdr;
    uint8_t msg[ADU_MAX];
    uint8_t reply[ADU_MAX];   /* lo que contestó el gemelo */
    uint32_t reply_len;
    bool twin_faulted;
    bool timed_out;           /* el watchdog la cortó */
    bool stalled_by_test;     /* se le retuvo el fin de flujo a propósito (sot/shadow_ctl.h) */
} sample_t;

static sot_ring_t tap, verdicts;
static sot_duplex_t twin_stream, twin_ctl, shell;
static sot_mev_log_t *events;
static mc_capsule_ctx_t capsule_tx;
static twin_state_t twin = TWIN_RESETTING;
static sample_t cur;
static bool cvm_ready;
static uint8_t cvm_hash[32];
static uint32_t ctl_seq;

static uint16_t twin_conn;        /* número de conexión de la muestra en curso; cambia en cada una */
static uint32_t waiting_ticks;    /* ticks desde que se espera al gemelo (muestra o reinicio) */
static bool stall_armed;          /* gancho de prueba: la próxima muestra va sin fin de flujo */

static uint64_t n_samples, n_requests, n_responses, n_resets, n_oracle_disagree;
static uint64_t n_type[4];        /* Tipo I..IV */
static uint64_t n_ticks, n_timeouts, n_reset_timeouts, n_stalls_injected;
static uint64_t n_verdicts, n_verdicts_lost;
static bool notify_twin_stream, notify_twin_ctl, notify_alert;

/* ------------------------------------------------------------------ */
/* Alertas                                                             */
/* ------------------------------------------------------------------ */

static void alert(uint8_t kind, uint16_t legacy_status)
{
    sot_mev_t e;
    memset(&e, 0, sizeof e);
    e.kind = kind;
    e.conn = cur.hdr.conn;
    e.status = legacy_status;
    e.err_at = cur.hdr.err_at;
    e.len = cur.hdr.len;
    e.field = 0xffff;
    memcpy(e.head, cur.msg, cur.hdr.len < sizeof e.head ? cur.hdr.len : sizeof e.head);
    if (cur.hdr.len > 7) e.fc = cur.msg[7];
    sot_mev_put(events, &e);
    events->alerts++;
    notify_alert = true;
    /* También al serie de depuración: es lo que miran las pruebas de humo. */
    sddf_dprintf("mercury_shadow: alerta %s (fc=%u, %u bytes)\n", sot_mev_kind(kind), e.fc, e.len);
}

/* Le cuenta a mercury_gate el hallazgo sobre la muestra en curso, para que arme
 * el `.mrepro`. Si el anillo está lleno se pierde y se cuenta. */
static void verdict_put(uint8_t kind, uint16_t twin_status)
{
    static uint8_t rec[sizeof(sot_verdict_t) + SOT_VERDICT_REPLY_MAX];
    sot_verdict_t v = { .tap_seq = cur.hdr.seq, .differential = kind, .twin_status = twin_status,
                        .reply_len = cur.reply_len };
    memcpy(rec, &v, sizeof v);
    memcpy(rec + sizeof v, cur.reply, cur.reply_len);
    if (sot_ring_put_rec(&verdicts, rec, (uint32_t)sizeof v + cur.reply_len)) {
        n_verdicts++;
    } else {
        n_verdicts_lost++;
    }
    notify_alert = true;
}

/* Un hallazgo: alerta para quien mira, veredicto para el `.mrepro`. */
static void finding(uint8_t kind, uint16_t alert_status, uint16_t twin_status)
{
    alert(kind, alert_status);
    verdict_put(kind, twin_status);
}

/* ------------------------------------------------------------------ */
/* Paso 1: oráculo (comic-vm contra el veredicto del gate)             */
/* ------------------------------------------------------------------ */

static void check_oracle(void)
{
    if (!cvm_ready) return;
    int vm = mc_cvm_accepts(cur.msg, cur.hdr.len);
    bool gate_accepted = cur.hdr.status == COMIC_OK;
    if (vm < 0 || (vm == 1) != gate_accepted) {
        n_oracle_disagree++;
        alert(SOT_MEV_SHADOW_ORACLE, (uint16_t)(vm < 0 ? 0xffff : vm));
    }
}

/* ------------------------------------------------------------------ */
/* Paso 2: gemelo                                                      */
/* ------------------------------------------------------------------ */

static bool twin_stream_put(uint8_t type, const void *data, uint32_t len)
{
    static uint8_t rec[sizeof(sot_stream_hdr_t) + SOT_STREAM_CHUNK];
    sot_stream_hdr_t h = { .type = type, .conn = twin_conn, .len = len };
    memcpy(rec, &h, sizeof h);
    if (len) memcpy(rec + sizeof h, data, len);
    if (!sot_ring_put_rec(&twin_stream.tx, rec, (uint32_t)sizeof h + len)) return false;
    notify_twin_stream = true;
    return true;
}

static void twin_reset(void)
{
    sot_ctl_req_t q = { .op = SOT_CTL_SLOT_START, .seq = ++ctl_seq };
    sot_ring_put_rec(&twin_ctl.tx, &q, sizeof q);
    notify_twin_ctl = true;
    twin = TWIN_RESETTING;
    waiting_ticks = 0;
    n_resets++;
}

/* Le presenta la muestra al gemelo como una conexión completa: abrir, un
 * mensaje, cerrar. El cierre es lo que le marca el fin: el legado contesta
 * (o no) y después ve el fin de flujo y cierra su lado. Cada muestra usa otro
 * número de conexión: lo que llegue tarde de una anterior no se confunde con
 * esta. */
static void twin_give_sample(void)
{
    static uint8_t capsule[MC_CAPSULE_MAX];
    size_t n = mc_capsule_seal(&capsule_tx, n_samples, cur.msg, cur.hdr.len, capsule, sizeof capsule);
    cur.reply_len = 0;
    cur.twin_faulted = false;
    cur.timed_out = false;
    cur.stalled_by_test = stall_armed;
    twin_conn = (uint16_t)((twin_conn + 1) % SOT_STREAM_MAX_CONNS);
    twin_stream_put(SOT_STREAM_OPEN, 0, 0);
    twin_stream_put(SOT_STREAM_DATA, capsule, (uint32_t)n);
    if (stall_armed) {
        /* Gancho de prueba: sin fin de flujo, el gemelo queda bloqueado esperando más. */
        stall_armed = false;
        n_stalls_injected++;
    } else {
        twin_stream_put(SOT_STREAM_CLOSE, 0, 0);
    }
    twin = TWIN_BUSY;
    waiting_ticks = 0;
}

/* ------------------------------------------------------------------ */
/* Clasificación                                                       */
/* ------------------------------------------------------------------ */

static bool reply_is_exception(void)
{
    return cur.reply_len >= 9 && (cur.reply[7] & 0x80);
}

/* ¿La respuesta del legado muestra que leyó los mismos campos que comic?
 * Solo mira lo que Modbus devuelve en eco. */
static bool projection_matches(void)
{
    const uint8_t *req = cur.msg, *rep = cur.reply;
    if (cur.reply_len < 9) return false;
    if (memcmp(req, rep, 2) != 0 || req[6] != rep[6] || req[7] != rep[7]) return false;   /* tid, unidad, función */
    uint32_t qty = ((uint32_t)req[10] << 8) | req[11];
    switch (req[7]) {
    case 1: case 2:
        return rep[8] == (qty + 7) / 8;
    case 3: case 4:
        return rep[8] == qty * 2;
    case 5: case 6: case 15: case 16:
        return cur.reply_len >= 12 && memcmp(req + 8, rep + 8, 4) == 0;   /* dirección y valor/cantidad */
    default:
        return false;
    }
}

static void classify(void)
{
    bool comic_accepts = cur.hdr.status == COMIC_OK;
    bool legacy_accepts = cur.reply_len > 0 && !reply_is_exception();
    uint16_t legacy_status = reply_is_exception() ? cur.reply[8] : (uint16_t)(cur.reply_len ? 0 : 0xff);

    /* Lo que hizo el gemelo, para el `.mrepro`: aceptó, rechazó con una excepción o calló. */
    uint16_t twin_status = legacy_accepts ? SOT_TWIN_ACCEPTED : legacy_status;

    if (cur.timed_out) {
        n_timeouts++;
        alert(SOT_MEV_SHADOW_TIMEOUT, 0);
        if (!cur.stalled_by_test) {
            verdict_put(SOT_MEV_SHADOW_TIMEOUT, SOT_TWIN_TIMEOUT);   /* un mensaje que cuelga al legado es un hallazgo */
        }
    } else if (cur.twin_faulted) {
        n_type[3]++;
        finding(SOT_MEV_SHADOW_IV, 0, SOT_TWIN_FAULTED);
    } else if (!comic_accepts && legacy_accepts) {
        n_type[0]++;
        finding(SOT_MEV_SHADOW_I, cur.hdr.status, twin_status);
    } else if (comic_accepts && !legacy_accepts) {
        n_type[1]++;
        finding(SOT_MEV_SHADOW_II, legacy_status, twin_status);
    } else if (comic_accepts && legacy_accepts && !projection_matches()) {
        n_type[2]++;
        finding(SOT_MEV_SHADOW_III, 0, twin_status);
    }
}

/* El gemelo terminó con la muestra en curso (cerró, o faltó). */
static void twin_finished(void)
{
    classify();
    /* Un gemelo que procesó un mensaje fuera de contrato, o que faltó, ya no
     * está en un estado conocido: se lo descarta. */
    bool contaminated = cur.hdr.status != COMIC_OK || cur.twin_faulted || cur.timed_out;
    if (contaminated) {
        twin_reset();
    } else {
        twin = TWIN_READY;
    }
}

/* ------------------------------------------------------------------ */
/* Bombas de eventos                                                   */
/* ------------------------------------------------------------------ */

/* Toma muestras del tap mientras el gemelo esté libre. */
static void pump_tap(void)
{
    static uint8_t rec[sizeof(sot_tap_hdr_t) + ADU_MAX];
    while (twin == TWIN_READY) {
        int n = sot_ring_get_rec(&tap, rec, sizeof rec);
        if (n == 0) return;
        if (n < (int)sizeof(sot_tap_hdr_t)) continue;
        memcpy(&cur.hdr, rec, sizeof cur.hdr);
        if (cur.hdr.len > ADU_MAX || cur.hdr.len > (uint32_t)n - sizeof cur.hdr) continue;
        memcpy(cur.msg, rec + sizeof cur.hdr, cur.hdr.len);
        n_samples++;
        if (cur.hdr.dir != SOT_TAP_REQUEST) {
            n_responses++;
            continue;
        }
        n_requests++;
        check_oracle();
        twin_give_sample();
    }
}

static void pump_twin_stream(void)
{
    static uint8_t rec[sizeof(sot_stream_hdr_t) + SOT_STREAM_CHUNK];
    int n;
    while ((n = sot_ring_get_rec(&twin_stream.rx, rec, sizeof rec)) != 0) {
        if (n < (int)sizeof(sot_stream_hdr_t)) continue;
        sot_stream_hdr_t h;
        memcpy(&h, rec, sizeof h);
        if (h.len > (uint32_t)n - sizeof h || twin != TWIN_BUSY || h.conn != twin_conn) continue;
        if (h.type == SOT_STREAM_DATA) {
            uint32_t room = ADU_MAX - cur.reply_len;
            uint32_t take = h.len < room ? h.len : room;
            memcpy(cur.reply + cur.reply_len, rec + sizeof h, take);
            cur.reply_len += take;
        } else if (h.type == SOT_STREAM_CLOSE) {
            twin_finished();
        }
    }
}

/* Tira lo que haya en el anillo que viene del gemelo. */
static void twin_stream_discard(void)
{
    static uint8_t rec[sizeof(sot_stream_hdr_t) + SOT_STREAM_CHUNK];
    while (sot_ring_get_rec(&twin_stream.rx, rec, sizeof rec) != 0) {
    }
}

/* ------------------------------------------------------------------ */
/* Watchdog                                                            */
/* ------------------------------------------------------------------ */

/* Un tick de shadow_tick. Si se está esperando al gemelo y venció el plazo:
 * con una muestra en curso, se la da por terminada (vencida) y twin_finished
 * lo reinicia; si lo que no llega es la confirmación de un reinicio, se lo
 * vuelve a pedir. */
static void on_tick(void)
{
    n_ticks++;
    if (twin == TWIN_READY) return;
    if (++waiting_ticks < TWIN_TIMEOUT_TICKS) return;
    if (twin == TWIN_BUSY) {
        cur.timed_out = true;
        twin_finished();
    } else {
        n_reset_timeouts++;
        twin_reset();
    }
}

static void pump_twin_ctl(void)
{
    static sot_ctl_resp_t r;
    int n;
    while ((n = sot_ring_get_rec(&twin_ctl.rx, &r, sizeof r)) != 0) {
        if (n < (int)SOT_CTL_RESP_HDR) continue;
        if (r.op == SOT_CTL_SLOT_START && twin == TWIN_RESETTING) {
            twin_stream_discard();        /* lo que quedó en el anillo es del gemelo anterior */
            twin = TWIN_READY;
        } else if (r.op == SOT_CTL_EVENT && twin == TWIN_BUSY) {
            cur.twin_faulted = r.status == SOT_SLOT_FAULTED;
            twin_finished();
        }
    }
}

/* ------------------------------------------------------------------ */
/* Plano de control (sotsh_orch)                                       */
/* ------------------------------------------------------------------ */

static sot_ctl_resp_t resp;

static void say(const char *s)
{
    while (*s && resp.len < SOT_CTL_TEXT_MAX) resp.text[resp.len++] = *s++;
}

static void say_u(uint64_t v)
{
    char digits[24];
    int n = 0;
    do {
        digits[n++] = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    while (n && resp.len < SOT_CTL_TEXT_MAX) resp.text[resp.len++] = digits[--n];
}

static void say_status(void)
{
    static const char *twin_names[] = { "reiniciando", "listo", "procesando una muestra" };
    say("Shadow Twin | gemelo: "); say(twin_names[twin]);
    say(" | reinicios "); say_u(n_resets);
    say("\nmuestras "); say_u(n_samples); say(" (pedidos "); say_u(n_requests);
    say(", respuestas "); say_u(n_responses); say(")");
    say("\noraculo comic-vm: "); say(cvm_ready ? "contrato .cvm1 verificado" : "NO CARGADO");
    say(" | desacuerdos con el gate "); say_u(n_oracle_disagree);
    say("\nTipo I "); say_u(n_type[0]); say(" | Tipo II "); say_u(n_type[1]);
    say(" | Tipo III "); say_u(n_type[2]); say(" | Tipo IV "); say_u(n_type[3]);
    say("\nwatchdog: plazo "); say_u(TWIN_TIMEOUT_TICKS); say(" ticks | ticks "); say_u(n_ticks);
    say(" | vencimientos "); say_u(n_timeouts); say(" | reinicios sin confirmar "); say_u(n_reset_timeouts);
    say("\ninyecciones de prueba (stall) "); say_u(n_stalls_injected);
    say(stall_armed ? " | UNA ARMADA para la proxima muestra" : "");
    say("\nveredictos al gate para .mrepro "); say_u(n_verdicts); say(" (perdidos "); say_u(n_verdicts_lost); say(")");
    say("\nalertas "); say_u(events->alerts);
}

static void say_log(void)
{
    uint64_t end = events->widx;
    uint64_t from = end > 12 ? end - 12 : 0;
    if (end == 0) say("(sin alertas)");
    for (uint64_t i = from; i < end; i++) {
        char line[120];
        sot_mev_fmt(&events->ev[i % events->cap], line, sizeof line);
        say(line);
        if (i + 1 < end) say("\n");
    }
}

static void pump_shell(void)
{
    sot_ctl_req_t q;
    int n;
    while ((n = sot_ring_get_rec(&shell.rx, &q, sizeof q)) != 0) {
        if (n != (int)sizeof q) continue;
        resp.op = q.op; resp.seq = q.seq; resp.status = SOT_CTL_OK; resp.len = 0;
        switch (q.op) {
        case SOT_CTL_PING:
            say("mercury_shadow vivo");
            break;
        case SOT_CTL_STATUS:
            say_status();
            break;
        case SOT_CTL_LOG:
            say_log();
            break;
        case SOT_CTL_SHADOW_INJECT:
            if (q.arg[0] == SOT_SHADOW_INJECT_STALL) {
                stall_armed = true;
                say("GANCHO DE PRUEBA armado: la proxima muestra se entrega al gemelo sin fin de flujo");
            } else {
                resp.status = SOT_CTL_EINVAL;
                say("inyeccion desconocida");
            }
            break;
        default:
            resp.status = SOT_CTL_ENOSYS;
            say("operacion no soportada por mercury_shadow");
        }
        sot_ring_put_rec(&shell.tx, &resp, SOT_CTL_RESP_HDR + resp.len);
        microkit_notify(CH_SHELL);
    }
}

/* ------------------------------------------------------------------ */
/* Puntos de entrada de Microkit                                       */
/* ------------------------------------------------------------------ */

static void flush_notifications(void)
{
    if (notify_twin_stream) {
        notify_twin_stream = false;
        microkit_notify(CH_TWIN_STREAM);
    }
    if (notify_twin_ctl) {
        notify_twin_ctl = false;
        microkit_notify(CH_TWIN_CTL);
    }
    if (notify_alert) {
        notify_alert = false;
        microkit_notify(CH_GATE);     /* el gate publica el contador en su página de estado */
        microkit_notify(CH_UI);
    }
}

void init(void)
{
    sot_ring_attach(&tap, (void *)tap_vaddr, L_TAP_RING);
    sot_duplex_open(&twin_stream, (void *)twin_stream_vaddr, L_STREAM_RING, 0);
    sot_duplex_open(&twin_ctl, (void *)twin_ctl_vaddr, L_CTL_RING, 0);
    sot_duplex_open(&shell, (void *)ctl_vaddr, L_CTL_RING, 1);
    sot_ring_init(&verdicts, (void *)verdict_vaddr, L_VERDICT_RING);
    events = (sot_mev_log_t *)events_vaddr;
    sot_mev_init(events, L_EVENTS_SIZE);

    mc_node_id("sotos/pd/mercury_shadow", capsule_tx.self_id);
    mc_node_id("sotos/twin/0", capsule_tx.peer_id);
    memcpy(capsule_tx.grammar_hash, MODBUS_TCP_REQUEST_V1_GRAMMAR_HASH, 32);
    capsule_tx.sign_seed = MC_LINK_SEED;
    capsule_tx.link_public = MC_LINK_PUBLIC;

    size_t cvm_len = (size_t)(request_cvm1_end - request_cvm1);
    cvm_ready = mc_cvm_load(request_cvm1, cvm_len, cvm_hash) == 0;
    if (!cvm_ready) {
        sddf_dprintf("mercury_shadow: comic-vm rechazo el contenedor .cvm1\n");
    }
    /* El gemelo arranca solo (es un slot LucAs); se lo da por listo cuando
     * confirma el primer reinicio, para partir de un estado conocido. */
    twin_reset();
    flush_notifications();
    sddf_dprintf("mercury_shadow: listo, oraculo %s\n", cvm_ready ? "cargado" : "AUSENTE");
}

void notified(microkit_channel ch)
{
    if (ch == CH_TWIN_STREAM) {
        pump_twin_stream();
    } else if (ch == CH_TWIN_CTL) {
        pump_twin_ctl();
    } else if (ch == CH_SHELL) {
        pump_shell();
    } else if (ch == CH_TICK) {
        on_tick();
    }
    pump_tap();       /* cualquier evento puede haber liberado al gemelo */
    flush_notifications();
}
