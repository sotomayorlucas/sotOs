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
 *     legado que corre en un sotBox desechable (el mismo servidor LucAs y el
 *     mismo ELF que el slot real) y mira qué contesta. Los mensajes que el
 *     gate rechazó TAMBIÉN se le dan: el gemelo está para eso, y después se lo
 *     reinicia desde la imagen.
 *
 * Varios slots (v0.4). Se audita cada slot que tenga una fila en `twins[]`:
 * hoy el 0 (Modbus/TCP, `twin_slot_0`), el 2 (DNP3, `twin_slot_2`) y el 3 (RESP,
 * `twin_slot_3`). Cada fila
 * tiene su gemelo, su enlace de cápsulas, su contrato cargado en comic-vm y su
 * protocolo (audit.h), que es quien sabe leer lo que el legado contesta. La
 * muestra dice de qué slot es; una de un slot sin fila se descarta y se
 * cuenta. Se procesa UNA muestra por vez, en el orden del tap: mientras un
 * gemelo trabaja, las de los demás slots esperan en el anillo. Es lo más
 * simple, y alcanza porque Shadow Twin está fuera del camino de datos.
 *
 * Clasificación (la de MercuriOS v0.5):
 *   Tipo I    comic rechaza y el legado contesta normalmente
 *             -> sin la frontera, el legado habría actuado sobre ese mensaje
 *   Tipo II   comic acepta y el legado rechaza o no contesta
 *   Tipo III  los dos aceptan pero el legado leyó distinto un campo
 *   Tipo IV   el legado falta en el dominio desechable
 *
 * Cómo se observa al legado. En MercuriOS el sandbox corría un arnés que
 * proyectaba los campos tal como el legado los había parseado. Acá el gemelo
 * es el binario sin instrumentar, así que todo sale de su respuesta, y cómo
 * leerla depende del protocolo: audit_modbus.c, audit_dnp3.c y audit_resp.c dicen qué se
 * puede observar en cada uno y qué no (OPEN_PROBLEMS P-06).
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
 *  - El plazo se cuenta en ticks de planificación, no con un reloj (tick.c). Un
 *    gemelo lento por falta de CPU puede vencer sin estar colgado; y si la
 *    máquina se atrasó, los ticks atrasados llegan juntos y vence un poco antes.
 *  - Reiniciar es pedírselo al servidor de ABI del gemelo (`twin_slot_N`), que
 *    es código nuestro. Si ese PD dejara de contestar, se reintenta cada plazo
 *    y se cuenta, pero no hay quien lo reemplace.
 *  - La respuesta del gemelo que se guarda está acotada a SOT_VERDICT_REPLY_MAX
 *    (260 bytes, de sot/verdict.h): de una respuesta DNP3 más larga se conserva
 *    el principio.
 *  - Un pedido que la frontera cortó por su sesión (un OPERATE sin su SELECT) pasa
 *    por el oráculo pero no por el gemelo: cada muestra se le da a uno recién
 *    arrancado, que no puede juzgar una secuencia.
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
#include "audit.h"
/* Semillas de los enlaces shadow -> gemelo: solo este PD las tiene. Cada cabecera
 * define sus arreglos con el nombre del enlace (tools/mkkeys.c). */
#define MC_LINK_NAMED_ONLY
#include "shadow_twin0_sk.h"
#include "shadow_twin2_sk.h"
#include "shadow_twin3_sk.h"
#include "shadow_twin6_sk.h"

#define CH_GATE 1
#define CH_SHELL 2
#define CH_TWIN0_STREAM 3
#define CH_TWIN0_CTL 4
#define CH_UI 5
#define CH_TICK 6
#define CH_TWIN2_STREAM 7
#define CH_TWIN2_CTL 8
#define CH_TWIN3_STREAM 9
#define CH_TWIN3_CTL 10
#define CH_TWIN6_STREAM 11
#define CH_TWIN6_CTL 12

#define MSG_MAX AUDIT_MSG_MAX
#define STATUS_OK 0             /* el veredicto "pertenece al contrato" del gate */
#define STATUS_SESSION SOT_MEV_STATUS_SESSION   /* pertenece, pero no le tocaba a su conexión */
/* Plazo de una muestra (y de un reinicio), en ticks de shadow_tick (100 ms cada uno). */
#define TWIN_TIMEOUT_TICKS 30u

/* comic-vm (Rust, mercury/shadow_twin/cvm_ffi.rs): un contrato cargado por gemelo. */
int mc_cvm_load(unsigned contract, const uint8_t *bytes, size_t len, uint8_t *hash_out);
int mc_cvm_accepts(unsigned contract, const uint8_t *msg, size_t len);
/* Los contenedores .cvm1 embebidos (contract_image.S). */
extern const uint8_t modbus_request_cvm1[], modbus_request_cvm1_end[];
extern const uint8_t dnp3_request_cvm1[], dnp3_request_cvm1_end[];
extern const uint8_t resp_request_cvm1[], resp_request_cvm1_end[];
extern const uint8_t http_request_cvm1[], http_request_cvm1_end[];

/* setvar_vaddr en el SDF. Los de un gemelo quedan en 0 si el SDF no lo tiene. */
uintptr_t tap_vaddr, events_vaddr, twin_stream_vaddr, twin_ctl_vaddr, ctl_vaddr, verdict_vaddr;
uintptr_t twin2_stream_vaddr, twin2_ctl_vaddr, twin3_stream_vaddr, twin3_ctl_vaddr, twin6_stream_vaddr, twin6_ctl_vaddr;

/* ------------------------------------------------------------------ */
/* Estado                                                              */
/* ------------------------------------------------------------------ */

typedef enum {
    TWIN_RESETTING,   /* se pidió reiniciar el gemelo; se espera su confirmación */
    TWIN_READY,       /* gemelo limpio, sin muestra en curso */
    TWIN_BUSY,        /* muestra entregada; se espera que el gemelo cierre */
} twin_state_t;

/* Un slot auditado. Lo de arriba sale de esta tabla y del build; lo de abajo es
 * su estado, que ningún otro gemelo comparte. */
typedef struct twin {
    uint8_t slot;                   /* el slot real cuyas muestras audita (sot_tap_hdr_t.slot) */
    const audit_proto_t *proto;     /* cómo se lee lo que contesta su legado */
    const char *node_name;          /* identidad del receptor de sus cápsulas */
    microkit_channel ch_stream, ch_ctl;
    uintptr_t *stream_vaddr, *ctl_vaddr;
    const uint8_t *seed;            /* semilla Ed25519 de SU enlace */
    const uint8_t *public_key;
    const uint8_t *cvm1, *cvm1_end; /* el contenedor del contrato de su slot */

    bool present;                   /* el SDF mapea sus anillos */
    twin_state_t state;
    sot_duplex_t stream, ctl;
    mc_capsule_ctx_t capsule_tx;
    bool cvm_ready;                 /* comic-vm verificó y cargó su contrato */
    uint8_t cvm_hash[32];
    uint16_t conn;                  /* número de conexión de la muestra en curso; cambia en cada una */
    uint32_t epoch;                 /* y su época (sot/stream.h): una por muestra */
    uint32_t waiting_ticks;         /* ticks desde que se lo espera (muestra o reinicio) */
    uint32_t ctl_seq;
    bool notify_stream, notify_ctl;
    uint64_t n_requests, n_resets, n_reset_timeouts, n_oracle_disagree;
} twin_t;

static twin_t twins[] = {
    { .slot = 0, .proto = &audit_modbus_tcp, .node_name = "sotos/twin/0",
      .ch_stream = CH_TWIN0_STREAM, .ch_ctl = CH_TWIN0_CTL, .stream_vaddr = &twin_stream_vaddr, .ctl_vaddr = &twin_ctl_vaddr,
      .seed = mc_shadow_twin0_seed, .public_key = mc_shadow_twin0_public,
      .cvm1 = modbus_request_cvm1, .cvm1_end = modbus_request_cvm1_end },
    { .slot = 2, .proto = &audit_dnp3, .node_name = "sotos/twin/2",
      .ch_stream = CH_TWIN2_STREAM, .ch_ctl = CH_TWIN2_CTL, .stream_vaddr = &twin2_stream_vaddr, .ctl_vaddr = &twin2_ctl_vaddr,
      .seed = mc_shadow_twin2_seed, .public_key = mc_shadow_twin2_public,
      .cvm1 = dnp3_request_cvm1, .cvm1_end = dnp3_request_cvm1_end },
    { .slot = 3, .proto = &audit_resp, .node_name = "sotos/twin/3",
      .ch_stream = CH_TWIN3_STREAM, .ch_ctl = CH_TWIN3_CTL, .stream_vaddr = &twin3_stream_vaddr, .ctl_vaddr = &twin3_ctl_vaddr,
      .seed = mc_shadow_twin3_seed, .public_key = mc_shadow_twin3_public,
      .cvm1 = resp_request_cvm1, .cvm1_end = resp_request_cvm1_end },
    /* v1.4: el servicio HTTP de Windows del slot 6. Su gemelo es otro dAVE con el mismo ejecutable.
     * Donde la placa no tiene dAVE no hay anillos (twin6_stream_vaddr es 0) y este renglón no se usa. */
    { .slot = 6, .proto = &audit_http, .node_name = "sotos/twin/6",
      .ch_stream = CH_TWIN6_STREAM, .ch_ctl = CH_TWIN6_CTL, .stream_vaddr = &twin6_stream_vaddr, .ctl_vaddr = &twin6_ctl_vaddr,
      .seed = mc_shadow_twin6_seed, .public_key = mc_shadow_twin6_public,
      .cvm1 = http_request_cvm1, .cvm1_end = http_request_cvm1_end },
};
#define NTWINS (sizeof twins / sizeof twins[0])

/* La muestra en curso. Hay una sola: `cur_twin` es el gemelo que la tiene, o que la va
 * a tener cuando termine de reiniciarse; NULL si no hay ninguna. */
typedef struct sample {
    sot_tap_hdr_t hdr;
    uint8_t msg[MSG_MAX];
    uint8_t reply[SOT_VERDICT_REPLY_MAX];   /* lo que contestó el gemelo (el principio, si es más largo) */
    uint32_t reply_len;
    bool twin_faulted;
    bool timed_out;           /* el watchdog la cortó */
    bool stalled_by_test;     /* se le retuvo el fin de flujo a propósito (sot/shadow_ctl.h) */
} sample_t;

static sot_ring_t tap, verdicts;
static sot_duplex_t shell;
static sot_mev_log_t *events;
static sample_t cur;
static twin_t *cur_twin;
static bool stall_armed;          /* gancho de prueba: la próxima muestra va sin fin de flujo */

static uint64_t n_samples, n_requests, n_responses, n_unaudited, n_out_of_sequence;
static uint64_t n_type[4];        /* Tipo I..IV */
static uint64_t n_ticks, n_timeouts, n_stalls_injected;
static uint64_t n_verdicts, n_verdicts_lost;
static bool notify_alert;

/* ------------------------------------------------------------------ */
/* Alertas                                                             */
/* ------------------------------------------------------------------ */

static void alert(uint8_t kind, uint16_t legacy_status)
{
    sot_mev_t e;
    memset(&e, 0, sizeof e);
    e.kind = kind;
    e.slot = cur.hdr.slot;
    e.conn = cur.hdr.conn;
    e.status = legacy_status;
    e.err_at = cur.hdr.err_at;
    e.len = cur.hdr.len;
    e.field = 0xffff;
    memcpy(e.head, cur.msg, cur.hdr.len < sizeof e.head ? cur.hdr.len : sizeof e.head);
    e.fc = cur_twin->proto->peek_function(cur.msg, cur.hdr.len);
    sot_mev_put(events, &e);
    events->alerts++;
    notify_alert = true;
    /* También al serie de depuración: es lo que miran las pruebas de humo. */
    sddf_dprintf("mercury_shadow: alerta %s (fc=%u, %u bytes) slot%u\n", sot_mev_kind(kind), e.fc, e.len, e.slot);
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

/* El índice de un gemelo en la tabla es también el de su contrato en comic-vm. */
static unsigned contract_of(const twin_t *t)
{
    return (unsigned)(t - twins);
}

/* El veredicto se recalcula por el mismo camino que en el gate: la etapa previa del
 * protocolo, si la tiene, y después el contrato; acá, con comic-vm. */
static void check_oracle(twin_t *t)
{
    static uint8_t input[MSG_MAX];
    uint32_t input_len = 0;
    if (!t->cvm_ready) return;
    int vm = 0;
    if (t->proto->oracle_input(cur.msg, cur.hdr.len, input, sizeof input, &input_len)) {
        vm = mc_cvm_accepts(contract_of(t), input, input_len);
    }
    bool gate_accepted = cur.hdr.status == STATUS_OK || cur.hdr.status == STATUS_SESSION;
    if (vm < 0 || (vm == 1) != gate_accepted) {
        t->n_oracle_disagree++;
        alert(SOT_MEV_SHADOW_ORACLE, (uint16_t)(vm < 0 ? 0xffff : vm));
    }
}

/* ------------------------------------------------------------------ */
/* Paso 2: gemelo                                                      */
/* ------------------------------------------------------------------ */

static bool twin_stream_put(twin_t *t, uint8_t type, const void *data, uint32_t len)
{
    static uint8_t rec[sizeof(sot_stream_hdr_t) + SOT_STREAM_CHUNK];
    sot_stream_hdr_t h = { .type = type, .conn = t->conn, .len = len, .epoch = t->epoch };
    memcpy(rec, &h, sizeof h);
    if (len) memcpy(rec + sizeof h, data, len);
    if (!sot_ring_put_rec(&t->stream.tx, rec, (uint32_t)sizeof h + len)) return false;
    t->notify_stream = true;
    return true;
}

static void twin_reset(twin_t *t)
{
    sot_ctl_req_t q = { .op = SOT_CTL_SLOT_START, .seq = ++t->ctl_seq };
    sot_ring_put_rec(&t->ctl.tx, &q, sizeof q);
    t->notify_ctl = true;
    t->state = TWIN_RESETTING;
    t->waiting_ticks = 0;
    t->n_resets++;
}

/* Le presenta la muestra al gemelo como una conexión completa: abrir, un
 * mensaje, cerrar. El cierre es lo que le marca el fin: el legado contesta
 * (o no) y después ve el fin de flujo y cierra su lado. Cada muestra lleva otra
 * época: lo que llegue tarde de una anterior no se confunde con esta. */
static void twin_give_sample(twin_t *t)
{
    static uint8_t capsule[MC_CAPSULE_MAX];
    size_t n = mc_capsule_seal(&t->capsule_tx, n_samples, cur.msg, cur.hdr.len, capsule, sizeof capsule);
    cur.reply_len = 0;
    cur.twin_faulted = false;
    cur.timed_out = false;
    cur.stalled_by_test = stall_armed;
    t->conn = (uint16_t)((t->conn + 1) % SOT_STREAM_MAX_CONNS);
    t->epoch++;
    twin_stream_put(t, SOT_STREAM_OPEN, 0, 0);
    twin_stream_put(t, SOT_STREAM_DATA, capsule, (uint32_t)n);
    if (stall_armed) {
        /* Gancho de prueba: sin fin de flujo, el gemelo queda bloqueado esperando más. */
        stall_armed = false;
        n_stalls_injected++;
    } else {
        twin_stream_put(t, SOT_STREAM_CLOSE, 0, 0);
    }
    t->state = TWIN_BUSY;
    t->waiting_ticks = 0;
}

/* ------------------------------------------------------------------ */
/* Clasificación                                                       */
/* ------------------------------------------------------------------ */

static void classify(const twin_t *t)
{
    const audit_proto_t *proto = t->proto;
    bool comic_accepts = cur.hdr.status == STATUS_OK;
    /* Lo que hizo el gemelo: aceptó, rechazó con un código o calló. Es lo que va al `.mrepro`. */
    uint16_t twin_status = proto->reply_verdict(cur.reply, cur.reply_len);
    bool legacy_accepts = twin_status == SOT_TWIN_ACCEPTED;
    /* Ante un pedido que no lleva respuesta, callar no es rechazar. */
    bool silence_expected = twin_status == SOT_TWIN_SILENT && !proto->expects_reply(cur.msg, cur.hdr.len);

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
    } else if (comic_accepts && !legacy_accepts && !silence_expected) {
        n_type[1]++;
        finding(SOT_MEV_SHADOW_II, twin_status, twin_status);
    } else if (comic_accepts && legacy_accepts && !proto->projection_matches(cur.msg, cur.hdr.len, cur.reply, cur.reply_len)) {
        n_type[2]++;
        finding(SOT_MEV_SHADOW_III, 0, twin_status);
    }
}

/* El gemelo terminó con la muestra en curso (cerró, faltó o venció). */
static void twin_finished(twin_t *t)
{
    classify(t);
    /* Un gemelo que procesó un mensaje fuera de contrato, o que faltó, ya no
     * está en un estado conocido: se lo descarta. Y si su legado guarda estado
     * entre pedidos, se lo descarta siempre (audit.h). */
    bool contaminated = cur.hdr.status != STATUS_OK || cur.twin_faulted || cur.timed_out
                        || t->proto->fresh_twin_per_sample;
    cur_twin = NULL;
    if (contaminated) {
        twin_reset(t);
    } else {
        t->state = TWIN_READY;
    }
}

/* ------------------------------------------------------------------ */
/* Bombas de eventos                                                   */
/* ------------------------------------------------------------------ */

/* El gemelo que audita `slot`, o NULL si ese slot no tiene (o el SDF no lo mapea). */
static twin_t *twin_of_slot(uint8_t slot)
{
    for (unsigned i = 0; i < NTWINS; i++) {
        if (twins[i].present && twins[i].slot == slot) return &twins[i];
    }
    return NULL;
}

/* Saca del tap la próxima muestra que haya que darle a un gemelo y la deja en `cur`.
 * Devuelve su gemelo, o NULL si el tap quedó vacío. Lo que no es un pedido de un slot
 * auditado se cuenta y se saltea. */
static twin_t *next_sample(void)
{
    static uint8_t rec[sizeof(sot_tap_hdr_t) + MSG_MAX];
    int n;
    while ((n = sot_ring_get_rec(&tap, rec, sizeof rec)) != 0) {
        if (n < (int)sizeof(sot_tap_hdr_t)) continue;
        memcpy(&cur.hdr, rec, sizeof cur.hdr);
        if (cur.hdr.len > MSG_MAX || cur.hdr.len > (uint32_t)n - sizeof cur.hdr) continue;
        memcpy(cur.msg, rec + sizeof cur.hdr, cur.hdr.len);
        n_samples++;
        if (cur.hdr.dir != SOT_TAP_REQUEST) {
            n_responses++;
            continue;
        }
        n_requests++;
        twin_t *t = twin_of_slot(cur.hdr.slot);
        if (!t) {
            n_unaudited++;
            continue;
        }
        return t;
    }
    return NULL;
}

/* Avanza con el tap mientras se pueda: toma una muestra si no hay ninguna en curso y se
 * la da a su gemelo cuando esté libre. Si el gemelo se está reiniciando, la muestra
 * espera en `cur` (y las siguientes, en el anillo). */
static void pump_tap(void)
{
    for (;;) {
        if (!cur_twin) {
            cur_twin = next_sample();
        }
        if (!cur_twin || cur_twin->state != TWIN_READY) return;
        cur_twin->n_requests++;
        check_oracle(cur_twin);
        if (cur.hdr.status != STATUS_SESSION) break;
        /* El contrato lo acepta y lo que falló fue el orden. Un gemelo recién arrancado no sabe
         * qué hubo antes: lo que contestara no diría nada. Se audita el contrato y se sigue. */
        n_out_of_sequence++;
        cur_twin = NULL;
    }
    twin_give_sample(cur_twin);
}

static void pump_twin_stream(twin_t *t)
{
    static uint8_t rec[sizeof(sot_stream_hdr_t) + SOT_STREAM_CHUNK];
    int n;
    while ((n = sot_ring_get_rec(&t->stream.rx, rec, sizeof rec)) != 0) {
        if (n < (int)sizeof(sot_stream_hdr_t)) continue;
        sot_stream_hdr_t h;
        memcpy(&h, rec, sizeof h);
        if (h.len > (uint32_t)n - sizeof h || t->state != TWIN_BUSY || h.conn != t->conn || h.epoch != t->epoch) continue;
        if (h.type == SOT_STREAM_DATA) {
            uint32_t room = (uint32_t)sizeof cur.reply - cur.reply_len;
            uint32_t take = h.len < room ? h.len : room;
            memcpy(cur.reply + cur.reply_len, rec + sizeof h, take);
            cur.reply_len += take;
        } else if (h.type == SOT_STREAM_CLOSE) {
            twin_finished(t);
        }
    }
}

/* Tira lo que haya en el anillo que viene del gemelo. */
static void twin_stream_discard(twin_t *t)
{
    static uint8_t rec[sizeof(sot_stream_hdr_t) + SOT_STREAM_CHUNK];
    while (sot_ring_get_rec(&t->stream.rx, rec, sizeof rec) != 0) {
    }
}

/* ------------------------------------------------------------------ */
/* Watchdog                                                            */
/* ------------------------------------------------------------------ */

/* Un tick de shadow_tick, para un gemelo. Si se lo está esperando y venció el
 * plazo: con una muestra en curso, se la da por terminada (vencida) y
 * twin_finished lo reinicia; si lo que no llega es la confirmación de un
 * reinicio, se lo vuelve a pedir. */
static void twin_tick(twin_t *t)
{
    if (t->state == TWIN_READY) return;
    if (++t->waiting_ticks < TWIN_TIMEOUT_TICKS) return;
    if (t->state == TWIN_BUSY) {
        cur.timed_out = true;
        twin_finished(t);
    } else {
        t->n_reset_timeouts++;
        twin_reset(t);
    }
}

static void on_tick(void)
{
    n_ticks++;
    for (unsigned i = 0; i < NTWINS; i++) {
        if (twins[i].present) {
            twin_tick(&twins[i]);
        }
    }
}

static void pump_twin_ctl(twin_t *t)
{
    static sot_ctl_resp_t r;
    int n;
    while ((n = sot_ring_get_rec(&t->ctl.rx, &r, sizeof r)) != 0) {
        if (n < (int)SOT_CTL_RESP_HDR) continue;
        if (r.op == SOT_CTL_SLOT_START && t->state == TWIN_RESETTING) {
            twin_stream_discard(t);       /* lo que quedó en el anillo es del gemelo anterior */
            t->state = TWIN_READY;
        } else if (r.op == SOT_CTL_EVENT && t->state == TWIN_BUSY) {
            cur.twin_faulted = r.status == SOT_SLOT_FAULTED;
            twin_finished(t);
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

static void say_twin(const twin_t *t)
{
    static const char *state_names[] = { "reiniciando", "listo", "procesando una muestra" };
    say("\ngemelo de slot"); say_u(t->slot); say(" ["); say(t->proto->name); say("]: ");
    if (!t->present) {
        say("ausente en este sistema");
        return;
    }
    say(state_names[t->state]);
    say(" | muestras "); say_u(t->n_requests);
    say(" | reinicios "); say_u(t->n_resets); say(" (sin confirmar "); say_u(t->n_reset_timeouts); say(")");
    say("\n  oraculo comic-vm: "); say(t->cvm_ready ? "contrato .cvm1 verificado" : "NO CARGADO");
    say(" | desacuerdos con el gate "); say_u(t->n_oracle_disagree);
}

static void say_status(void)
{
    say("Shadow Twin | audita "); say_u(NTWINS); say(" slots, una muestra por vez");
    say("\nmuestras "); say_u(n_samples); say(" (pedidos "); say_u(n_requests);
    say(", respuestas "); say_u(n_responses); say(", de slots sin gemelo "); say_u(n_unaudited);
    say(", fuera de secuencia "); say_u(n_out_of_sequence); say(")");
    for (unsigned i = 0; i < NTWINS; i++) {
        say_twin(&twins[i]);
    }
    say("\nTipo I "); say_u(n_type[0]); say(" | Tipo II "); say_u(n_type[1]);
    say(" | Tipo III "); say_u(n_type[2]); say(" | Tipo IV "); say_u(n_type[3]);
    say("\nwatchdog: plazo "); say_u(TWIN_TIMEOUT_TICKS); say(" ticks | ticks "); say_u(n_ticks);
    say(" | vencimientos "); say_u(n_timeouts);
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
    for (unsigned i = 0; i < NTWINS; i++) {
        twin_t *t = &twins[i];
        if (t->notify_stream) {
            t->notify_stream = false;
            microkit_notify(t->ch_stream);
        }
        if (t->notify_ctl) {
            t->notify_ctl = false;
            microkit_notify(t->ch_ctl);
        }
    }
    if (notify_alert) {
        notify_alert = false;
        microkit_notify(CH_GATE);     /* el gate publica el contador en su página de estado */
        microkit_notify(CH_UI);
    }
}

/* Deja un gemelo listo para recibir muestras, o lo marca ausente si el SDF no lo tiene. */
static void twin_init(twin_t *t)
{
    t->present = *t->stream_vaddr != 0 && *t->ctl_vaddr != 0;
    if (!t->present) {
        sddf_dprintf("mercury_shadow: sin gemelo para el slot %u en este sistema\n", t->slot);
        return;
    }
    sot_duplex_open(&t->stream, (void *)*t->stream_vaddr, L_STREAM_RING, 0);
    sot_duplex_open(&t->ctl, (void *)*t->ctl_vaddr, L_CTL_RING, 0);
    mc_node_id("sotos/pd/mercury_shadow", t->capsule_tx.self_id);
    mc_node_id(t->node_name, t->capsule_tx.peer_id);
    memcpy(t->capsule_tx.grammar_hash, t->proto->request_hash, 32);
    t->capsule_tx.sign_seed = t->seed;
    t->capsule_tx.link_public = t->public_key;
    t->cvm_ready = mc_cvm_load(contract_of(t), t->cvm1, (size_t)(t->cvm1_end - t->cvm1), t->cvm_hash) == 0;
    if (!t->cvm_ready) {
        sddf_dprintf("mercury_shadow: comic-vm rechazo el contenedor .cvm1 de %s\n", t->proto->name);
    }
    /* El gemelo arranca solo (es un slot LucAs); se lo da por listo cuando
     * confirma el primer reinicio, para partir de un estado conocido. */
    twin_reset(t);
}

void init(void)
{
    bool oracles_ready = true;
    sot_ring_attach(&tap, (void *)tap_vaddr, L_TAP_RING);
    sot_duplex_open(&shell, (void *)ctl_vaddr, L_CTL_RING, 1);
    sot_ring_init(&verdicts, (void *)verdict_vaddr, L_VERDICT_RING);
    events = (sot_mev_log_t *)events_vaddr;
    sot_mev_init(events, L_EVENTS_SIZE);
    for (unsigned i = 0; i < NTWINS; i++) {
        twin_init(&twins[i]);
        oracles_ready = oracles_ready && (!twins[i].present || twins[i].cvm_ready);
    }
    flush_notifications();
    sddf_dprintf("mercury_shadow: listo, oraculo %s\n", oracles_ready ? "cargado" : "AUSENTE");
}

void notified(microkit_channel ch)
{
    if (ch == CH_SHELL) {
        pump_shell();
    } else if (ch == CH_TICK) {
        on_tick();
    } else {
        for (unsigned i = 0; i < NTWINS; i++) {
            twin_t *t = &twins[i];
            if (t->present && ch == t->ch_stream) {
                pump_twin_stream(t);
            } else if (t->present && ch == t->ch_ctl) {
                pump_twin_ctl(t);
            }
        }
    }
    pump_tap();       /* cualquier evento puede haber liberado a un gemelo */
    flush_notifications();
}
