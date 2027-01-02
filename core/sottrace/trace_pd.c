/* SPDX-License-Identifier: MIT
 * sot_trace · el PD de sotTrace (v1.3). El contrato está en sot/trace.h.
 *
 * Qué tiene: cuatro páginas de eventos de otros, en solo lectura; un anillo hacia sotfs, donde
 * deja cada registro para que lo guarde; y un par de anillos de control con sotsh_orch. Nada
 * más: ni red, ni pantalla, ni teclado, ni un canal hacia las fuentes (tests/check_sdf.py, I23).
 *
 * Lo despierta un tic, diez veces por segundo. No lo despiertan las fuentes: así la frontera no
 * tiene que saber que existe.
 *
 * Un registro se arma solo si hay lugar para dejárselo a sotfs. Si sotfs se atrasa, sot_trace
 * deja de leer; si entonces una fuente pisa eventos sin leer, el registro siguiente dice cuántos
 * fueron (SOT_MEV_TRACE_LOST). Nunca se guarda una cadena con agujeros sin avisar.
 */
#include <microkit.h>
#include <string.h>
#include <sddf/util/printf.h>
#include <sot/ctl.h>
#include <sot/ring.h>
#include <sot/trace.h>
#include <sot/web.h>
#include "layout.h"
#include "trace.h"

/* Los pone el SDF. Una fuente que el sistema no tiene queda en 0. */
uintptr_t gate_events_vaddr, shadow_events_vaddr, zcore_events_vaddr, orch_events_vaddr;
uintptr_t fs_vaddr;             /* anillo hacia sotfs; 0 si el sistema no tiene disco */
uintptr_t ctl_vaddr;
uintptr_t tail_vaddr;           /* la página donde publica sus últimos registros (sot/web.h); 0 si el sistema no la tiene */

#define CH_TICK 1
#define CH_FS 2
#define CH_SHELL 3
#define ROOM (sizeof(sot_trace_rec_t) + 8u)     /* lo que ocupa un registro en el anillo */
#define TAIL_DEFAULT 12u                        /* renglones de `trace tail` sin número: lo que entra en una respuesta */

static trace_t trace;
static sot_ring_t to_fs;
static sot_duplex_t shell;
static sot_ctl_resp_t resp;
static bool has_fs;
static uint64_t wm_restarts, published;

/* Deja en la página pública los registros nuevos. Un solo escritor (este PD) y un contador que es
 * impar mientras se escribe: quien lee y lo ve impar, o distinto al terminar, vuelve a leer. */
static void publish(void)
{
    sot_trace_tail_t *page = (sot_trace_tail_t *)tail_vaddr;
    if (!page || published == trace.seq) return;
    uint32_t odd = (page->seq + 1u) | 1u;
    __atomic_store_n(&page->seq, odd, __ATOMIC_RELEASE);
    page->magic = SOT_TRACE_TAIL_MAGIC;
    /* Los que faltan, o todos los que hay en memoria si se acumularon más de una vuelta. */
    uint64_t from = trace.seq - published > SOT_TRACE_TAIL_RECS ? trace.seq - SOT_TRACE_TAIL_RECS : published;
    for (uint64_t n = from + 1; n <= trace.seq; n++) {
        page->rec[(n - 1) % SOT_TRACE_TAIL_RECS] = trace.tail[(n - 1) % TRACE_TAIL];
    }
    page->last = trace.seq;
    for (unsigned s = 0; s < SOT_TRACE_SOURCES; s++) {
        page->lost[s] = trace.src[s].lost;
    }
    page->wm_restarts = wm_restarts;
    __atomic_store_n(&page->seq, odd + 1u, __ATOMIC_RELEASE);
    published = trace.seq;
}
_Static_assert(TRACE_TAIL == SOT_TRACE_TAIL_RECS, "la pagina publica guarda los mismos que la memoria de sot_trace");

static void collect(void)
{
    sot_trace_rec_t rec;
    bool sent = false;
    while ((!has_fs || sot_ring_space(&to_fs) >= ROOM) && trace_next(&trace, &rec)) {
        if (rec.source == SOT_TRACE_ZCORE
            && (rec.ev.kind == SOT_MEV_Z_WM_FAULT || rec.ev.kind == SOT_MEV_Z_WM_HANG || rec.ev.kind == SOT_MEV_Z_WM_RESTART)) {
            wm_restarts++;
        }
        if (has_fs) {
            sot_ring_put_rec(&to_fs, &rec, sizeof rec);
            sent = true;
        }
    }
    if (sent) {
        microkit_notify(CH_FS);
    }
    publish();
}

/* ---- control ---- */

static void say(const char *s)
{
    while (*s && resp.len < SOT_CTL_TEXT_MAX) {
        resp.text[resp.len++] = *s++;
    }
}

static void say_u(uint64_t v)
{
    char digits[21], *d = digits + sizeof digits - 1;
    *d = 0;
    do {
        *--d = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    say(d);
}

static void say_status(void)
{
    say("sotTrace: ");
    say_u(trace.seq);
    say(" registros en este arranque | hacia sotfs: ");
    say(has_fs ? "si" : "no hay disco");
    say("\nfuente    leidos  perdidos\n");
    for (unsigned s = 0; s < SOT_TRACE_SOURCES; s++) {
        say(sot_trace_source_name((uint8_t)s));
        say(trace.src[s].log ? "      " : "      (ausente) ");
        say_u(trace.src[s].cursor);
        say("  ");
        say_u(trace.src[s].lost);
        say("\n");
    }
}

static void say_recent(int slot, uint32_t wanted)
{
    static const sot_trace_rec_t *recent[TRACE_TAIL];
    char line[160];
    unsigned max = wanted == 0 || wanted > TRACE_TAIL ? TAIL_DEFAULT : wanted;
    unsigned n = trace_recent(&trace, slot, max, recent);
    if (n == 0) {
        say(slot < 0 ? "(sin registros todavia)" : "(sin registros de ese slot)");
        return;
    }
    /* Una respuesta, con renglones enteros. Si no entran todos, quedan afuera los más viejos: lo que
     * se muestra termina siempre en el último registro. */
    unsigned first = n;
    size_t room = SOT_CTL_TEXT_MAX - resp.len;
    while (first > 0) {
        size_t len = trace_line(recent[first - 1], line, sizeof line) + 1;
        if (len > room) break;
        room -= len;
        first--;
    }
    for (unsigned i = first; i < n; i++) {
        trace_line(recent[i], line, sizeof line);
        say(line);
        say("\n");
        sddf_dprintf("sot_trace: %s\n", line);                  /* y por el serie, como lo demás que se le muestra al operador */
    }
}

static void answer(const sot_ctl_req_t *q)
{
    resp.op = q->op;
    resp.seq = q->seq;
    resp.status = SOT_CTL_OK;
    resp.len = 0;
    if (q->op == SOT_CTL_PING) {
        say("sot_trace vivo");
    } else if (q->op == SOT_CTL_STATUS) {
        say_status();
    } else if (q->op == SOT_CTL_TRACE_TAIL) {
        say_recent(-1, q->arg[0]);
    } else if (q->op == SOT_CTL_TRACE_SLOT && q->arg[0] < L_SLOT_COUNT) {
        say_recent((int)q->arg[0], 0);
    } else {
        resp.status = SOT_CTL_ENOSYS;
        say("operacion no soportada por sot_trace");
    }
    sot_ring_put_rec(&shell.tx, &resp, SOT_CTL_RESP_HDR + resp.len);
}

static void shell_pump(void)
{
    uint8_t rec[sizeof(sot_ctl_req_t) + 64];
    bool answered = false;
    int n;
    while ((n = sot_ring_get_rec(&shell.rx, rec, sizeof rec)) != 0) {
        if (n < (int)sizeof(sot_ctl_req_t)) continue;
        sot_ctl_req_t q;
        memcpy(&q, rec, sizeof q);
        collect();                      /* lo que se muestra está al día */
        answer(&q);
        answered = true;
    }
    if (answered) {
        microkit_notify(CH_SHELL);
    }
}

void init(void)
{
    trace_init(&trace);
    trace_attach(&trace, SOT_TRACE_GATE, (const void *)gate_events_vaddr, L_EVENTS_SIZE);
    trace_attach(&trace, SOT_TRACE_SHADOW, (const void *)shadow_events_vaddr, L_EVENTS_SIZE);
    trace_attach(&trace, SOT_TRACE_ZCORE, (const void *)zcore_events_vaddr, L_EVENTS_SIZE);
    trace_attach(&trace, SOT_TRACE_ORCH, (const void *)orch_events_vaddr, L_EVENTS_SIZE);
    has_fs = fs_vaddr != 0;
    if (has_fs) {
        sot_ring_init(&to_fs, (void *)fs_vaddr, L_TRACE_RING);
    }
    sot_duplex_open(&shell, (void *)ctl_vaddr, L_CTL_RING, 1);
    sddf_dprintf("sot_trace: listo, %s\n", has_fs ? "guardando en sotDB" : "sin disco: solo en memoria");
}

void notified(microkit_channel ch)
{
    if (ch == CH_SHELL) {
        shell_pump();
    }
    collect();
}
