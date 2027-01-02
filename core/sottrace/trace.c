/* SPDX-License-Identifier: MIT
 * trace · ver trace.h.
 */
#include <string.h>
#include "sha256.h"
#include "trace.h"

void trace_init(trace_t *t)
{
    memset(t, 0, sizeof *t);
}

void trace_attach(trace_t *t, unsigned source, const void *log, uint64_t bytes)
{
    if (source >= SOT_TRACE_SOURCES || !log || bytes <= sizeof(sot_mev_log_t)) return;
    t->src[source].log = (const sot_mev_log_t *)log;
    t->src[source].cap = (uint32_t)((bytes - sizeof(sot_mev_log_t)) / sizeof(sot_mev_t));
}

void trace_chain(const uint8_t previous[32], const sot_trace_rec_t *r, uint8_t out[32])
{
    uint8_t input[SOT_TRACE_CHAIN_INPUT];
    memcpy(input, previous, 32);
    for (unsigned i = 0; i < 8; i++) {
        input[32 + i] = (uint8_t)(r->seq >> (8 * i));       /* little-endian, fijo: lo recalcula otro programa */
    }
    input[40] = r->source;
    memcpy(input + 41, &r->ev, sizeof r->ev);
    mc_sha256(input, sizeof input, out);
}

/* Numera el registro, lo encadena y lo deja entre los recientes. */
static void seal(trace_t *t, sot_trace_rec_t *r)
{
    r->seq = ++t->seq;
    r->mount = 0;
    memset(r->_pad, 0, sizeof r->_pad);
    trace_chain(t->chain, r, r->chain);
    memcpy(t->chain, r->chain, sizeof t->chain);
    t->tail[(r->seq - 1) % TRACE_TAIL] = *r;
}

/* Lo próximo de una fuente: 1 = hay un registro en `out` (un evento, o el aviso de los que se
 * perdieron); 0 = nada que guardar por ahora. */
static int from_source(trace_t *t, unsigned source, sot_trace_rec_t *out)
{
    trace_source_t *s = &t->src[source];
    if (!s->log || s->cap == 0) return 0;
    for (;;) {
        uint64_t written = __atomic_load_n(&s->log->widx, __ATOMIC_ACQUIRE);
        if (written < s->cursor) {
            s->cursor = 0;                          /* la fuente arrancó de nuevo: se la lee desde su principio */
        }
        if (written - s->cursor > s->cap) {         /* se pisaron eventos sin leer: se dice cuántos */
            uint64_t lost = written - s->cap - s->cursor;
            s->cursor = written - s->cap;
            s->lost += lost;
            memset(out, 0, sizeof *out);
            out->source = (uint8_t)source;
            out->ev.kind = SOT_MEV_TRACE_LOST;
            out->ev.slot = SOT_TRACE_NO_SLOT;
            out->ev.seq = s->cursor;
            out->ev.len = lost > 0xffffffffu ? 0xffffffffu : (uint32_t)lost;
            return 1;
        }
        memset(out, 0, sizeof *out);
        out->source = (uint8_t)source;
        if (!sot_mev_next(s->log, s->cap, &s->cursor, &out->ev)) return 0;
        if (sot_trace_wanted(out->ev.kind)) return 1;
    }
}

int trace_next(trace_t *t, sot_trace_rec_t *out)
{
    for (unsigned tried = 0; tried < SOT_TRACE_SOURCES; tried++) {
        unsigned source = t->turn;
        t->turn = (t->turn + 1) % SOT_TRACE_SOURCES;
        if (from_source(t, source, out)) {
            seal(t, out);
            return 1;
        }
    }
    return 0;
}

unsigned trace_recent(const trace_t *t, int slot, unsigned max, const sot_trace_rec_t **out)
{
    uint64_t have = t->seq < TRACE_TAIL ? t->seq : TRACE_TAIL;
    unsigned n = 0;
    /* Del más nuevo hacia atrás hasta juntar `max`, y después se dan vuelta. */
    for (uint64_t back = 0; back < have && n < max; back++) {
        const sot_trace_rec_t *r = &t->tail[(t->seq - 1 - back) % TRACE_TAIL];
        /* Como enteros: un `slot` de 256 o más no es el slot 0 (lo encontró CBMC, tests/cbmc/trace_harness.c). */
        if (slot >= 0 && (int)sot_trace_slot(&r->ev) != slot) continue;
        out[n++] = r;
    }
    for (unsigned i = 0; i < n / 2; i++) {
        const sot_trace_rec_t *swap = out[i];
        out[i] = out[n - 1 - i];
        out[n - 1 - i] = swap;
    }
    return n;
}

/* ---- texto ---- */

typedef struct text {
    char *at;
    size_t left;
    size_t len;
} text_t;

static void put(text_t *x, const char *s)
{
    for (; *s; s++) {
        if (x->left > 1) {
            *x->at++ = *s;
            x->left--;
        }
        x->len++;
    }
}

static void put_u(text_t *x, uint64_t v)
{
    char digits[21], *d = digits + sizeof digits - 1;
    *d = 0;
    do {
        *--d = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    put(x, d);
}

static void put_hex(text_t *x, const uint8_t *bytes, unsigned n)
{
    static const char hex[] = "0123456789abcdef";
    for (unsigned i = 0; i < n; i++) {
        char pair[3] = { hex[bytes[i] >> 4], hex[bytes[i] & 15], 0 };
        put(x, pair);
    }
}

size_t trace_line(const sot_trace_rec_t *r, char *out, size_t cap)
{
    text_t x = { out, cap, 0 };
    put(&x, "#");
    put_u(&x, r->seq);
    put(&x, " ");
    put(&x, sot_trace_source_name(r->source));
    put(&x, " ");
    put(&x, sot_trace_kind(r->ev.kind));
    if (sot_trace_slot(&r->ev) != SOT_TRACE_NO_SLOT) {
        put(&x, " slot=");
        put_u(&x, r->ev.slot);
    }
    if (r->source == SOT_TRACE_GATE || r->source == SOT_TRACE_SHADOW) {
        unsigned shown = r->ev.len < 12 ? r->ev.len : 12;
        put(&x, " c");
        put_u(&x, r->ev.conn);
        put(&x, " st=");
        put_u(&x, r->ev.status);
        put(&x, " ");
        put_u(&x, r->ev.len);
        put(&x, "b ");
        put_hex(&x, r->ev.head, shown);
    } else if (r->ev.kind == SOT_MEV_TRACE_LOST) {
        put(&x, " ");
        put_u(&x, r->ev.len);
        put(&x, " eventos");
    } else if (r->source == SOT_TRACE_ZCORE) {
        put(&x, " cliente=");
        put_u(&x, r->ev.conn);
        put(&x, " dominio=");
        put_u(&x, r->ev.status);
        put(&x, " n=");
        put_u(&x, r->ev.len);
    } else {
        put(&x, " estado=");
        put_u(&x, r->ev.status);
    }
    put(&x, " ");
    put_hex(&x, r->chain, 6);
    if (cap) {
        *x.at = 0;
    }
    return x.len;
}
