/*
 * witness_unit · el testigo de procd y el compromiso del detalle (decision 5 del ADR 0013), con el codigo real de
 * los dos lados: src/procd/{witness,handlers_lifecycle,table}.c y src/sottrace/{trace,commit}.c.
 *
 *   witness_unit CANAL DETALLE.ndjson      deja los dos archivos para tools/testimony-verify.py
 *
 * La UART es una 16550 cuyo lado del host se atasca y vuelve al azar.  Lo que tiene que valer SIEMPRE:
 *   · procd acusa un cambio solo si la linea entera ya salio de la UART, y si no salio no lo anota;
 *   · atascado, un intento no cuesta mas que unas miradas: orch esta esperando la respuesta;
 *   · con lo que salio, el verificador (escrito aparte, en Python) rehace la misma historia.
 */
#include <procd/proc.h>
#include <procd/proto.h>
#include <procd/events.h>
#include <procd/witness.h>
#include <sottrace/commit.h>
#include <sottrace/trace.h>
#include <sotk/abi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void procd_table_init(void *shm_base);
proc_t *procd_table_get(uint32_t slot);
procd_reply_t procd_handle_spawn(const procd_request_t *req);
procd_reply_t procd_handle_exit(const procd_request_t *req);
procd_reply_t procd_handle_set_tier(uint64_t badge, const procd_request_t *req, uint32_t tier);
procd_reply_t procd_handle_detail(uint64_t badge, uint64_t last, uint64_t events, uint64_t lost, const uint8_t sha[32]);
int g_wal_attached;
int sotfs_wal_log_procd_mut(const void *rec) { (void)rec; return 0; }
static procd_event_ring_t ring;
procd_event_ring_t *procd_shm_ring(void) { return &ring; }
void procd_event_publish(procd_event_ring_t *r, uint32_t k, uint32_t a, uint32_t b) { (void)r; (void)k; (void)a; (void)b; }

#define ORCH 0xA00Au
static unsigned long checks;
#define CHECK(c) do { checks++; if (!(c)) { fprintf(stderr, "[witness-unit] FAIL linea %d: %s\n", __LINE__, #c); exit(1); } } while (0)

/* ---- la UART ---- */
static struct { uint8_t fifo[16], scratch; unsigned len; bool blocked, absent; unsigned long looks, until; } u;
static char *out; static size_t out_len, out_cap;

static void drain(void)
{
    if (u.blocked || u.len == 0) return;
    if (out_len + u.len > out_cap) { out_cap = out_cap ? out_cap * 2 : 1 << 16; out = realloc(out, out_cap); CHECK(out); }
    const unsigned k = 1 + (unsigned)rand() % u.len;    /* sale de a poco: por eso hay que esperar */
    memcpy(out + out_len, u.fifo, k);
    out_len += k;
    memmove(u.fifo, u.fifo + k, u.len - k);
    u.len -= k;
}

int64_t fake_obj(uint64_t op, uint64_t cap, uint64_t port, uint64_t size, uint64_t val)
{
    const unsigned reg = (unsigned)(port - PROCD_WITNESS_PORT_FIRST);
    CHECK(cap == 7 && size == 1 && port >= PROCD_WITNESS_PORT_FIRST && port <= PROCD_WITNESS_PORT_LAST);
    if (op == SOT_OBJ_IOPORT_OUT) {
        if (reg == 7) u.scratch = (uint8_t)val;
        if (reg == 0 && val < 256 && u.len < sizeof u.fifo) u.fifo[u.len++] = (uint8_t)val;     /* lo que no entra se pierde */
        if (reg == 2) u.len = 0;                                                                /* FCR vacia el FIFO */
        return 0;
    }
    if (u.absent) return 0xFF;
    if (reg == 7) return u.scratch;
    if (reg != 5) return 0;
    u.looks++;
    /* Se atasca tambien a mitad de una linea: a veces menos de lo que procd espera, a veces mas. */
    if (u.blocked && u.until && u.looks >= u.until) u.blocked = false;
    else if (!u.blocked && rand() % 4000 == 0) {
        u.blocked = true;
        u.until = u.looks + (unsigned long)(rand() % 2 ? rand() % 3000 : 4097 + rand() % 60);
    }
    drain();
    return u.len ? 0 : 0x60;
}

/* ---- lo que tiene que haber salido ---- */
static bool line_out(const char *start)                 /* ¿la ULTIMA linea entera del canal empieza asi? */
{
    if (out_len == 0 || out[out_len - 1] != '\n') return false;
    size_t b = out_len - 1;
    while (b > 0 && out[b - 1] != '\n') b--;
    return out_len - b > strlen(start) && memcmp(out + b, start, strlen(start)) == 0;
}

static uint32_t born(unsigned tier, const char *comm)
{
    procd_request_t q = { 0 };
    q.spawn.initial_tier = tier;
    strncpy(q.spawn.comm, comm, sizeof q.spawn.comm - 1);
    procd_reply_t r = procd_handle_spawn(&q);
    if (tier == 0) { CHECK(r.result > 0); return r.out_slot; }
    if (r.result < 0) { CHECK(r.result == -5); return 0; }
    CHECK(line_out("nace n="));
    return r.out_slot;
}

static bool fall(uint32_t slot, unsigned to)
{
    proc_t *p = procd_table_get(slot);
    const unsigned from = p->tier;
    procd_request_t q = { .caller_slot = slot };
    procd_reply_t r = procd_handle_set_tier(ORCH, &q, to);
    if (r.result != 0) {
        CHECK(from != to);
        CHECK(r.result == -5 && p->tier == from);       /* no salio: no hay registro ni acuse */
        return false;
    }
    CHECK(p->tier == to && r.out_extra == PROCD_TIER_ACK(to));
    if (from != to) CHECK(line_out("tier n="));         /* acusado: ya esta afuera, entera */
    trace_emit_tier((int)(slot % SOTTRACE_MAX_SLOTS), p->synthetic_pid, from, to);
    return true;
}

static int detail(const sottrace_commit_t *c)
{
    const int rc = procd_handle_detail(ORCH, c->last_id, c->events, c->lost, c->sha).result;
    if (rc == 0) CHECK(line_out("detalle n="));
    CHECK(c->lost == 0);
    return rc;
}

static FILE *ndjson;
static void com2(const char *line) { fprintf(ndjson, "%s\r\n", line); }

static void event(int slot)
{
    static const char *const PATHS[] = { "/etc/shadow", "/tmp/\"x\"", "/root/.ssh/id_rsa", "/tmp/\x01\xff", "/etc/crontab" };
    const char *path = PATHS[rand() % 5];
    switch (rand() % 5) {
    case 0: trace_emit_canary(slot, 9, path); break;
    case 1: trace_emit_isolated_write_drop(slot, 9, path); break;
    case 2: trace_emit_persistence(slot, 9, path); break;
    case 3: trace_emit_net(slot, 9, 3, SG_EV_NET_CONNECT, 0x01020304, 0x5000, 10); break;
    default: trace_emit_enter(slot, 9, 1, NULL, 0); break;     /* caudal: no se exporta ni se resume */
    }
}

int main(int argc, char **argv)
{
    static uint64_t shm[(1u << 20) / 8];
    if (argc != 3) return 2;
    ndjson = fopen(argv[2], "wb");
    CHECK(ndjson);
    srand(20261229);
    procd_table_init(shm);

    /* sin UART: nada cambia, y el detalle avisa para que orch deje de resumir */
    u.absent = true;
    CHECK(!procd_witness_init(0) && !procd_witness_init(7));
    uint32_t s = born(0, "sh");
    { procd_request_t q = { .caller_slot = s }; CHECK(procd_handle_set_tier(ORCH, &q, 2).result == 0); }
    { const uint8_t sha[32] = { 0 }; CHECK(procd_handle_detail(ORCH, 1, 1, 0, sha).result == -19); }
    CHECK(out_len == 0);
    u.absent = false;
    procd_table_init(shm);

    /* arranca con el canal atascado: la cabecera sale despues, y antes que cualquier otra linea */
    u.blocked = true;
    u.until = u.looks + 2 * 4096 + 40;
    CHECK(procd_witness_init(7));
    g_trace_live = g_trace_json = 1;
    sottrace_set_text_sink(com2);
    sottrace_set_commit_sink(detail);

    /* un orch que no es orch */
    { procd_request_t q = { .caller_slot = 1 }; const uint8_t sha[32] = { 0 };
      CHECK(procd_handle_set_tier(0xA009, &q, 2).result == -1 && procd_handle_detail(0xA009, 1, 1, 0, sha).result == -1); }

    unsigned long refused = 0, moved = 0, births = 0;
    uint32_t live[24] = { 0 };
    for (int step = 0; step < 15000; ++step) {
        const int i = rand() % 24;
        if (!live[i]) {
            /* los nombres los elige el atacante: ninguno puede fabricar una linea */
            static const char *const COMM[] = { "sh", "", "a b", "x\ntier n=1 caja", "\xff*\x01=", "quince-letras-x" };
            const unsigned t = (unsigned)rand() % 4;
            live[i] = born(t, COMM[rand() % 6]);
            if (live[i] && t) births++;
            refused += !live[i];
        } else if (rand() % 6 == 0) {
            procd_request_t q = { .caller_slot = live[i] };
            CHECK(procd_handle_exit(&q).result >= 0);
            live[i] = 0;
        } else {
            const unsigned long looks = u.looks;
            const bool was_stuck = u.blocked && u.len != 0;
            const unsigned to = (unsigned)rand() % 4;
            const unsigned was = procd_table_get(live[i])->tier;
            if (fall(live[i], to)) moved += was != to;
            else {
                refused++;
                if (was_stuck && u.blocked) CHECK(u.looks - looks <= 4 || u.looks - looks > 4096);
                if (u.blocked && u.len) {               /* el segundo intento ya no espera */
                    const unsigned long again = u.looks;
                    const unsigned from = procd_table_get(live[i])->tier;
                    if (!fall(live[i], from == 2 ? 1 : 2) && u.blocked) CHECK(u.looks - again <= 2 || u.looks - again > 4096);
                }
            }
        }
        for (int k = rand() % 4; k > 0; --k) event(rand() % SOTTRACE_MAX_SLOTS);
        if (rand() % 200 == 0) {        /* al nacer una sesion su celda cuenta cientos de cosas en una sola pasada */
            const int slot = rand() % SOTTRACE_MAX_SLOTS;
            for (int k = 0; k < 600; ++k) event(slot);
        }
        if (rand() % 50 == 0) sottrace_reset_slot(rand() % SOTTRACE_MAX_SLOTS); /* la celda se reusa con eventos sin volcar */
        sottrace_drain_to_serial();
        sottrace_commit_tick();
    }
    /* que termine de salir lo ultimo */
    for (int k = 0; k < 2000000 && !line_out("detalle n="); ++k) { u.blocked = false; sottrace_commit_tick(); }
    CHECK(line_out("detalle n="));
    CHECK(refused > 300 && moved > 4000 && births > 1000);        /* si no, no se probo nada */

    FILE *f = fopen(argv[1], "wb");
    CHECK(f && fwrite(out, 1, out_len, f) == out_len && fclose(f) == 0 && fclose(ndjson) == 0);
    fprintf(stderr, "[witness-unit] OK · %lu comprobaciones · %lu cambios y %lu nacimientos afuera antes del acuse, %lu negados con el canal atascado\n",
            checks, moved, births, refused);
    return 0;
}
