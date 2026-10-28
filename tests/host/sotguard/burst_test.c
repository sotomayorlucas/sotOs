/* H5 · la regla de rafagas de sotGuard mide tiempo, no eventos.
 *
 * Compila el bus y el motor reales (src/sotguard) con un reloj de mentira y
 * recorre el camino de orch: el productor emite con su contador por sitio
 * (como src/lucas/anomaly.c), el bus sella con el reloj, el pump drena con
 * cursor (sotguard_since) y el motor decide.  Un caso por propiedad:
 *
 *   slow    50 escrituras separadas 20 ms (cinco por ventana de 100 ms): ningun veredicto
 *   burst   escrituras cada 10 us: un veredicto, en la 11.a, y uno solo
 *           aunque sigan 30 mas en la misma ventana
 *   replay  5 escrituras en 0,1 ms y 20 ticks del pump: cada evento llega una
 *           vez al motor, asi que no hay rafaga
 *   noclock sin ticks por ms el motor no adivina: ni con 40 seguidas
 *   lap     el anillo da la vuelta entre dos ticks: el pump cuenta lo perdido
 *           y no devuelve eventos repetidos
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sotguard/engine.h>
#include <sotguard/event.h>
#include <sotfs/wal.h>

int g_wal_attached = 0;
int sotfs_wal_log_anomaly_ev(const sotfs_wal_payload_anomaly_ev_t *p) { (void)p; return 0; }

#define TICKS_PER_MS 1000000ULL          /* un "TSC" de 1 GHz */
static uint64_t g_now = 5000000ULL;
static uint64_t fake_clock(void) { return g_now; }

static uint64_t g_cursor, g_lost;
static unsigned g_verdicts, g_evals, g_last_verdict_at;
static uint64_t g_producer_seq;

static void reset(int with_clock)
{
    sotguard_event_init();
    sotguard_engine_init();
    sotguard_set_clock(fake_clock);
    sotguard_engine_set_ticks_per_ms(with_clock ? TICKS_PER_MS : 0);
    g_cursor = sotguard_total_emitted();
    g_lost = g_verdicts = g_evals = g_last_verdict_at = 0;
}

static void write_ev(uint32_t pid)
{
    sotguard_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.pid = pid;
    ev.type = SG_EV_FS_WRITE;
    ev.timestamp = ++g_producer_seq;     /* lo que ponen los productores */
    ev.detail.fs.fd = 3;
    ev.detail.fs.bytes = 1;
    if (sotguard_emit(&ev) != 0) abort();
}

/* src/orch/sotguard_pump.c, sin el printf */
static void pump(void)
{
    sotguard_event_t buf[32];
    size_t n;
    while ((n = sotguard_since(&g_cursor, buf, 32, &g_lost)) > 0) {
        for (size_t i = 0; i < n; i++) {
            sotguard_rule_result_t v;
            memset(&v, 0, sizeof(v));
            g_evals++;
            if (sotguard_engine_eval(&buf[i], &v) && v.rule == SG_RULE_BURST_WRITES) {
                g_verdicts++;
                g_last_verdict_at = g_evals;
            }
        }
    }
}

static int fail(const char *c, const char *why)
{
    printf("FAIL · %s · %s (veredictos=%u evaluados=%u perdidos=%lu)\n", c, why,
           g_verdicts, g_evals, (unsigned long)g_lost);
    return 1;
}

int main(int argc, char **argv)
{
    const char *c = argc > 1 ? argv[1] : "";
    if (!strcmp(c, "slow")) {
        reset(1);
        for (int i = 0; i < 50; i++) { write_ev(7); g_now += 20 * TICKS_PER_MS; pump(); }
        if (g_verdicts) return fail(c, "50 escrituras a 20 ms cada una dieron rafaga");
    } else if (!strcmp(c, "burst")) {
        reset(1);
        for (int i = 0; i < 41; i++) { write_ev(7); g_now += TICKS_PER_MS / 100; if (i % 4 == 0) pump(); }
        pump();
        /* 41 escrituras cada 10 us caben en una sola ventana: un solo
         * veredicto, en la 11.a */
        if (g_verdicts != 1) return fail(c, "una rafaga tiene que dar exactamente un veredicto");
        if (g_last_verdict_at != 11) return fail(c, "el veredicto no salio en la escritura 11");
    } else if (!strcmp(c, "replay")) {
        reset(1);
        for (int i = 0; i < 5; i++) { write_ev(7); g_now += TICKS_PER_MS / 50; }
        for (int t = 0; t < 20; t++) pump();
        if (g_evals != 5) return fail(c, "el pump evaluo eventos que ya habia visto");
        if (g_verdicts) return fail(c, "5 escrituras releidas dieron rafaga");
    } else if (!strcmp(c, "noclock")) {
        reset(0);
        for (int i = 0; i < 40; i++) write_ev(7);
        pump();
        if (g_verdicts) return fail(c, "sin reloj el motor declaro una rafaga");
    } else if (!strcmp(c, "lap")) {
        reset(1);
        for (int i = 0; i < SOTGUARD_RING_CAPACITY + 44; i++) { write_ev(9); g_now += 500 * TICKS_PER_MS; }
        pump();
        if (g_lost != 44) return fail(c, "el pump no conto los eventos pisados");
        if (g_evals != SOTGUARD_RING_CAPACITY) return fail(c, "el pump no devolvio el anillo entero una vez");
        pump();
        if (g_evals != SOTGUARD_RING_CAPACITY) return fail(c, "un segundo tick sin eventos nuevos evaluo algo");
    } else {
        fprintf(stderr, "uso: %s slow|burst|replay|noclock|lap\n", argv[0]);
        return 2;
    }
    return 0;
}
