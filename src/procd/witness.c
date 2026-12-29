/* sotOs · el contrato esta en include/procd/witness.h */
#include <procd/witness.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#define UART_BASE PROCD_WITNESS_PORT_FIRST
#include "../mgmtd/uart.h"

#define NOT_OUT    (-5)         /* -EIO */
#define NO_CHANNEL (-19)        /* -ENODEV */

static struct {
    uart_t   uart;
    bool     present;
    bool     stuck;             /* el ultimo envio no termino: hasta que drene se mira una sola vez */
    bool     torn;              /* quedo una linea a medias: la proxima empieza en renglon nuevo */
    uint64_t n;                 /* lineas que salieron */
} g_w;

static uint64_t tsc(void)
{
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

/* Espera un bit de LSR.  Acotado: cada mirada es una salida al hipervisor, y orch esta esperando la respuesta. */
static bool wait_lsr(uint8_t bit, unsigned looks)
{
    uint8_t lsr = 0;
    while (looks-- > 0) {
        if (uart_rd(&g_w.uart, UART_LSR, &lsr) != 0) return false;
        if (lsr & bit) return true;
    }
    return false;
}

static bool put(const char *s, size_t len)
{
    for (size_t at = 0; at < len; ) {
        if (!wait_lsr(LSR_THRE, UART_THRE_SPINS)) return false;
        for (unsigned i = 0; i < UART_FIFO_DEPTH && at < len; ++i, ++at)
            if (uart_wr(&g_w.uart, UART_RBR_THR, (uint8_t)s[at]) != 0) return false;
    }
#ifdef MUT_WITNESS_NO_WAIT      /* acusa con la linea todavia adentro de la UART */
    return true;
#endif
    return wait_lsr(LSR_TEMT, UART_THRE_SPINS);
}

static int send(const char *s, size_t len)
{
    /* Con el canal atascado, la espera larga ya se pago una vez: cada reintento cuesta una mirada. */
    if (!wait_lsr(LSR_TEMT, g_w.stuck ? 1 : UART_THRE_SPINS)) goto fail;
#ifndef MUT_WITNESS_GLUE        /* pega la linea nueva al resto de la cortada */
    if (g_w.torn && !put("\n", 1)) goto fail;
#endif
    g_w.torn = true;
    if (!put(s, len)) goto fail;
    if (g_w.stuck) printf("[procd] testigo · el canal volvio a drenar · n=%llu\n", (unsigned long long)g_w.n);
    g_w.stuck = g_w.torn = false;
    g_w.n++;
    return 0;
fail:
    if (!g_w.stuck)
        printf("[procd] testigo · EL CANAL NO DRENA · n=%llu · sin salida no hay acuse\n", (unsigned long long)g_w.n);
    g_w.stuck = true;
#ifdef MUT_WITNESS_SKIPS_N      /* el intento fallido gasta su numero */
    g_w.n++;
#endif
    return NOT_OUT;
}

__attribute__((format(printf, 1, 2)))
static int say(const char *fmt, ...)
{
    char line[256];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(line, sizeof line - 16, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= sizeof line - 16) return NOT_OUT;
    uint32_t h = 2166136261u;           /* FNV-1a: contra bytes perdidos en el camino, no contra una persona */
    for (int i = 0; i < n; ++i) h = (h ^ (uint8_t)line[i]) * 16777619u;
    n += snprintf(line + n, sizeof line - (size_t)n, " *%08x\n", (unsigned)h);
    return send(line, (size_t)n);
}

/* El nombre lo elige quien corre el programa: sin espacios, renglones ni asteriscos no puede fabricar un campo. */
static const char *safe(const char comm[16], char out[17])
{
    size_t k = 0;
    for (; k < 16 && comm[k]; ++k) {
        const char c = comm[k];
        out[k] = (c > ' ' && c < 0x7f && c != '*' && c != '=') ? c : '?';
    }
    if (k == 0) out[k++] = '-';
    out[k] = '\0';
    return out;
}

bool procd_witness_init(uint64_t cap)
{
    memset(&g_w, 0, sizeof g_w);
    g_w.uart.cap = cap;
    if (cap == 0 || !uart_present(&g_w.uart) || uart_init(&g_w.uart, cap) != 0) return false;
    g_w.present = true;
    g_w.torn = true;                    /* el archivo puede traer una linea cortada del arranque anterior */
    /* Si no sale, el primer cambio de tier vuelve a encontrarse con el canal atascado y no se acusa. */
    (void)say("sotos-testimonio v=1 n=%llu tsc=%llu", (unsigned long long)g_w.n, (unsigned long long)tsc());
    return true;
}

/* El primer renglon es la cabecera: si no pudo salir al arrancar, va antes que cualquier otro. */
static bool ready(void)
{
    return g_w.n != 0 ||
           say("sotos-testimonio v=1 n=0 tsc=%llu", (unsigned long long)tsc()) == 0;
}

int procd_witness_tier(const proc_t *p, unsigned from, unsigned to)
{
    char prog[17];
    if (!g_w.present) return 0;
    if (!ready()) return NOT_OUT;
    return say("tier n=%llu caja=%u pid=%u padre=%u de=%u a=%u tsc=%llu prog=%s", (unsigned long long)g_w.n, p->slot,
               p->synthetic_pid, p->ppid, from, to, (unsigned long long)tsc(), safe(p->comm, prog));
}

int procd_witness_born(const proc_t *p)
{
    char prog[17];
    if (!g_w.present) return 0;
    if (!ready()) return NOT_OUT;
    return say("nace n=%llu caja=%u pid=%u padre=%u a=%u tsc=%llu prog=%s", (unsigned long long)g_w.n, p->slot,
               p->synthetic_pid, p->ppid, (unsigned)p->tier, (unsigned long long)tsc(), safe(p->comm, prog));
}

int procd_witness_detail(uint64_t last_id, uint64_t events, uint64_t lost, const uint8_t sha[32])
{
    char hex[65];
    if (!g_w.present) return NO_CHANNEL;
    if (!ready()) return NOT_OUT;
    for (int i = 0; i < 32; ++i) snprintf(hex + 2 * i, 3, "%02x", sha[i]);
    return say("detalle n=%llu hasta=%llu eventos=%llu perdidos=%llu tsc=%llu sha256=%s", (unsigned long long)g_w.n,
               (unsigned long long)last_id, (unsigned long long)events, (unsigned long long)lost,
               (unsigned long long)tsc(), hex);
}
