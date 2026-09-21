/* sotOs · Sentinel · ver sentinel.h */
#include "sentinel.h"

static SentinelEvent g_ev[SENTINEL_MAX_EV];
static int g_n;        /* cuantos hay              */
static int g_head;     /* donde entra el proximo   */

/* Los totales NO viven en el anillo · ver sentinel.h */
static uint32_t g_total;
static uint32_t g_total_div;

/* Por dominio, descubiertos sobre la marcha · ver sentinel.h */
static char     g_dom[SENTINEL_MAX_DOM][SENTINEL_STR_MAX];
static uint32_t g_dom_n[SENTINEL_MAX_DOM];
static int      g_dom_used;


static void cpy(char *d, const char *s)
{
    int i = 0;
    if (!s) { d[0] = 0; return; }
    while (s[i] && i < SENTINEL_STR_MAX - 1) { d[i] = s[i]; ++i; }
    d[i] = 0;
}

static int s_eq(const char *a, const char *b)
{
    while (*a && *a == *b) { ++a; ++b; }
    return *a == 0 && *b == 0;
}

static void dom_bump(const char *d)
{
    if (!d || !*d) return;
    for (int i = 0; i < g_dom_used; ++i)
        if (s_eq(g_dom[i], d)) { ++g_dom_n[i]; return; }
    if (g_dom_used >= SENTINEL_MAX_DOM) return;   /* no se inventa un slot */
    cpy(g_dom[g_dom_used], d);
    g_dom_n[g_dom_used] = 1;
    ++g_dom_used;
}

void sentinel_note(SentinelKind kind, int32_t pid, const char *domain,
                   const char *ground_truth, const char *presented,
                   const char *observation)
{
    SentinelEvent *e = &g_ev[g_head];
    e->kind = (uint8_t)kind;
    e->pid  = pid;
    cpy(e->domain, domain);
    cpy(e->ground_truth, ground_truth);
    cpy(e->presented, presented);
    cpy(e->observation, observation);
    g_head = (g_head + 1) % SENTINEL_MAX_EV;
    if (g_n < SENTINEL_MAX_EV) ++g_n;

    ++g_total;
    if (!s_eq(e->ground_truth, e->presented)) ++g_total_div;
    dom_bump(e->domain);
}

uint32_t sentinel_total(void)             { return g_total; }
uint32_t sentinel_total_divergences(void) { return g_total_div; }

int sentinel_count(void) { return g_n; }

/* En orden de llegada · el indice 0 es el mas viejo que sobrevive. */
const SentinelEvent *sentinel_at(int i)
{
    if (i < 0 || i >= g_n) return 0;
    int start = (g_n == SENTINEL_MAX_EV) ? g_head : 0;
    return &g_ev[(start + i) % SENTINEL_MAX_EV];
}

void sentinel_reset(void) {
    g_n = 0; g_head = 0; g_total = 0; g_total_div = 0;
    g_dom_used = 0;
    for (int i = 0; i < SENTINEL_MAX_DOM; ++i) { g_dom[i][0] = 0; g_dom_n[i] = 0; }
}

int         sentinel_domain_count(void)      { return g_dom_used; }
const char *sentinel_domain_name(int i)
{ return (i >= 0 && i < g_dom_used) ? g_dom[i] : ""; }
uint32_t    sentinel_domain_events(int i)
{ return (i >= 0 && i < g_dom_used) ? g_dom_n[i] : 0u; }

int sentinel_divergences(void)
{
    int k = 0;
    for (int i = 0; i < g_n; ++i) {
        const SentinelEvent *e = sentinel_at(i);
        if (!s_eq(e->ground_truth, e->presented)) ++k;
    }
    return k;
}
