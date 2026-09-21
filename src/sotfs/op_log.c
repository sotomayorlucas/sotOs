#include <sotfs/op_log.h>

/* Ver include/sotfs/op_log.h para POR QUE esto existe (esta medido ahi). */

struct burst {
    uint64_t      ident;   /* identidad de la operacion en curso */
    unsigned long run;     /* cuantas van seguidas con esa identidad */
    unsigned long muted;   /* cuantas se callaron en esta racha */
};

static struct burst g_b[SOT_BURST_N];
static unsigned long g_muted_total;

int sot_burst_ok(int stream, uint64_t ident)
{
    if (stream < 0 || stream >= SOT_BURST_N) return 1;  /* ante la duda, hablar */
    struct burst *b = &g_b[stream];

    if (b->ident != ident || b->run == 0) {   /* cambio de identidad · racha nueva */
        b->ident = ident;
        b->run   = 1;
        b->muted = 0;
        return 1;
    }

    b->run++;
    if (b->run <= SOT_BURST_HEAD) return 1;
    if (b->run % SOT_BURST_EVERY == 0) return 1;   /* un latido cada tanto */

    b->muted++;
    g_muted_total++;
    return 0;
}

unsigned long sot_burst_muted(int stream)
{
    if (stream < 0 || stream >= SOT_BURST_N) return 0;
    return g_b[stream].muted;
}

unsigned long sot_burst_muted_total(void) { return g_muted_total; }
