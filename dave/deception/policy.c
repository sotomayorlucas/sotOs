/*
 * daVE · cadena de deception · el porque y el contrato estan en policy.h.
 * Sin dependencias de seL4: se compila igual dentro de daVE y en el host.
 */
#include "policy.h"
#include <string.h>

void dave_policy_init(dave_policy_t *p, const char *name)
{
    if (!p) return;
    memset(p, 0, sizeof(*p));
    p->name = name ? name : "(sin nombre)";
}

int dave_policy_add(dave_policy_t *p, dave_hook_cat_t cat,
                    dave_functor_t fn, void *user, const char *name)
{
    if (!p || !fn) return 0;
    if ((int)cat < 0 || (int)cat >= DAVE_HOOK_MAX) return 0;
    if (p->n[cat] >= DAVE_POLICY_MAX_PER_CAT) {
        /* Se CUENTA.  Una politica que silenciosamente no instala un funtor
         * miente sobre lo que miente — y despues, cuando una muestra no toma
         * la rama esperada, se busca el error en el binario en vez de en la
         * politica. */
        p->overflow++;
        return 0;
    }
    uint8_t i = p->n[cat]++;
    p->f[cat][i].fn   = fn;
    p->f[cat][i].user = user;
    p->f[cat][i].name = name ? name : "(anonimo)";
    return 1;
}

uint32_t dave_policy_apply(dave_policy_t *p, const dave_deception_ctx_t *ctx,
                           uint32_t status, uint64_t *out)
{
    if (!p || !ctx) return status;
    dave_hook_cat_t cat = ctx->cat;
    if ((int)cat < 0 || (int)cat >= DAVE_HOOK_MAX) return status;
    if (p->n[cat] == 0) return status;          /* F_0 · identidad exacta */

    p->applied[cat]++;

    /* Se recuerda el estado de ENTRADA para saber si algo cambio de verdad.
     * "Se aplico" y "mintio" son hechos distintos: un funtor puede correr y
     * decidir no tocar nada en ese caso concreto, y contar las dos cosas como
     * una sola haria que la auditoria diga que se mintio cuando no. */
    uint32_t st0 = status;
    uint64_t out0 = out ? *out : 0;

    for (uint8_t i = 0; i < p->n[cat]; ++i)
        status = p->f[cat][i].fn(p->f[cat][i].user, ctx, status, out);

    if (status != st0 || (out && *out != out0)) p->mutated[cat]++;
    return status;
}

/* El puente con el despachador · su firma de hook no conoce dave_policy_t, y
 * eso es a proposito: nt_table no tiene por que saber que hay politicas. */
static uint32_t policy_hook_bridge(void *policy, dave_hook_cat_t cat,
                                   uint16_t id, uint32_t status,
                                   const uint64_t *args, uint64_t *out)
{
    dave_policy_t *p = policy;
    const dave_nt_entry_t *e = dave_nt_by_id(id);
    dave_deception_ctx_t ctx = {
        .cat = cat, .id = id,
        .name = e ? e->name : "(desconocida)",
        .args = args, .argc = e ? e->argc : 0,
    };
    return dave_policy_apply(p, &ctx, status, out);
}

void dave_policy_install(dave_policy_t *p)
{
    dave_nt_set_hook(p ? policy_hook_bridge : NULL, p);
}

/* ── funtores de las politicas incorporadas ─────────────────────────────── */

/* «No me estan depurando» · la respuesta a las tres consultas que usa
 * practicamente todo binario evasivo antes de decidir si corre.
 *
 * Se mira la CLASE pedida (args[1] de NtQueryInformationProcess) y solo se
 * toca esa: sobreescribir `out` para cualquier consulta de proceso seria
 * romper las que no tienen nada que ver, y un binario que pide su nombre de
 * imagen y recibe un cero sabe tanto como uno que detecta el depurador. */
static uint32_t f_no_debugger(void *u, const dave_deception_ctx_t *ctx,
                              uint32_t st, uint64_t *out)
{
    (void)u;
    if (!ctx->args || ctx->argc < 2 || !out) return st;
    uint64_t cls = ctx->args[1];
    if (cls == DAVE_PROCESS_DEBUG_PORT ||
        cls == DAVE_PROCESS_DEBUG_OBJECT_HANDLE ||
        cls == DAVE_PROCESS_DEBUG_FLAGS) {
        /* DEBUG_FLAGS invierte el sentido: 1 = "no hay depurador".  Las otras
         * dos son un puntero/handle, donde 0 = "no hay".  Tratarlas igual
         * seria decir lo contrario de lo que se quiere en una de las tres. */
        *out = (cls == DAVE_PROCESS_DEBUG_FLAGS) ? 1u : 0u;
        return DAVE_NT_STATUS_SUCCESS;
    }
    return st;
}

/* «Si me estan depurando» · el reflejo exacto, para la politica honey. */
static uint32_t f_yes_debugger(void *u, const dave_deception_ctx_t *ctx,
                               uint32_t st, uint64_t *out)
{
    (void)u;
    if (!ctx->args || ctx->argc < 2 || !out) return st;
    uint64_t cls = ctx->args[1];
    if (cls == DAVE_PROCESS_DEBUG_PORT)           { *out = 0xDEB0u; return DAVE_NT_STATUS_SUCCESS; }
    if (cls == DAVE_PROCESS_DEBUG_OBJECT_HANDLE)  { *out = 0x1C4u;  return DAVE_NT_STATUS_SUCCESS; }
    if (cls == DAVE_PROCESS_DEBUG_FLAGS)          { *out = 0u;      return DAVE_NT_STATUS_SUCCESS; }
    return st;
}

/* Jitter de temporizacion · un contador que avanza de forma plausible.
 *
 * NO se hace que el tiempo no avance: un QPC que devuelve siempre lo mismo es
 * una huella mas fuerte que cualquier artefacto de VM.  Lo que se controla es
 * que el avance sea COHERENTE entre llamadas, que es lo que un binario mide
 * cuando cronometra su propio arranque para detectar instrumentacion. */
struct timing_state { uint64_t tick; uint64_t step; };
static struct timing_state g_clean_timing = { 0x1000000ull, 10000ull };

static uint32_t f_timing_jitter(void *u, const dave_deception_ctx_t *ctx,
                                uint32_t st, uint64_t *out)
{
    struct timing_state *s = u;
    if (!s || !out) return st;
    (void)ctx;
    /* Avance determinista con una variacion chica · reproducible para el
     * analisis, y sin el escalon perfecto que delata un contador sintetico. */
    s->tick += s->step + (s->tick & 0x3F);
    *out = s->tick;
    return DAVE_NT_STATUS_SUCCESS;
}

void dave_policy_clean_sandbox(dave_policy_t *p)
{
    dave_policy_init(p, "sandbox-limpio");
    dave_policy_add(p, DAVE_HOOK_PROCINFO, f_no_debugger, NULL, "sin-depurador");
    dave_policy_add(p, DAVE_HOOK_TIMING,   f_timing_jitter,
                    &g_clean_timing, "timing-coherente");
}

void dave_policy_honey(dave_policy_t *p)
{
    dave_policy_init(p, "honey-environment");
    dave_policy_add(p, DAVE_HOOK_PROCINFO, f_yes_debugger, NULL, "con-depurador");
    /* El timing NO se toca a proposito · la politica honey quiere que el
     * binario vea un sistema de analista, y un analista real no tiene el reloj
     * falseado.  Mentir en una categoria e inventar en otra es como se
     * construye un entorno incoherente, que es justo lo que delata. */
}
