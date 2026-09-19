/*
 * daVE · cadena de deception · el porque y el contrato estan en policy.h.
 * Sin dependencias de seL4: se compila igual dentro de daVE y en el host.
 */
#include "policy.h"
#include "../nt/io.h"
#include <string.h>

/* Escribe `n` bytes en la memoria de la caja que hizo la llamada.
 *
 * ES LA PIEZA QUE FALTABA.  Los funtores de esta capa empezaron transformando
 * solo `*out`, y casi ninguna Nt* de consulta contesta por ahi: escriben en un
 * buffer del cliente.  O sea que la cadena estaba transformando un valor que
 * el binario no lee — un no-op silencioso, justo el defecto que esta capa
 * existe para no tener.  Se arregla dandole al funtor la caja. */
static int box_write(const dave_deception_ctx_t *ctx, uint64_t addr,
                     const void *src, size_t n)
{
    dave_io_ctx_t *c = ctx->box;
    if (!c || !c->mem.write || !addr) return -1;
    int rc = c->mem.write(c->mem.user, addr, src, n);
    if (rc == 0 && ctx->wrote) *ctx->wrote = 1;
    return rc;
}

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

    /* Y tambien si el funtor reescribio el BUFFER del cliente, que es donde
     * casi toda Nt* de consulta deja su respuesta.  Mirar solo `status` y
     * `out` dejaria fuera justo las mentiras que el binario si lee — la
     * auditoria diria "no mintio" mientras la politica cambia lo que la
     * muestra ve. */
    int wrote = 0;
    dave_deception_ctx_t c = *ctx;
    c.wrote = &wrote;

    for (uint8_t i = 0; i < p->n[cat]; ++i)
        status = p->f[cat][i].fn(p->f[cat][i].user, &c, status, out);

    if (status != st0 || (out && *out != out0) || wrote) p->mutated[cat]++;
    return status;
}

/* El puente con el despachador · su firma de hook no conoce dave_policy_t, y
 * eso es a proposito: nt_table no tiene por que saber que hay politicas. */
static uint32_t policy_hook_bridge(void *policy, void *call_ctx,
                                   dave_hook_cat_t cat,
                                   uint16_t id, uint32_t status,
                                   const uint64_t *args, uint64_t *out)
{
    dave_policy_t *p = policy;
    const dave_nt_entry_t *e = dave_nt_by_id(id);
    dave_deception_ctx_t ctx = {
        .cat = cat, .id = id,
        .name = e ? e->name : "(desconocida)",
        .args = args, .argc = e ? e->argc : 0,
        .box = call_ctx,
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
    (void)u; (void)out;
    /* NtQueryInformationProcess(Handle, Class, Buffer, Length, RetLen) */
    if (!ctx->args || ctx->argc < 5) return st;
    uint64_t cls = ctx->args[1], buf = ctx->args[2], len = ctx->args[3];

    /* DEBUG_FLAGS invierte el sentido: 1 = "no hay depurador".  Las otras dos
     * son un puntero/handle, donde 0 = "no hay".  Tratarlas igual diria lo
     * contrario de lo que se quiere en una de las tres. */
    if (cls == DAVE_PROCESS_DEBUG_PORT && len >= 8) {
        uint64_t z = 0;
        if (box_write(ctx, buf, &z, 8) != 0) return st;
        return DAVE_NT_STATUS_SUCCESS;
    }
    if (cls == DAVE_PROCESS_DEBUG_OBJECT_HANDLE) {
        /* Sin objeto de depuracion NT devuelve PORT_NOT_SET · el malware mira
         * el NTSTATUS, no el valor, asi que devolver exito con handle 0 seria
         * el tell en vez de taparlo. */
        return DAVE_STATUS_PORT_NOT_SET;
    }
    if (cls == DAVE_PROCESS_DEBUG_FLAGS && len >= 4) {
        uint32_t one = 1;
        if (box_write(ctx, buf, &one, 4) != 0) return st;
        return DAVE_NT_STATUS_SUCCESS;
    }
    return st;
}

/* «Esta maquina es un escritorio normal» · la otra mitad de la politica
 * limpia.  Menos de dos nucleos y un uptime ridiculo son dos de las
 * comprobaciones anti-sandbox mas baratas que hay. */
static uint32_t f_normal_machine(void *u, const dave_deception_ctx_t *ctx,
                                 uint32_t st, uint64_t *out)
{
    (void)u; (void)out;
    if (st != DAVE_NT_STATUS_SUCCESS) return st;
    /* NtQuerySystemInformation(Class, Buffer, Length, RetLen) */
    if (!ctx->args || ctx->argc < 4) return st;
    if (ctx->args[0] != 0 /* SystemBasicInformation */) return st;
    if (ctx->args[2] < 64) return st;
    uint8_t nproc = 8;
    if (box_write(ctx, ctx->args[1] + 56, &nproc, 1) != 0) return st;
    return st;
}

/* «Esta maquina es la de un analista» · un solo nucleo, que es lo que tiene
 * una VM de analisis levantada a mano. */
static uint32_t f_analyst_machine(void *u, const dave_deception_ctx_t *ctx,
                                  uint32_t st, uint64_t *out)
{
    (void)u; (void)out;
    if (st != DAVE_NT_STATUS_SUCCESS) return st;
    if (!ctx->args || ctx->argc < 4) return st;
    if (ctx->args[0] != 0) return st;
    if (ctx->args[2] < 64) return st;
    uint8_t nproc = 1;
    if (box_write(ctx, ctx->args[1] + 56, &nproc, 1) != 0) return st;
    return st;
}

/* «Si me estan depurando» · el reflejo exacto, para la politica honey. */
static uint32_t f_yes_debugger(void *u, const dave_deception_ctx_t *ctx,
                               uint32_t st, uint64_t *out)
{
    (void)u; (void)out;
    if (!ctx->args || ctx->argc < 5) return st;
    uint64_t cls = ctx->args[1], buf = ctx->args[2], len = ctx->args[3];
    if (cls == DAVE_PROCESS_DEBUG_PORT && len >= 8) {
        uint64_t port = 0xDEB0;
        if (box_write(ctx, buf, &port, 8) != 0) return st;
        return DAVE_NT_STATUS_SUCCESS;
    }
    if (cls == DAVE_PROCESS_DEBUG_OBJECT_HANDLE && len >= 8) {
        uint64_t h = 0x1C4;
        if (box_write(ctx, buf, &h, 8) != 0) return st;
        return DAVE_NT_STATUS_SUCCESS;
    }
    if (cls == DAVE_PROCESS_DEBUG_FLAGS && len >= 4) {
        uint32_t z = 0;
        if (box_write(ctx, buf, &z, 4) != 0) return st;
        return DAVE_NT_STATUS_SUCCESS;
    }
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
    dave_policy_add(p, DAVE_HOOK_SYSINFO,  f_normal_machine, NULL, "maquina-normal");
    dave_policy_add(p, DAVE_HOOK_TIMING,   f_timing_jitter,
                    &g_clean_timing, "timing-coherente");
}

void dave_policy_honey(dave_policy_t *p)
{
    dave_policy_init(p, "honey-environment");
    dave_policy_add(p, DAVE_HOOK_PROCINFO, f_yes_debugger, NULL, "con-depurador");
    dave_policy_add(p, DAVE_HOOK_SYSINFO,  f_analyst_machine, NULL, "maquina-analista");
    /* El timing NO se toca a proposito · la politica honey quiere que el
     * binario vea un sistema de analista, y un analista real no tiene el reloj
     * falseado.  Mentir en una categoria e inventar en otra es como se
     * construye un entorno incoherente, que es justo lo que delata. */
}
