/*
 * daVE · aplicar un plan de mapeo · el porque esta en mapper.h.
 */
#include "mapper.h"

const char *dave_mapper_strerror(int err)
{
    switch (err) {
    case DAVE_MAPPER_OK:      return "ok";
    case DAVE_MAPPER_E_PLAN:  return "el plan no es una particion";
    case DAVE_MAPPER_E_IMAGE: return "el buffer de imagen no cubre el span";
    case DAVE_MAPPER_E_MAP:   return "fallo al mapear una corrida";
    case DAVE_MAPPER_E_COPY:  return "fallo al copiar el contenido";
    case DAVE_MAPPER_E_ARG:   return "argumento invalido";
    default:                  return "error desconocido";
    }
}

/* Deshace las corridas [0, done) en orden INVERSO.
 *
 * Inverso y no directo porque es el orden en que se construyeron: deshacer en
 * el mismo orden funcionaria con este backend, pero cualquier backend con
 * estado acumulado (un arbol de tablas de paginas que se poda al vaciarse) lo
 * agradece, y el coste de hacerlo bien es un signo menos. */
static int unwind(const dave_map_plan_t *p, const dave_map_backend_t *be,
                  int done)
{
    int n = 0;
    for (int i = done - 1; i >= 0; --i) {
        if (be->unmap_run)
            be->unmap_run(be->user, p->runs[i].vaddr, p->runs[i].n_pages);
        n++;
    }
    return n;
}

int dave_map_apply(const dave_map_plan_t *p, const uint8_t *image,
                   size_t image_len, const dave_map_backend_t *be,
                   int *unwound)
{
    if (unwound) *unwound = 0;
    if (!p || !be || !be->map_run || !be->copy_in) return DAVE_MAPPER_E_ARG;

    /* El plan se comprueba ANTES de tocar el vspace.  Es el mismo invariante
     * que el test rompe a mano; aqui es la guarda que impide que un plan mal
     * construido rio arriba deje una caja a medio montar. */
    if (!dave_map_plan_check(p)) return DAVE_MAPPER_E_PLAN;

    /* Y la imagen tiene que cubrir el span entero.  Si no, alguna corrida
     * copiaria desde fuera del buffer — que es leer memoria de la muestra
     * ANTERIOR en un cargador que detona malware. */
    if (!image || image_len < p->span) return DAVE_MAPPER_E_IMAGE;

    for (int i = 0; i < p->n_runs; ++i) {
        const dave_map_run_t *r = &p->runs[i];

        /* Los derechos son los del PLAN, siempre.  Mapear con "todos" para
         * simplificar y apretar despues es como lucAs se quedo sin DEP en todo
         * el puerto: el binario arranca igual, y por eso nadie lo nota. */
        if (be->map_run(be->user, r->vaddr, r->n_pages, r->prot) != 0) {
            int u = unwind(p, be, i);
            if (unwound) *unwound = u;
            return DAVE_MAPPER_E_MAP;
        }

        if (r->copy_len == 0) continue;   /* frame cerado · nada que escribir */

        if (be->copy_in(be->user, p->base + r->img_off,
                        image + r->img_off, r->copy_len) != 0) {
            /* i+1 · la corrida que acaba de mapearse tambien se deshace. */
            int u = unwind(p, be, i + 1);
            if (unwound) *unwound = u;
            return DAVE_MAPPER_E_COPY;
        }
    }
    return DAVE_MAPPER_OK;
}
