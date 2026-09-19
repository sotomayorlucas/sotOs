/*
 * daVE · frame de syscall cruda → argumentos · el porque esta en frame.h.
 */
#include "frame.h"
#include <string.h>

int dave_nt_args_from_frame(const dave_nt_frame_t *f, uint8_t argc,
                            const dave_nt_mem_t *mem,
                            uint64_t out[DAVE_NT_MAX_ARGS])
{
    if (!f || !out) return DAVE_FRAME_E_ARG;
    if (argc > DAVE_NT_MAX_ARGS) return DAVE_FRAME_E_ARGC;

    /* Se cera ENTERO antes de nada.  Una posicion sin usar con el valor de la
     * llamada anterior se lee rio abajo como si fuera de esta. */
    memset(out, 0, sizeof(uint64_t) * DAVE_NT_MAX_ARGS);

    const uint64_t reg[4] = { f->r10, f->rdx, f->r8, f->r9 };
    uint8_t n_reg = argc < 4 ? argc : 4;
    for (uint8_t i = 0; i < n_reg; ++i) out[i] = reg[i];

    if (argc <= 4) return DAVE_FRAME_OK;

    /* La pila tiene que ser creible ANTES de leerla.  Un rsp nulo o
     * desalineado no es "una lectura que falla": es un frame que no puede ser
     * el de una llamada, y tratarlo como tal produciria argumentos con forma
     * de dato. */
    if (f->rsp == 0 || (f->rsp & 7u) != 0) return DAVE_FRAME_E_RSP;
    if (!mem || !mem->read) return DAVE_FRAME_E_ARG;

    for (uint8_t i = 4; i < argc; ++i) {
        uint64_t v = 0;
        uint64_t at = f->rsp + DAVE_FRAME_STACK_OFF(i);
        if (at < f->rsp) return DAVE_FRAME_E_RSP;          /* desbordamiento */
        if (mem->read(mem->user, at, &v, sizeof(v)) != 0) {
            /* NO se rellena con ceros · ver la nota de frame.h.  Y se borra lo
             * ya leido: devolver argumentos a medias invita a que un llamador
             * que ignore el codigo de error despache con basura. */
            memset(out, 0, sizeof(uint64_t) * DAVE_NT_MAX_ARGS);
            return DAVE_FRAME_E_STACK;
        }
        out[i] = v;
    }
    return DAVE_FRAME_OK;
}

/* ── el camino completo · fault → argumentos → tabla ──────────────────────*/

uint32_t dave_nt_dispatch_frame(void *ctx, uint32_t build,
                                const dave_nt_frame_t *f,
                                const dave_nt_mem_t *mem, uint64_t *out)
{
    if (!f) return DAVE_NT_STATUS_INVALID_SYSCALL;

    /* El numero primero, porque de el sale el argc · leer la pila antes de
     * saber cuantos argumentos hay seria leer de mas, y leer de mas en la pila
     * del cliente es exactamente lo que este modulo no puede hacer. */
    uint16_t id = dave_nt_id_from_raw_syscall(build, (uint32_t)f->rax);
    if (id == DAVE_NT_ID_NONE)
        return dave_nt_reject_raw(build, (uint32_t)f->rax, NULL);

    const dave_nt_entry_t *e = dave_nt_by_id(id);
    uint64_t args[DAVE_NT_MAX_ARGS];
    int rc = dave_nt_args_from_frame(f, e->argc, mem, args);
    if (rc != DAVE_FRAME_OK) {
        /* No se despacha.  Un frame que no se pudo decodificar y se despacha
         * igual ejecuta la Nt* con argumentos que el proceso nunca paso — y
         * eso no falla, produce un resultado equivocado. */
        dave_nt_count_bad_frame();
        return DAVE_STATUS_ACCESS_VIOLATION;
    }
    return dave_nt_dispatch(ctx, id, args, out);
}
