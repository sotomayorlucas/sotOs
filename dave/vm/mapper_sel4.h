/*
 * daVE · backend de seL4 del aplicador de planes · tipos.
 *
 * Solo lo incluye el build de seL4.  Las pruebas de host usan el backend falso
 * de src/test/dave_mapper_unit, que es el punto de que mapper.c no dependa de
 * seL4: la secuencia y los derechos se prueban sin arrancar una maquina.
 */
#ifndef DAVE_MAPPER_SEL4_H
#define DAVE_MAPPER_SEL4_H

#include "mapper.h"
#include <sel4/sel4.h>
#include <vspace/vspace.h>
#include <vka/vka.h>

typedef struct {
    vspace_t *client;        /* el vspace de la caja */
    vspace_t *loader;        /* el de orch · por donde se copia */
    seL4_CNode client_vroot; /* la raiz de paginacion · para re-mapear con NX */
    vka_t    *vka;

    /* Reservas vivas · hay que guardarlas para poder deshacerlas.  Se buscan
     * por direccion porque el desenrollado solo conoce (vaddr, n_pages). */
    struct {
        uint64_t      vaddr;
        uint64_t      n_pages;
        reservation_t res;
    } res[DAVE_MAP_MAX_RUNS];
    int n_res;
} dave_sel4_map_t;

void dave_mapper_sel4_bind(dave_map_backend_t *be, dave_sel4_map_t *m);

#endif /* DAVE_MAPPER_SEL4_H */
