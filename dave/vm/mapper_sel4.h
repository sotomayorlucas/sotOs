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

/* Ver el comentario en `res[]`.  512 entradas · ~12 KiB por caja, que el
 * presupuesto estatico del servidor raiz aguanta. */
#define DAVE_SEL4_MAX_RES 512

/* Ver el comentario en `sec[]`.  512 KiB por seccion, cuatro secciones y seis
 * vistas · ~10 KiB de estado por caja, y un techo que deja el arena entero
 * fuera del alcance de una sola peticion. */
#define DAVE_SEC_MAX_PAGES 128
#define DAVE_SEC_MAX_SEC     4
#define DAVE_SEC_MAX_VIEW    6

typedef struct {
    vspace_t *client;        /* el vspace de la caja */
    vspace_t *loader;        /* el de orch · por donde se copia */
    seL4_CNode client_vroot; /* la raiz de paginacion · para re-mapear con NX */
    vka_t    *vka;

    /* Reservas vivas · hay que guardarlas para poder deshacerlas.  Se buscan
     * por direccion porque el desenrollado solo conoce (vaddr, n_pages).
     *
     * EL LIMITE ES PROPIO, Y NO DAVE_MAP_MAX_RUNS.
     *
     * Lo era, y era un error de los que no se ven: DAVE_MAP_MAX_RUNS mide
     * las CORRIDAS DE UN PLAN DE CARGA (dos por seccion del PE, y un PE
     * tiene 96 secciones como mucho).  Pero aqui dentro no hay solo una
     * imagen: hay ademas una entrada por cada MEM_COMMIT que la caja pide
     * en tiempo de ejecucion, y de esos un programa cualquiera hace
     * cientos.  Dos cosas distintas contadas con la misma constante — otra
     * vez el mismo defecto — y la segunda desbordaba el limite de la
     * primera sin que el nombre lo insinuara. */
    struct {
        uint64_t      vaddr;
        uint64_t      n_pages;
        reservation_t res;
    } res[DAVE_SEL4_MAX_RES];
    int n_res;

    /* ── SECCIONES · las paginas son DE LA SECCION ────────────────────────
     *
     * Una seccion ES su conjunto de frames.  Mapear una vista no crea
     * paginas: COPIA el cap de cada frame en una ranura nueva y mapea la
     * copia.  seL4 exige un cap por mapeo —un frame cap solo puede estar
     * mapeado en un sitio— asi que la copia no es un rodeo: es el mecanismo.
     *
     * De ahi sale gratis lo unico que importa de verdad: dos vistas de la
     * misma seccion apuntan a los MISMOS frames, y escribir por una se ve
     * por la otra.  Un backend que pidiera paginas nuevas por vista
     * contestaria «exito» a todo y no compartiria nada.
     *
     * Los limites son chicos a proposito: cada frame se lleva un cslot de
     * los 8192 del arena, y una vista mas se lleva otro tanto.  Que una
     * peticion grande sea un NO —y no un agotamiento— es el hallazgo O13. */
    struct {
        uint64_t   id;                       /* obj_id de la seccion · 0 = libre */
        uint32_t   n_pages;
        seL4_CPtr  frame[DAVE_SEC_MAX_PAGES];
    } sec[DAVE_SEC_MAX_SEC];

    struct {
        uint64_t      id;                    /* 0 = libre */
        uint64_t      vaddr;
        uint32_t      n_pages;
        seL4_CPtr     copy[DAVE_SEC_MAX_PAGES];   /* los caps COPIADOS */
        reservation_t res;
    } view[DAVE_SEC_MAX_VIEW];

    uint32_t n_sec_refused;
    /* Veces que se pidio una reserva con el registro lleno · un cero aqui es
     * lo que dice que el limite todavia alcanza.  Contarlo y no solo
     * rechazar: un rechazo silencioso se lee como «el programa pidio de
     * mas». */
    uint32_t n_res_full;
} dave_sel4_map_t;

void dave_mapper_sel4_bind(dave_map_backend_t *be, dave_sel4_map_t *m);

#endif /* DAVE_MAPPER_SEL4_H */
