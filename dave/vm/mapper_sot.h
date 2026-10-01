/*
 * daVE · backend de sotKernel del aplicador de planes · tipos.
 *
 * Solo lo incluye el build de sotKernel.  Las pruebas de host usan el backend falso
 * de src/test/dave_mapper_unit, que es el punto de que mapper.c no dependa de
 * sotKernel: la secuencia y los derechos se prueban sin arrancar una maquina.
 */
#ifndef DAVE_MAPPER_SOT_H
#define DAVE_MAPPER_SOT_H

#include "mapper.h"
#include <sot/types.h>
#include <lucas/gmtypes.h>

struct lucas_state;

/* Ver el comentario en `res[]`.  512 entradas · ~12 KiB por caja, que el
 * presupuesto estatico del servidor raiz aguanta. */
#define DAVE_SOT_MAX_RES 512

/* Ver el comentario en `sec[]`.  512 KiB por seccion, cuatro secciones y seis
 * vistas · ~10 KiB de estado por caja, y un techo que deja el arena entero
 * fuera del alcance de una sola peticion. */
#define DAVE_SEC_MAX_PAGES 128
#define DAVE_SEC_MAX_SEC     4
#define DAVE_SEC_MAX_VIEW    6

typedef struct {
    struct lucas_state *st;  /* la caja · su memoria es su arena (lucas/gm.h) */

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
        gm_res_t res;
    } res[DAVE_SOT_MAX_RES];
    int n_res;

    /* ── SECCIONES · las paginas son DE LA SECCION ────────────────────────
     *
     * Una seccion ES su conjunto de frames.  Mapear una vista no crea
     * paginas: COPIA el cap de cada frame en una ranura nueva y mapea la
     * copia.  sotKernel exige un cap por mapeo —un frame cap solo puede estar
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
        sot_cap_t  frame[DAVE_SEC_MAX_PAGES];
    } sec[DAVE_SEC_MAX_SEC];

    struct {
        uint64_t      id;                    /* 0 = libre */
        uint64_t      vaddr;
        uint32_t      n_pages;
        gm_res_t      res;                   /* los caps copiados los lleva el espacio de la caja (gm_map_shared) */
    } view[DAVE_SEC_MAX_VIEW];

    uint32_t n_sec_refused;
    /* Veces que se pidio una reserva con el registro lleno · un cero aqui es
     * lo que dice que el limite todavia alcanza.  Contarlo y no solo
     * rechazar: un rechazo silencioso se lee como «el programa pidio de
     * mas». */
    uint32_t n_res_full;
} dave_sot_map_t;

void dave_mapper_sot_bind(dave_map_backend_t *be, dave_sot_map_t *m);

#endif /* DAVE_MAPPER_SOT_H */
