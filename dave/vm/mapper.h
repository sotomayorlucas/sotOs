/*
 * daVE · aplicar un plan de mapeo · Hito 1a
 *
 * `dave_map_plan` decide QUE va donde y con que derechos.  Esto lo EJECUTA.
 *
 * POR QUE HAY UN BACKEND INYECTADO Y NO LLAMADAS A sotKernel AQUI
 *
 * La secuencia —reservar, respaldar con frames, copiar a traves de un mapeo
 * temporal del cargador, deshacer si algo falla— es donde estuvieron los
 * defectos reales de lucAs, y ninguno era de aritmetica:
 *
 *   · liberar el frame y despues reservar un rango que ya estaba reservado
 *     (perdio 15 casos del oraculo, y el idiom correcto ya estaba escrito
 *     quince lineas mas arriba en otro handler);
 *   · mapear todo con sot_AllRights en el cargador · el binario arrancaba
 *     igual, y por eso nadie lo noto: NO HABIA DEP en todo el puerto.
 *
 * Los dos son defectos de SECUENCIA y de DERECHOS, no de calculo, y los dos
 * se pueden probar contra un backend falso que registre lo que le pidieron.
 * Lo que queda del lado de sotKernel es una traduccion de tres funciones.
 *
 * TODO O NADA
 *
 * Si una corrida falla a la mitad, se deshacen las anteriores.  Un vspace a
 * medio construir que se reporta como fallo pero se deja montado es peor que
 * uno que no existe: la caja arranca con agujeros donde el plan decia que
 * habia imagen, y el fallo aparece en el primer salto a esa zona.
 */
#ifndef DAVE_MAPPER_H
#define DAVE_MAPPER_H

#include <stdint.h>
#include <stddef.h>
#include "map_plan.h"

typedef struct {
    void *user;

    /* Reserva `n_pages` en `vaddr` con `prot` y las respalda con frames.
     * Los frames vienen cerados por el kernel · la cola virtual de cada
     * seccion (.bss) y los huecos no necesitan escritura. */
    int (*map_run)(void *user, uint64_t vaddr, uint64_t n_pages, int prot);

    /* Copia `n` bytes a `vaddr`.
     *
     * Va a traves del mapeo del CARGADOR, no del de la caja: por eso puede
     * escribir en una corrida R-X.  Si esto se implementara escribiendo en el
     * vspace del cliente, una seccion de codigo tendria que mapearse
     * escribible para poder cargarla — y "temporalmente escribible" es como
     * se pierde W^X sin que nadie lo decida. */
    int (*copy_in)(void *user, uint64_t vaddr, const void *src, uint64_t n);

    /* Deshace un map_run.  Tiene que tolerar que le pidan deshacer una
     * corrida que nunca se mapeo · el desenrollado no lleva la cuenta de
     * cual fue la que fallo. */
    void (*unmap_run)(void *user, uint64_t vaddr, uint64_t n_pages);

    /* SECCIONES · las paginas son de la SECCION, no de la vista.  Ver el
     * comentario en dave/nt/io.h · aqui son la traduccion a sotKernel. */
    int (*sec_map)(void *user, uint64_t sec_id, uint64_t off, uint64_t base,
                   uint64_t n_pages, int prot);
    int (*sec_unmap)(void *user, uint64_t sec_id, uint64_t base, uint64_t n_pages);
    int (*sec_free)(void *user, uint64_t sec_id);
} dave_map_backend_t;

typedef enum {
    DAVE_MAPPER_OK        =  0,
    DAVE_MAPPER_E_PLAN    = -1,  /* el plan no es una particion · ni se empieza */
    DAVE_MAPPER_E_IMAGE   = -2,  /* el buffer de imagen no cubre el span */
    DAVE_MAPPER_E_MAP     = -3,  /* fallo map_run · se deshizo lo anterior */
    DAVE_MAPPER_E_COPY    = -4,  /* fallo copy_in · idem */
    DAVE_MAPPER_E_ARG     = -5,
} dave_mapper_err_t;

const char *dave_mapper_strerror(int err);

/* Aplica `plan` copiando desde `image` (la imagen ya materializada por
 * dave_pe_layout).  `unwound` recibe cuantas corridas se deshicieron, o NULL.
 *
 * El plan se comprueba ANTES de tocar nada: un plan mal formado detectado
 * despues de mapear media imagen deja la caja a medio construir. */
int dave_map_apply(const dave_map_plan_t *plan,
                   const uint8_t *image, size_t image_len,
                   const dave_map_backend_t *be, int *unwound);

#endif /* DAVE_MAPPER_H */
