/*
 * daVE · plan de mapeo de una imagen PE · Hito 1a
 *
 * Entre «la imagen ya esta materializada en un buffer» (dave_pe_layout) y «la
 * imagen esta en el vspace de la caja» falta una decision por PAGINA: cuantas
 * paginas, con que derechos, y cuales llevan bytes.  Eso es este modulo, y es
 * aritmetica pura: se prueba en el host contra PEs reales.
 *
 * El mapeador de sotKernel que viene despues queda reducido a un bucle sobre
 * `runs[]` — reservar, pedir frames, copiar `copy_len` bytes, fijar derechos —
 * que es exactamente la forma de lucas_elf_load_at_base (elf_segments.c) y por
 * lo tanto hereda sus trampas ya pagadas.
 *
 * LA PROPIEDAD QUE ESTE PLAN TIENE QUE SOSTENER
 *
 *   El plan cubre [base, base+span) EXACTAMENTE: sin huecos y sin cubrir dos
 *   veces la misma pagina.
 *
 * No es prolijidad. Un hueco dentro de SizeOfImage es una pagina que NT tiene
 * mapeada y daVE no: `VirtualQuery` devuelve MEM_FREE en medio de la imagen y
 * eso es una HUELLA — el Hito 5 pierde antes de empezar. Y cubrir dos veces
 * significa que la segunda pasada decide los derechos de la primera, en
 * silencio.  Por eso hay un invariante ejecutable (dave_map_plan_check) y no
 * un comentario.
 *
 * LOS HUECOS SE MAPEAN, Y SOLO DE LECTURA
 *
 * Un hueco entre secciones (relleno de SectionAlignment, o una seccion
 * ausente en una imagen hostil) se cubre con una corrida de ceros LEGIBLE:
 *
 *   · dejarla sin mapear es la huella de arriba;
 *   · darle escritura o ejecucion le regala a un packer un agujero RWX dentro
 *     de su propia imagen, que es justo lo que un packer sale a buscar.
 *
 * W^X: SE CUENTA, NO SE RECHAZA
 *
 * Una seccion con WRITE y EXECUTE a la vez es legal en PE y es la firma de la
 * mitad de los packers.  daVE existe para detonar esas muestras: rechazarlas
 * seria negarse a analizar justo el caso interesante.  Se cuentan en `n_wx` y
 * quedan en el plan con nombre, para que la telemetria diga CUAL seccion era.
 *
 * (En lucAs el mismo tema costo caro por el lado contrario: `EFER.NXE` sin
 * activar dejaba TODO el puerto sin DEP y ninguna prueba de compatibilidad lo
 * preguntaba.  Aca la diferencia es que el permiso es una decision explicita
 * del plan y esta contada.)
 */
#ifndef DAVE_MAP_PLAN_H
#define DAVE_MAP_PLAN_H

#include <stdint.h>
#include <stddef.h>
#include "../pe/pe.h"

#define DAVE_PAGE_BITS  12
#define DAVE_PAGE_SIZE  ((uint64_t)1 << DAVE_PAGE_BITS)

/* Una corrida de paginas contiguas con los mismos derechos.
 *
 * `img_off` es donde EMPIEZA el contenido dentro del buffer materializado, y
 * los bytes van a `base + img_off`.  Normalmente vale `vaddr - base`; es mayor
 * cuando una seccion quedo recortada por solaparse con la anterior.  Esta
 * explicito y no se deja calcular al llamador porque una resta hecha afuera es
 * una resta que alguien puede hacer distinta.
 *
 * `copy_len` puede ser menor que el tamaño de la corrida —o cero— y el resto
 * queda en cero: es la misma division filesz/memsz de un PT_LOAD, y sotKernel
 * entrega los frames ya cerados. */
typedef struct {
    uint64_t    vaddr;      /* base de pagina · alineada */
    uint64_t    n_pages;
    int         prot;       /* DAVE_PROT_* */
    uint64_t    img_off;    /* desplazamiento en el buffer de imagen */
    uint64_t    copy_len;   /* bytes con contenido · el resto queda en cero */
    const char *what;       /* nombre de la seccion, "headers" o "gap" */
    int         section;    /* indice de seccion, o -1 */
} dave_map_run_t;

/* headers + secciones + un hueco entre cada par + cola. */
#define DAVE_MAP_MAX_RUNS  (2 * DAVE_PE_MAX_SECTIONS + 8)

typedef struct {
    uint64_t       base;
    uint64_t       span;        /* SizeOfImage redondeado a pagina */
    int            n_runs;
    dave_map_run_t runs[DAVE_MAP_MAX_RUNS];

    /* Telemetria del plan · numeros que el grafo quiere ver ANTES de que la
     * muestra corra, porque describen la forma de la imagen. */
    uint32_t n_wx;          /* corridas con WRITE y EXEC a la vez */
    uint32_t n_gap_runs;    /* huecos rellenados */
    uint64_t n_gap_pages;
    uint64_t n_exec_pages;
    uint64_t n_zero_pages;  /* paginas sin un solo byte que copiar */
    uint32_t n_overlap;     /* secciones cuyos spans virtuales se solapan */
} dave_map_plan_t;

typedef enum {
    DAVE_MAP_OK              =  0,
    DAVE_MAP_E_BASE_ALIGN    = -1,  /* load_base no alineado a pagina */
    DAVE_MAP_E_SUBPAGE_ALIGN = -2,  /* SectionAlignment < 4096 · ver abajo */
    DAVE_MAP_E_SECTION_ALIGN = -3,  /* un RVA de seccion no alineado a pagina */
    DAVE_MAP_E_MIXED_PAGE    = -4,  /* una pagina reclamada con dos protecciones */
    DAVE_MAP_E_RUNS          = -5,  /* no entran las corridas */
    DAVE_MAP_E_SPAN          = -6,  /* SizeOfImage cero o una seccion se sale */
    DAVE_MAP_E_ARG           = -7,
} dave_map_err_t;

const char *dave_map_strerror(int err);

/* Construye el plan.
 *
 * DAVE_MAP_E_SUBPAGE_ALIGN merece la explicacion: con SectionAlignment menor
 * que una pagina, Windows carga la imagen de otra forma (plana, sin
 * proteccion por seccion).  Ese comportamiento NO esta verificado contra un
 * sistema real, y aca no se inventa: se rechaza con un error propio.  Aplicar
 * la union de los derechos daria RWX, que es exactamente lo que no se quiere
 * regalar; aplicar la interseccion dejaria codigo ilegible.  Cualquiera de las
 * dos seria una respuesta inventada a una pregunta que no se hizo. */
int dave_map_plan(const dave_pe_image_t *img, uint64_t load_base,
                  dave_map_plan_t *out);

/* Invariante ejecutable · 1 si el plan cubre [base, base+span) exactamente,
 * en orden ascendente y sin superposicion.  Lo llama el test y lo llama el
 * mapeador antes de tocar el vspace: un plan mal formado detectado despues de
 * mapear media imagen deja la caja a medio construir. */
int dave_map_plan_check(const dave_map_plan_t *p);

/* Los derechos vigentes en `vaddr`, o -1 si cae fuera del plan.
 * Es la consulta que responde «¿el entry point cae en una pagina ejecutable?»
 * sin que el llamador recorra runs[] a mano. */
int dave_map_plan_prot_at(const dave_map_plan_t *p, uint64_t vaddr);

#endif /* DAVE_MAP_PLAN_H */
