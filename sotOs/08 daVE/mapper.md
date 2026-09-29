---
tipo: componente
area: dave
tags: [componente, dave, memoria, sel4]
estado: completo
---

# mapper · el respaldo seL4

**`dave/vm/mapper_sel4.c`** + **`mapper_sel4.h`** es el **respaldo** del modelo VAD: pone frames de verdad detrás de lo que el VAD dice. Solo lo incluye el build de seL4 — las pruebas de host usan el backend falso de `src/test/dave_mapper_unit`, que es el punto de que `mapper.c` no dependa de seL4.

## La estructura

```c
typedef struct {
    vspace_t *client;        /* el vspace de la caja */
    vspace_t *loader;        /* el de orch · por donde se copia */
    seL4_CNode client_vroot; /* raíz de paginación · para re-mapear con NX */
    vka_t    *vka;

    struct {                 /* reservas VIVAS · para poder deshacerlas */
        uint64_t      vaddr;
        uint64_t      n_pages;
        reservation_t res;
    } res[DAVE_SEL4_MAX_RES];   /* 512 */
    int n_res;

    struct {                 /* SECCIONES · las páginas son DE LA sección */
        uint64_t   id;           /* obj_id · 0 = libre */
        uint32_t   n_pages;
        seL4_CPtr  frame[DAVE_SEC_MAX_PAGES];  /* 128 */
    } sec[DAVE_SEC_MAX_SEC];     /* 4 */

    struct {                 /* VISTAS */
        uint64_t      id;        /* 0 = libre */
        uint64_t      vaddr;
        uint32_t      n_pages;
        seL4_CPtr     copy[DAVE_SEC_MAX_PAGES];  /* los caps COPIADOS */
        reservation_t res;
    } view[DAVE_SEC_MAX_VIEW];   /* 6 */

    uint32_t n_sec_refused;
    uint32_t n_res_full;         /* reservas pedidas con el registro lleno */
} dave_sel4_map_t;
```

> [!warning] El límite de `res[]` es PROPIO, no `DAVE_MAP_MAX_RUNS`
> `DAVE_MAP_MAX_RUNS` mide las corridas de UN plan de carga (dos por sección del PE). Pero aquí no hay solo una imagen: hay una entrada por cada `MEM_COMMIT` en runtime, y de esos un programa hace **cientos**. Dos cosas distintas contadas con la misma constante — otra vez el mismo defecto — y la segunda desbordaba el límite de la primera sin que el nombre lo insinuara.

## Las operaciones

### `s4_map_run(user, vaddr, n_pages, prot)`

1. **Idempotencia** — comprometer lo ya comprometido no es error. Si todas las páginas del rango ya tienen cap, devuelve 0 (el oráculo hace `MEM_COMMIT` con `PAGE_GUARD` sobre la pila ya comprometida, `virtual.c:1096`).
2. **Reutilizar la reserva** — si ya hay una reserva que cubre el rango entero, se usa esa (no se pide otra sobre el mismo sitio → `virtual.c:2250`).
3. `vspace_reserve_range_at` + `vspace_new_pages_at_vaddr` por página.
4. **Atributos** — `new_pages_at_vaddr` usa los por defecto (sin `ExecuteNever`); si `!(prot & EXEC)` se re-mapea con `seL4_X86_Page_Map` + `rights_of(prot)` + `attrs_of(prot)`, para que una sección de datos del PE no quede ejecutable (el agujero que lucAs tuvo en el puerto).
5. Si una página falla a la mitad, **devuelve las ya puestas** (`vspace_unmap_pages` + `vspace_free_reservation`).

### `s4_unmap_run(user, vaddr, n_pages)`

- Desmapea **por página** (`vspace_unmap_pages` con `m->vka` — es lo que *devuelve* el frame y su cslot; sin el, la página desaparece del vspace y el cap se queda, agotando el cspace).
- Luego libera las **reservas cubiertas enteras**; una cubierta a medias se deja (liberarla dejaría el resto sin reserva pero con páginas).

### `s4_copy_in(user, vaddr, src, n)`

Escribe a través de un mapeo **temporal** del cargador. Es lo que permite escribir en una corrida R-X sin que la caja la vea escribible ni un instante: «temporalmente escribible» es como se pierde W^X sin que nadie lo haya decidido.

## Secciones: las páginas son DE la sección

> Una sección **ES** su conjunto de frames. Mapear una vista no crea páginas: **copia el cap** de cada frame en una ranura nueva y mapea la copia. seL4 exige un cap por mapeo —un frame cap solo puede estar mapeado en un sitio— así que la copia no es un rodeo: es el mecanismo.

De ahí sale gratis lo único que importa: **dos vistas de la misma sección apuntan a los MISMOS frames** — escribir por una se ve por la otra. Un backend que pidiera páginas nuevas por vista contestaría «éxito» a todo y no compartiría nada (que es la forma de la inyección por mapeo compartido).

Los límites (`DAVE_SEC_MAX_PAGES=128`, `DAVE_SEC_MAX_SEC=4`, `DAVE_SEC_MAX_VIEW=6`) son chicos **a propósito**: cada frame se lleva un cslot de los 8192 del arena. Que una petición grande sea un **NO** —y no un agotamiento— es el hallazgo O13.

## El patrón

> El modelo dice *quién reservó qué*; el mapper pone *frames reales* detrás. Separarlos es lo que hace que el VAD sea host-testable sin arrancar una máquina.

Ver [[vm-vad]], [[section]], [[daVE]], y la especificación formal [[11 Formal/Mapper|Mapper]].
