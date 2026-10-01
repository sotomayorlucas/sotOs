---
tipo: componente
area: dave
tags: [componente, dave, memoria, sotkernel]
estado: completo
---

# mapper · el respaldo del kernel

**`dave/vm/mapper_sot.c`** + **`mapper_sot.h`** es el **respaldo** del modelo VAD: pone frames de verdad detrás de lo que el VAD dice, sobre la memoria de la caja en su arena (`lucas/gm.h`, libsot). Solo lo incluye el build del sistema: las pruebas de host usan el backend falso de `src/test/dave_mapper_unit`, que es el punto de que `mapper.c` no dependa del kernel.

## La estructura

```c
typedef struct {
    struct lucas_state *st;      /* la caja · su memoria es su arena (lucas/gm.h) */

    struct {                     /* reservas VIVAS · para poder deshacerlas */
        uint64_t  vaddr;
        uint64_t  n_pages;
        gm_res_t  res;
    } res[DAVE_SOT_MAX_RES];     /* 512 */
    int n_res;

    struct {                     /* SECCIONES · las páginas son DE la sección */
        uint64_t   id;           /* obj_id · 0 = libre */
        uint32_t   n_pages;
        sot_cap_t  frame[DAVE_SEC_MAX_PAGES];  /* 128 */
    } sec[DAVE_SEC_MAX_SEC];     /* 4 */

    struct {                     /* VISTAS */
        uint64_t   id;           /* 0 = libre */
        uint64_t   vaddr;
        uint32_t   n_pages;
        gm_res_t   res;          /* las copias de caps las lleva el espacio de la caja (gm_map_shared) */
    } view[DAVE_SEC_MAX_VIEW];   /* 6 */

    uint32_t n_sec_refused;
    uint32_t n_res_full;         /* reservas pedidas con el registro lleno */
} dave_sot_map_t;
```

> [!warning] El límite de `res[]` es PROPIO, no `DAVE_MAP_MAX_RUNS`
> `DAVE_MAP_MAX_RUNS` mide las corridas de UN plan de carga (dos por sección del PE). Pero aquí no hay solo una imagen: hay una entrada por cada `MEM_COMMIT` en runtime, y de esos un programa hace **cientos**. Dos cosas distintas contadas con la misma constante — otra vez el mismo defecto — y la segunda desbordaba el límite de la primera sin que el nombre lo insinuara.

## Las operaciones

### `s4_map_run(user, vaddr, n_pages, prot)`

1. **Idempotencia** — comprometer lo ya comprometido no es error. Si todas las páginas del rango ya tienen frame, devuelve 0 (el oráculo hace `MEM_COMMIT` con `PAGE_GUARD` sobre la pila ya comprometida, `virtual.c:1096`).
2. **Reutilizar la reserva** — si ya hay una reserva que cubre el rango entero, se usa esa (no se pide otra sobre el mismo sitio → `virtual.c:2250`).
3. `gm_reserve` + `gm_new_pages` (frames de la arena de la caja).
4. **Atributos** — las páginas nacen con los derechos por defecto; si `!(prot & EXEC)` se vuelve a mapear con `gm_map_frame` + `rights_of(prot)` + `attrs_of(prot)` (sin ejecución), para que una sección de datos del PE no quede ejecutable (el agujero que lucAs tuvo en el puerto).
5. Si una página falla a la mitad, **devuelve las ya puestas** (desmapea y libera la reserva).

### `s4_unmap_run(user, vaddr, n_pages)`

- Desmapea **por página** y devuelve el frame a la arena; sin eso la página desaparece del espacio y el frame y su slot se quedan, agotando la arena.
- Luego libera las **reservas cubiertas enteras**; una cubierta a medias se deja (liberarla dejaría el resto sin reserva pero con páginas).

### `s4_copy_in(user, vaddr, src, n)`

Escribe a través de una ventana de lectura/escritura **temporal** de orch (`gm_peek`). Es lo que permite escribir en una corrida R-X sin que la caja la vea escribible ni un instante: «temporalmente escribible» es como se pierde W^X sin que nadie lo haya decidido.

## Secciones: las páginas son DE la sección

> Una sección **ES** su conjunto de frames. Mapear una vista no crea páginas: **copia el cap** de cada frame en una ranura nueva y mapea la copia. El kernel exige un cap por mapeo —un frame cap solo puede estar mapeado en un sitio— así que la copia no es un rodeo: es el mecanismo.

De ahí sale gratis lo único que importa: **dos vistas de la misma sección apuntan a los MISMOS frames** — escribir por una se ve por la otra. Un backend que pidiera páginas nuevas por vista contestaría «éxito» a todo y no compartiría nada (que es la forma de la inyección por mapeo compartido).

Los límites (`DAVE_SEC_MAX_PAGES=128`, `DAVE_SEC_MAX_SEC=4`, `DAVE_SEC_MAX_VIEW=6`) son chicos **a propósito**: cada frame se lleva un slot de la arena. Que una petición grande sea un **NO** —y no un agotamiento— es el hallazgo O13.

## El patrón

> El modelo dice *quién reservó qué*; el mapper pone *frames reales* detrás. Separarlos es lo que hace que el VAD sea host-testable sin arrancar una máquina.

Ver [[vm-vad]], [[section]], [[daVE]], y la especificación formal [[11 Formal/Mapper|Mapper]].
