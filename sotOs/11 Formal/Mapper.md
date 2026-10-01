---
tipo: referencia
area: formal
tags: [formal, hoare, invariantes, dave, mapper]
estado: completo
---

# Mapper · especificación formal

El contrato de `dave/vm/mapper_sot.c` ([[08 daVE/mapper|mapper]]). El mapper es el **respaldo** del VAD: pone frames reales detrás de lo que el modelo dice.

## El invariante de estructura `I_map`

Sea `m` un `dave_sot_map_t`:

```
I_map(m) ≜
    (1) res[0..n_res) son las reservas VIVAS · cada una [vaddr, vaddr+n_pages·4Ki)
        tiene su reservation_t del vspace
    (2) ∀ página p en res: vspace_get_cap(client, p) ≠ CapNull ⇔ está mapeada
    (3) sec[].frame[k] son los caps MASTER de la sección (sin mapear)
    (4) view[].copy[k] son los caps COPIADOS de una vista · un cap por mapeo
    (5) n_res ≤ DAVE_SOT_MAX_RES ∧ n_sec ≤ DAVE_SEC_MAX_SEC
```

> [!important] Los límites son chicos **a propósito**
> Cada frame se lleva un cslot de los 8192 del arena. Que una petición grande sea un **NO** (y no un agotamiento) es el hallazgo O13.

## `s4_map_run` — mapear un rango

```
{ P_map }  s4_map_run(user, vaddr, n_pages, prot)  { Q_map }
```

### Precondición `P_map`

```
P_map ≜  n_pages > 0  ∧  vaddr % 0x1000 == 0  ∧  n_pages ≤ presupuesto de frames
```

### Postcondición `Q_map` (éxito)

```
Q_map ≜
    ∀ i ∈ [0, n_pages): vspace_get_cap(client, vaddr + i·4Ki) ≠ CapNull
  ∧ (¬(prot & EXEC)) ⇒ cada página re-mapeada con ExecuteNever
  ∧ existe res en m->res cubriendo [vaddr, vaddr+n_pages·4Ki)
  ∧ ret == 0
```

### Idempotencia (caso ya mapeado)

```
{ ∀ i: vspace_get_cap(client, vaddr+i·4Ki) ≠ CapNull }  map_run(...)  { ret == 0 ∧ nada cambió }
```

> El oráculo hace `MEM_COMMIT` con `PAGE_GUARD` sobre la pila ya comprometida (`virtual.c:1096`): comprometer lo ya comprometido **no** es error — cambia la protección, no vuelve a mapear.

### Reutilización de reserva

```
{ ∃ res ∈ m->res : [vaddr, vaddr+n_pages·4Ki) ⊆ res }  map_run(...)  { ret == 0 ∧ se reusa esa res }
```

> Un `NtFreeVirtualMemory` parcial desmapea un trozo y deja la reserva; el re-commit cae aquí con el rango ya apartado. Pedir OTRA reserva falla con «range not available» (`INSUFFICIENT_RESOURCES` → `virtual.c:2250`).

### El invariante del bucle por página (desenrollado en fallo)

```
inv (tras i páginas mapeadas):
    las primeras i páginas tienen cap · las siguientes no
```

Si la página `i` falla:

```
{ falla la página i }  map_run(...)  { las i páginas ya puestas se desmapean
                                      ∧ la reserva se libera · ret == -1 }
```

> Antes solo se liberaba la reserva y las `i` páginas mapeadas se quedaban — con su cslot. Cada intento fallido se llevaba un trozo del arena **para siempre**. La suite llegó a pedir `0xDEADBEEF` bytes (~917.000 páginas) y vaciaba el arena antes de rendirse.

## `s4_unmap_run` — desmapear

```
{ P_unmap }  s4_unmap_run(user, vaddr, n_pages)  { Q_unmap }
```

- Desmapea **por página** con `m->vka` (devuelve el frame y su cslot — sin él, la página desaparece del vspace y el cap se queda).
- Libera las **reservas cubiertas enteras**; una cubierta a medias se deja.

```
Q_unmap ≜
    ∀ i: vspace_get_cap(client, vaddr+i·4Ki) == CapNull   (las que estaban mapeadas)
  ∧ ∀ res ∈ m->res : [res.vaddr, res.vaddr+res.n_pages·4Ki) ⊆ [vaddr, vaddr+n_pages·4Ki)
        ⇒ res fue liberada y retirada de m->res
```

> Una reserva cubierta a medias se deja: liberarla haría que el resto del rango quedara sin reserva pero con páginas — peor que un poco de contabilidad de más.

## Secciones: las páginas son DE la sección (invariante de compartición)

```
I_sec ≜  dos vistas de la misma sección apuntan a los MISMOS frames
         (escribir por una se ve por la otra)
```

> El kernel exige un cap por mapeo. Mapear una vista **copia** el cap del frame maestro; no crea páginas. Un backend que pidiera páginas nuevas por vista contestaría «éxito» a todo y no compartiría nada — que es justo la forma de la inyección por mapeo compartido.

Ver [[08 daVE/mapper|mapper]], [[08 daVE/vm-vad|vm-vad]], [[08 daVE/section|section]].
