---
tipo: referencia
area: formal
tags: [formal, hoare, invariantes, dave, vad]
estado: completo
---

# VAD · especificación formal

El contrato de `dave/vm/vad.c` ([[08 daVE/vm-vad|vm-vad]]). Es la base de `NtAllocateVirtualMemory`, `NtFreeVirtualMemory`, `NtProtectVirtualMemory`, `NtQueryVirtualMemory`.

## El invariante de estructura `I_vad`

Sea `v` un `dave_vm_t` con regiones `r[0..n)`. `I_vad(v)` vale si y solo si:

```
I_vad(v)  ≜  ∀ i,j ∈ [0,n):
    (1) r[i].size > 0                                  — ninguna región vacía
    (2) r[i].base % 0x1000 == 0  ∧  r[i].size % 0x1000 == 0   — alineada a página
    (3) r[i].base ≥ v->lo  ∧  r[i].base + r[i].size ≤ v->hi   — dentro del espacio
    (4) i < j  ⇒  r[i].base + r[i].size ≤ r[j].base    — ordenadas, sin solapes
    (5) r[i].alloc_base ≤ r[i].base                    — la reserva no empieza después
    (6) r[i].state == RESERVE  ⇒  r[i].protect == 0    — reservada ⇒ sin protección
    (7) r[i].state == COMMIT  ⇒  dave_vm_prot_valid(r[i].protect)
```

`dave_vm_check(v)` es exactamente el predicado ejecutable de `I_vad`. Es el mismo patrón que `map_plan.c`: dos regiones que se solapan hacen que la segunda decida el estado de la primera **en silencio**.

> [!important] Todo mutador preserva `I_vad`
> Toda operación pública que modifica el VAD termina con `I_vad` restablecido — o no modifica nada. Esta es la invariante madre de la que cuelgan las demás.

## `dave_vm_alloc_in` — reservar/comprometer

```
{ P_alloc }  dave_vm_alloc_in(v, &base, &size, zero_bits, type, protect, lo, hi, align)  { Q_alloc }
```

### Precondición `P_alloc`

```
P_alloc ≜
    v ≠ NULL  ∧  base ≠ NULL  ∧  size ≠ NULL  ∧  *size ≠ 0
  ∧ (type tiene RESERVE ∨ type tiene COMMIT)
  ∧ dave_vm_prot_valid(protect)
  ∧ (type tiene RESERVE_PLACEHOLDER ∨ REPLACE_PLACEHOLDER) ⇒ type tiene RESERVE
  ∧ RESERVE_PLACEHOLDER ⇒ protect == PAGE_NOACCESS
  ∧ (zero_bits < 32) ⇒ (1 << (32 - zero_bits)) ≥ 0x1000
  ∧ (base == 0 ∨ base alineada a granularidad)
```

### Postcondición `Q_alloc` (éxito)

```
Q_alloc ≜
    existe una región r ∈ v tal que:
      r.base == round_down_gran(base_original)  ∧  r.size == round_up_page(size_original)
      ∧ r.state / r.protect / r.type == los pedidos
      ∧ (base_original == 0) ⇒ (r.base >> (32 - zero_bits)) == 0
      ∧ (lo/hi pedidos) ⇒ lo ≤ r.base ∧ r.base + r.size ≤ hi+1
  ∧ *base y *size devueltos redondeados como NT los redondea
  ∧ I_vad(v)
```

### Postcondición (fallo)

```
Fallo ≜  status ≠ SUCCESS  ∧  v NO se modificó  ∧  I_vad(v)
```

> La distinción crítica (documentada en `vad.h`): **no poder colocar ≠ rango imposible.** Si el rango es más chico que lo pedido → `INVALID_PARAMETER`; si entra pero no hay hueco → `CONFLICTING_ADDRESSES`. Fundirlos hace que quien reintenta con otro rango no sepa si vale la pena.

### El bucle de búsqueda (invariante)

En la búsqueda del hueco sin base pedida:

```
inv:
    at está alineado a granularidad (o a `align`)
  ∧ at ≤ ceiling
  ∧ ∀ a' ∈ [floor, at) : ¬ range_free(v, a', want)   — ya se descartó todo lo anterior
```

Al salir: `range_free(v, at, want) ∧ at + want ≤ ceiling`, o `at + want > ceiling` (no hay hueco).

## `dave_vm_free` — liberar (RELEASE/DECOMMIT/PRESERVE/COALESCE)

```
{ P_free }  dave_vm_free(v, &base, &size, free_type)  { Q_free }
```

### Precondición

```
P_free ≜
    v/base/size ≠ NULL
  ∧ COALESCE ⇒ (RELEASE ∧ *size ≠ 0)
  ∧ PRESERVE ∨ COALESCE ⇒ *size ≠ 0          — «hasta el final» no dice qué trozo
  ∧ ¬(RELEASE ∧ DECOMMIT)                     — operaciones excluyentes
```

### Postcondición por variante

| Variante | `Q_free` |
|---|---|
| `RELEASE` (size=0) | la reserva entera (todo `r.alloc_base == base`) se retira; `I_vad` |
| `RELEASE` (size>0) | el trozo `[base, base+size)` se retira, **solo si** todo el rango comparte `alloc_base` |
| `DECOMMIT` | el rango pasa de COMMIT a RESERVE; `protect := 0`; `I_vad` |
| `PRESERVE` | el trozo queda `placeholder == 1` (puro); si era un hueco, se **aparta** uno nuevo |
| `COALESCE` | los placeholders puros contiguos se **funden en uno** (siguen `placeholder == 1`) |

### La propiedad de «no se toca nada» en el fallo

> `base+0x1001` con `0xffff` sube a `0x10000`, se pasa de la reserva → `UNABLE_TO_FREE_VM` **dejando `*base` y `*size` como estaban** (`virtual.c:2227-2228`). Escribir el rango redondeado sobre un fallo haría que el programa crea que soltó algo.

```
{ *size no cabe en la reserva }  free(...)  { status == UNABLE_TO_FREE_VM ∧ *base, *size sin cambios }
```

## La máquina de estados de placeholders

```
placeholder ∈ {0 normal, 1 puro, 2 ocupado}

    RESERVE_PLACEHOLDER          :  (hueco libre) ──→ 1 puro
    PRESERVE_PLACEHOLDER         :  2 ocupado ──→ 1 puro
    PRESERVE_PLACEHOLDER         :  (hueco libre) ──→ 1 puro (carve)
    REPLACE_PLACEHOLDER          :  1 puro ──→ 2 ocupado   (base y tamaño EXACTOS)
    COALESCE_PLACEHOLDERS        :  {1 puro}ⁿ contiguos ──→ 1 puro (fundido)

    (invariante de transición)   :  0 normal ──↛  2 ocupado   (nunca se «ocupa» una reserva normal)
```

> [!important] Por qué son **tres** estados, no un bit
> `PRESERVE` devuelve al estado PURO un placeholder ocupado, pero tiene que **rechazar** una reserva normal. Con un bit los dos dirían 0, y el oráculo los separa (`virtual.c:354` contra `:455`). El estado no se muestra al programa: `VirtualQuery` dice `MEM_RESERVE` + `PAGE_NOACCESS`.

## `dave_vm_protect`

```
{ dave_vm_prot_valid(newprot) ∧ *size ≠ 0 }
  dave_vm_protect(v, &base, &size, newprot, &old)
{ la primera página del rango cambia a newprot; *old == protect anterior de la primera página
  ∧ (transición W→X) ⇒ v->n_wx_transition se incrementa }
```

## `dave_vm_query`

```
{ addr válido }  dave_vm_query(v, addr, &q)  { q describe la región que CONTIENE addr,
    o MEM_FREE con el TAMAÑO del hueco si no hay región }
```

> Reportar `size == 0` para un hueco haría que un programa que recorre el espacio con `VirtualQuery` se quede en bucle — el tamaño del hueco es lo que le permite avanzar.

Ver [[08 daVE/vm-vad|vm-vad]], [[08 daVE/mapper|mapper]], [[08 daVE/vmem|vmem]].
