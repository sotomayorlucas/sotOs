---
tipo: componente
area: dave
tags: [componente, dave, memoria]
estado: completo
---

# vm-vad · modelo de memoria (VAD)

**`dave/vm/vad.c`** + **`dave/vm/vad.h`** es el modelo de **VAD** (Virtual Address Descriptor): la contabilidad de qué proceso reservó qué, con qué protección, y con qué tipo. Es el corazón de `NtAllocateVirtualMemory`, `NtFreeVirtualMemory`, `NtProtectVirtualMemory` y `NtQueryVirtualMemory`.

> [!important] El principio rector
> **Reservar y comprometer son dos hechos distintos.** `MEM_RESERVE` toma espacio de *direcciones*; `MEM_COMMIT` le pone *respaldo*. Fundirlos hace que `VirtualQuery` mienta: una región reservada-no-comprometida tiene que reportar `MEM_RESERVE`, y leerla como `MEM_COMMIT` da una violación de acceso donde no se espera.

## El modelo es una partición

Las regiones están **ordenadas** y **no se solapan**; lo que no está cubierto es `MEM_FREE`. El invariante es ejecutable — `dave_vm_check(v)` — por la misma razón que en `map_plan.c`: dos regiones que se solapan hacen que la segunda decida el estado de la primera en silencio.

## La estructura de región

```c
typedef struct {
    uint64_t base, size;
    uint64_t alloc_base;      /* la RESERVA a la que pertenece */
    uint32_t alloc_protect;   /* la protección pedida al reservar */
    uint32_t state;           /* DAVE_MEM_RESERVE | DAVE_MEM_COMMIT */
    uint32_t protect;         /* 0 si solo está reservada */
    uint32_t type;            /* DAVE_MEM_PRIVATE | DAVE_MEM_IMAGE ... */

    uint64_t sec_id;          /* vista de una sección · 0 si no lo es */
    uint64_t sec_off;         /* a partir de qué byte de la sección */

    uint8_t  placeholder;     /* 0 normal · 1 puro · 2 ocupado */
    uint8_t  write_watch;     /* MEM_WRITE_WATCH */
} dave_vm_region_t;
```

> **`sec_id`/`sec_off` viven en la región, no en una tabla aparte.** «Este rango es una vista de la sección S desde el byte N» es una propiedad *del rango*. Una tabla de vistas al lado sería un segundo registro del mismo hecho — y el día que una región se parte (`NtProtectVirtualMemory` sobre media vista), la tabla no se entera.

## El VM

```c
typedef struct dave_vm {
    dave_vm_region_t r[DAVE_VM_MAX_REGIONS];  /* 256 · ORDENADAS, sin solapes */
    int      n;
    uint64_t bump;   /* dónde se coloca una reserva sin base pedida */
    uint64_t lo, hi; /* el espacio administrado (0x10000 .. 0x7FFFFFFE0000) */

    /* Telemetría · la FORMA de la muestra, no el estado del modelo */
    uint32_t n_wx_transition;  /* una región escribible pasó a ejecutable */
    uint32_t n_rwx_alloc;      /* se pidió RWX de entrada */
    uint32_t n_guard;          /* páginas de guarda */
    uint32_t n_exhausted;
} dave_vm_t;
```

> [!warning] W → X es la firma del unpacker
> Una región que se pide RW, se rellena, y después se cambia a RX/RWX es **literalmente lo que hace un packer** al desempacar su carga. daVE no lo impide —existe para detonar esas muestras— pero lo **cuenta** (`n_wx_transition`) y lo emite al grafo.

## Las constantes (verificadas contra `um/winnt.h` y `shared/ntstatus.h`)

### Protecciones `PAGE_*`

```c
#define DAVE_PAGE_NOACCESS           0x01u
#define DAVE_PAGE_READONLY           0x02u
#define DAVE_PAGE_READWRITE          0x04u
#define DAVE_PAGE_WRITECOPY          0x08u
#define DAVE_PAGE_EXECUTE            0x10u
#define DAVE_PAGE_EXECUTE_READ       0x20u
#define DAVE_PAGE_EXECUTE_READWRITE  0x40u
#define DAVE_PAGE_EXECUTE_WRITECOPY  0x80u
#define DAVE_PAGE_GUARD             0x100u   /* modificador */
#define DAVE_PAGE_NOCACHE           0x200u   /* modificador */
#define DAVE_PAGE_WRITECOMBINE      0x400u   /* modificador */

#define DAVE_PAGE_BASE_MASK   0xFFu    /* los ocho excluyentes */
#define DAVE_PAGE_MOD_MASK    0x700u   /* GUARD | NOCACHE | WRITECOMBINE */
```

`dave_vm_prot_valid(protect)` exige **exactamente uno** de los ocho bits base (cero no vale — NT no tiene «sin protección», tiene `PAGE_NOACCESS`).

### Tipos `MEM_*`

```c
#define DAVE_MEM_COMMIT      0x00001000u
#define DAVE_MEM_RESERVE     0x00002000u
#define DAVE_MEM_DECOMMIT    0x00004000u
#define DAVE_MEM_RELEASE     0x00008000u
#define DAVE_MEM_FREE        0x00010000u
#define DAVE_MEM_PRIVATE     0x00020000u
#define DAVE_MEM_MAPPED      0x00040000u
#define DAVE_MEM_TOP_DOWN    0x00100000u
#define DAVE_MEM_WRITE_WATCH 0x00200000u
#define DAVE_MEM_IMAGE       0x01000000u
```

### NTSTATUS

```c
#define DAVE_STATUS_CONFLICTING_ADDRESSES   0xC0000018u
#define DAVE_STATUS_UNABLE_TO_FREE_VM       0xC000001Au
#define DAVE_STATUS_INVALID_PAGE_PROTECTION 0xC0000045u
#define DAVE_STATUS_FREE_VM_NOT_AT_BASE     0xC000009Fu
#define DAVE_STATUS_MEMORY_NOT_ALLOCATED    0xC00000A0u
#define DAVE_STATUS_NO_MEMORY               0xC0000017u
/* la familia INVALID_PARAMETER_n · el `n` nombra el ARGUMENTO que falló */
#define DAVE_STATUS_INVALID_PARAMETER_2     0xC00000F0u
#define DAVE_STATUS_INVALID_PARAMETER_3     0xC00000F1u
#define DAVE_STATUS_INVALID_PARAMETER_4     0xC00000F2u
#define DAVE_STATUS_INVALID_PARAMETER_5     0xC00000F3u
#define DAVE_STATUS_INVALID_PARAMETER_6     0xC00000F4u
```

> La familia `INVALID_PARAMETER_n` importa: el oráculo **distingue** cuál argumento falló (`virtual.c:508`, `:532`, `:2297`, `:2310`, `:2326`). Devolver siempre `INVALID_PARAMETER` genérico pierde esa señal.

### Granularidad

```c
#define DAVE_VM_PAGE        0x1000u   /* tamaño de página */
#define DAVE_VM_GRANULARITY 0x10000u  /* 64 KiB · granularidad de RESERVA */
```

> **La granularidad de reserva (64 KiB) NO es el tamaño de página (4 KiB).** Una reserva se alinea a 64 KiB y un commit a 4 KiB. Confundirlos hace que dos reservas seguidas se solapen.

## Los placeholders (tres estados, no un bit)

```c
#define DAVE_MEM_REPLACE_PLACEHOLDER   0x00004000u   /* AllocationType */
#define DAVE_MEM_RESERVE_PLACEHOLDER   0x00040000u   /* AllocationType */
#define DAVE_MEM_PRESERVE_PLACEHOLDER  0x00000002u   /* FreeType */
#define DAVE_MEM_COALESCE_PLACEHOLDERS 0x00000001u   /* FreeType */
#define DAVE_MEM_SPLIT_PLACEHOLDER     0x00000020u   /* FreeType */
```

El campo `placeholder` son **tres estados**:

| Valor | Significado |
|---|---|
| `0` | reserva NORMAL — nunca fue placeholder |
| `1` | placeholder **puro** — hueco apartado, sin ocupar |
| `2` | placeholder **ocupado** — reemplazado con `MEM_REPLACE_PLACEHOLDER` |

> El tercer estado existe porque `MEM_PRESERVE_PLACEHOLDER` devuelve al estado PURO un placeholder ocupado, pero tiene que **rechazar** una reserva normal. Con un bit no se distinguen (los dos dirían 0), y el oráculo los separa (`virtual.c:354` contra `:455`).

> [!note] El estado placeholder NO se le muestra al programa
> `VirtualQuery` sobre un placeholder dice `MEM_RESERVE` + `PAGE_NOACCESS` — lo que Windows contesta. Es estado del *modelo*, no del *ABI*.

### La semántica exacta (hallada contra el oráculo)

- **`PRESERVE`** (`MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER`) devuelve un trozo a *hueco apartado*, partiendo el placeholder si hace falta. Sobre un **hueco libre** aparta un placeholder nuevo (el *carve*, inverso del COALESCE).
- **`COALESCE`** (`MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS`) **funde** (no libera) los placeholders puros contiguos en uno. Devolverlos a LIBRE rompería el `MEM_REPLACE_PLACEHOLDER` que viene justo después.
- **`REPLACE`** (`MEM_RESERVE | MEM_REPLACE_PLACEHOLDER`) ocupa un placeholder **exacto** (base y tamaño coincidentes), alineando la base a **página** (no a 64 KiB — un placeholder puede arrancar en una dirección no-múltiplo de 64 KiB tras un split).

## La API

```c
uint32_t dave_vm_alloc_in(dave_vm_t *v, uint64_t *base, uint64_t *size,
                          uint64_t zero_bits, uint32_t type, uint32_t protect,
                          uint64_t lo, uint64_t hi, uint64_t align);
uint32_t dave_vm_alloc(dave_vm_t *v, uint64_t *base, uint64_t *size,
                       uint64_t zero_bits, uint32_t type, uint32_t protect);
uint32_t dave_vm_free(dave_vm_t *v, uint64_t *base, uint64_t *size,
                      uint32_t free_type);
uint32_t dave_vm_protect(dave_vm_t *v, uint64_t *base, uint64_t *size,
                         uint32_t newprot, uint32_t *old);
uint32_t dave_vm_query(const dave_vm_t *v, uint64_t addr, dave_vm_query_t *q);
uint32_t dave_vm_register(dave_vm_t *v, uint64_t base, uint64_t size,
                          uint32_t protect, uint32_t type);
uint32_t dave_vm_register_run(dave_vm_t *v, uint64_t alloc_base,
                              uint32_t alloc_protect, uint64_t base,
                              uint64_t size, uint32_t protect, uint32_t type);
uint32_t dave_vm_register_view(dave_vm_t *v, uint64_t base, uint64_t size,
                               uint32_t protect, uint64_t sec_id, uint64_t sec_off);
uint32_t dave_vm_mark_view(dave_vm_t *v, uint64_t base, uint64_t size,
                           uint64_t sec_id, uint64_t sec_off);
const dave_vm_region_t *dave_vm_view_at(const dave_vm_t *v, uint64_t addr);
```

### `zero_bits` — dónde puede caer la dirección

`zero_bits` restringe dónde puede caer una dirección *elegida por el sistema*: tiene que entrar en `(32 - zero_bits)` bits. La semántica sale del propio oráculo:

```c
ok(((UINT_PTR)addr >> (32 - zero_bits)) == 0, ...)   /* virtual.c:139 */
```

Ignorarlo no falla: devuelve una dirección ALTA a un programa que pidió una baja (típicamente por compat 32 bits), y el error aparece cuando trunca el puntero.

### La ventana (`lo`/`hi`/`align`)

- `lo`/`hi` en cero = «sin límite por ese lado». `hi` es el **último byte utilizable**, no el primero que sobra — confundirlos corre el límite una página entera (el oráculo rechaza `n*PÁGINA` y acepta `n*PÁGINA-1`).
- **No poder colocarla ≠ rango imposible**: si el rango es más chico que lo pedido → `INVALID_PARAMETER`; si entra pero no hay hueco → `CONFLICTING_ADDRESSES`.

### El bump vs. first-fit

El `bump` **no reusa** huecos liberados (divergencia con el first-fit de Windows). El `check_region_size` del oráculo depende de eso; se dejó anotado en vez de cambiarlo, porque un first-fit global rompió el arranque de la caja.

## `dave_vm_register_run` — una imagen son MUCHAS regiones

Una imagen no es una región: es **muchas**, una por sección, con protecciones distintas (código ejecutable, datos RO, IAT escribible) — todas de la **misma** asignación (`alloc_base`/`alloc_protect` propios).

`VirtualQuery` las cuenta por separado (`info.c:2962` y `:2964`): `AllocationProtect` es la de la imagen entera (siempre `PAGE_EXECUTE_WRITECOPY`), `Protect` es la de *esta* página. Registrar la imagen como UNA región RWX diría dos mentiras a la vez.

## `dave_vm_query` — el hueco libre

Una dirección no cubierta devuelve `MEM_FREE` con el **tamaño del hueco**. Reportar 0 haría que un programa que recorre el espacio con `VirtualQuery` se quede en bucle.

## El invariante ejecutable

`dave_vm_check(v)` devuelve 1 si las regiones están ordenadas, no se solapan, ninguna está vacía y cada una cae dentro del espacio administrado. Es el mismo patrón que `map_plan.c`.

Ver [[mapper]], [[vmem]], [[section]], [[daVE]], y la especificación formal [[11 Formal/VAD|VAD]].
