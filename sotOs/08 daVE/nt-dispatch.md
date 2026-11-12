---
tipo: componente
area: dave
tags: [componente, dave, syscall]
estado: completo
---

# nt-dispatch · la tabla Nt*

**`dave/nt_table.c`** + **`dave/nt_table.h`** define la tabla de funciones `Nt*` y el despacho. Es la *superficie única* del NT Executive.

## El contrato (3 reglas, sin excepciones)

Cada `Nt*` tiene que tener tres cosas:

1. un **hook slot `F_n`** para deception (`F_0` = identidad),
2. **emisión de un evento de procedencia** (entrada/salida),
3. **`STATUS_NOT_IMPLEMENTED` + log** si no está implementada.

> [!warning] «Cero stubs silenciosos» no es una aspiración
> Una función que devuelve éxito sin hacer nada es **peor** que una que falla: el binario sigue, se corrompe más adelante, y el análisis apunta al lugar equivocado. Es lo que costó caro en lucAs (un `newfstatat` que truncaba el camino devolvía ÉXITO sobre otro archivo).

## Los números de syscall NO se inventan

El número de una `Nt*` cambia entre builds de Windows. Por eso la tabla se indexa por un **ID interno estable** de daVE (`id = índice + 1`), y la correspondencia con los números reales de Windows 10 22H2 vive aparte (`dave/nt_syscalls*.c`).

Hay **dos caminos de entrada**:

- **nuestra ntdll.dll** llama por el ID interno → siempre correcto.
- un binario que hace `syscall` crudo con un número en `rax` (técnica de malware para saltarse hooks de userland) llega como fallo de syscall (`sot_UnknownSyscall_*`) con el número de *su build*.

El segundo camino necesita la tabla real, extraída por `tools/dave-extract-syscalls.py` de un ntdll.dll real (con versión y sha256 por tabla).

```c
uint16_t dave_nt_id_from_raw_syscall(uint32_t build, uint32_t sysno);
```

## La entrada

```c
typedef struct {
    uint16_t          id;        /* ID INTERNO de daVE · estable */
    const char       *name;
    uint8_t           argc;
    dave_nt_status_t  status;    /* UNSUPPORTED | STUB | PARTIAL | IMPL */
    dave_hook_cat_t   hook;      /* categoría de deception */
    uint8_t           ret_value; /* 1 = devuelve un valor, no un NTSTATUS */
} dave_nt_entry_t;
```

### `ret_value` — WIN32K no devuelve NTSTATUS

Las syscalls de ntdll devuelven un `NTSTATUS` en `rax`; las de **WIN32K devuelven un valor** (un `HWND`, un `BOOL`, un `HDC`). `NtUserCreateWindowEx` toma **quince** argumentos — por eso `DAVE_NT_MAX_ARGS` es `16`, no 12 (el sintoma de quedarse corto era un `ACCESS_VIOLATION` que parecía éxito).

## Las categorías de hook

```c
typedef enum {
    DAVE_HOOK_NONE     = 0,  /* sin estado observable que falsear */
    DAVE_HOOK_TIMING   = 1,  /* QPC, tick count, system time */
    DAVE_HOOK_SYSINFO  = 2,  /* QuerySystemInformation, hardware */
    DAVE_HOOK_PROCINFO = 3,  /* QueryInformationProcess/Thread, PEB flags */
    DAVE_HOOK_HANDLES  = 4,  /* la tabla de handles visible */
    DAVE_HOOK_REGISTRY = 5,  /* claves y valores */
    DAVE_HOOK_FILESYS  = 6,  /* presencia y atributos de archivos */
    DAVE_HOOK_MAX      = 7,
} dave_hook_cat_t;
```

> La categoría está en la **tabla**, no en cada implementación: una política dice «mentir sobre timing» y afecta a todas las `Nt*` de esa categoría sin enumerarlas. Enumerarlas garantizaría que la próxima que se agregue quede afuera en silencio.

## El despacho (orden importa)

```c
typedef uint32_t (*dave_nt_handler_t)(void *ctx, const uint64_t *args, uint64_t *out);
uint32_t dave_nt_dispatch(void *ctx, uint16_t id, const uint64_t *args, uint64_t *out);
uint32_t dave_nt_dispatch_raw(void *ctx, uint32_t build, uint32_t sysno, ...);
```

Las etapas, en orden:

1. **resolver** la entrada (ID desconocido → `INVALID_SYSCALL`)
2. **emitir el evento de ENTRADA** (antes de ejecutar)
3. **ejecutar**, o `NOT_IMPLEMENTED`
4. **aplicar el hook `F_n`** al resultado
5. **emitir el evento de SALIDA**

> El paso 2 antes del 3 no es un detalle: un grafo de procedencia que solo registra lo que *terminó* pierde exactamente las llamadas que más dicen — la que colgó, la que mató al proceso, la que disparó la evasión.

## El hook `F_n`

```c
typedef uint32_t (*dave_nt_hook_t)(void *policy, void *call_ctx,
                                   dave_hook_cat_t cat,
                                   uint16_t id, uint32_t status,
                                   const uint64_t *args, uint64_t *out);
```

> `call_ctx` es el **mismo** ctx que recibió la `Nt*`: casi ninguna `Nt*` de consulta devuelve su respuesta por `out` — la escriben en un buffer del cliente. Un hook que transforma algo que el binario no lee es un no-op silencioso.

## Registro y cobertura

```c
int dave_nt_register(uint16_t id, dave_nt_handler_t fn);  /* NULL → vuelve a STUB */
void dave_nt_coverage(size_t out[4]);                     /* cuenta por status */
```

Cada archivo (`vmem.c`, `section.c`, …) registra sus handlers; `dave_nt_register` deriva el estado (`IMPL`/`STUB`). La **cobertura** sale de ahí: es el número que responde «¿cuánto falta?» sin contarlo a mano.

## Los contadores

```c
typedef struct {
    uint32_t calls[4];          /* por dave_nt_status_t */
    uint32_t not_implemented;   /* llamadas a STUB · cada una se loguea */
    uint32_t unknown_id;        /* ID interno inexistente */
    uint32_t unknown_build;     /* no hay tabla de números para ese build */
    uint32_t unmapped_raw;      /* el número no existe en ese build */
    uint32_t unmodeled_raw;     /* existe en Windows y no está en esta tabla */
    uint32_t bad_frame;         /* el frame no se pudo decodificar */
} dave_nt_stats_t;
```

> Tres resultados distintos para una syscall cruda (`unknown_build` / `unmapped_raw` / `unmodeled_raw`) — fundirlos en «no se pudo» perdería lo único útil: si la muestra trae números de otra versión, o si pidió algo que existe y daVE no modela.

## API

| Firma | Contrato |
|---|---|
| `uint32_t dave_nt_dispatch(void *ctx, uint16_t id, const uint64_t *args, uint64_t *out)` | resuelve entrada → evento ENTRADA → ejecuta (o `NOT_IMPLEMENTED`) → hook `F_n` → evento SALIDA |
| `uint32_t dave_nt_dispatch_raw(void *ctx, uint32_t build, uint32_t sysno, const uint64_t *args, uint64_t *out)` | syscall cruda → `dave_nt_id_from_raw_syscall` → mismo despachador |
| `int dave_nt_register(uint16_t id, dave_nt_handler_t fn)` | registra el handler; `NULL` devuelve a STUB; deriva `status` IMPL/STUB |
| `const dave_nt_entry_t *dave_nt_by_name(const char *name)` | lookup por nombre (o NULL) |
| `uint16_t dave_nt_id_from_raw_syscall(uint32_t build, uint32_t sysno)` | número crudo → ID interno, o `0xFFFF` (`DAVE_NT_ID_NONE`) |
| `void dave_nt_coverage(size_t out[4])` | cuántas hay por estado (`UNSUPPORTED/STUB/PARTIAL/IMPL`) |
| `void dave_nt_set_hook(dave_nt_hook_t, void *policy)` | instala el funtor `F_n` |
| `void dave_nt_set_trace(dave_nt_trace_t, void *sink)` | instala el trazo de procedencia |
| `uint32_t dave_nt_apply_hook(void *call_ctx, dave_hook_cat_t cat, const char *name, uint32_t status, uint64_t *out)` | aplica el hook FUERA de una syscall (`id = 0`; p. ej. KUSER_SHARED_DATA) |

## Formal

Ver [[11 Formal/Exportaciones PE|Exportaciones PE]] para el contrato del despacho crudo (números no inventados).

Ver [[daVE]], [[vm-vad]], [[deception-policy]], [[oracle]].
