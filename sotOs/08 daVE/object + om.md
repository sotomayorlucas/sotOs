---
tipo: componente
area: dave
tags: [componente, dave, syscall]
estado: completo
---

# object + om · objetos NT

**`dave/nt/object.c`** define el **objeto NT** (Event, Mutant, Semaphore, Timer, Thread, Section, Directory, Symlink) y su *store*; **`dave/nt/om.c`** es el **Object Manager** (nombres `\...\`).

## La identidad vs. transaccionalidad

Cada objeto tiene un `obj_id` de STO —la mitad de **identidad** (decisión §3.3)— y su estado de señalización vive aquí, que es la mitad que **NO** es transaccional: un evento que se señala mil veces por segundo no abre mil transacciones.

## La estructura `dave_nt_obj_t`

```c
typedef struct dave_nt_obj {
    int             in_use;
    dave_obj_type_t type;
    uint64_t        obj_id;       /* id del STO que lo respalda */
    uint32_t        generation;   /* la ranura se reusa */

    /* EVENT / TIMER · la bandera ES el estado */
    int             signaled;
    int             manual_reset;

    /* SEMAPHORE · señalado si count > 0 · NO hay `signaled` aparte */
    int32_t         count;
    int32_t         limit;

    /* MUTANT · señalado si owner_tid == 0 · tampoco hay `signaled` aparte */
    uint64_t        owner_tid;
    int32_t         recursion;
    int             abandoned;

    /* THREAD */
    uint64_t        thr_owner_proc_id;  /* id de OBJETO del proceso, no el pid */
    uint64_t        thr_tid, thr_start, thr_param;
    uint64_t        thr_stack;         /* base de la RESERVA */
    uint64_t        thr_stack_top;     /* el tope (crece hacia ABAJO) */
    uint64_t        thr_stack_limit;   /* fondo COMPROMETIDO (StackLimit del TEB) */
    uint64_t        thr_guard;         /* inicio de la página de guardia */
    int             thr_is_main;       /* el principal no lo crea daVE */
    uint32_t        thr_suspend;       /* cuenta de suspensión · 0 = corriendo */
    uint64_t        thr_ioc_assoc;     /* el puerto de completado de ESTE hilo */
    int             thr_exited;
    uint32_t        thr_exit_status;

    /* SECTION · lo que se guarda es el EXTENTO, no el contenido */
    uint64_t        sec_size;       /* MaximumSize, redondeado a página */
    uint32_t        sec_protect;    /* SectionPageProtection */
    uint32_t        sec_attrs;      /* SEC_COMMIT | SEC_IMAGE | … */
    uint64_t        sec_file_id;    /* 0 = pagefile */
    uint32_t        sec_views;      /* vistas mapeadas AHORA MISMO */

    /* DIRECTORY / SYMLINK */
    char            sym_target[DAVE_NT_OBJ_NAME_MAX];
    int             sym_set;        /* el destino "" es distinto de "sin destino" */
    int             permanent;      /* OBJ_PERMANENT · \BaseNamedObjects */

    char            name[DAVE_NT_OBJ_NAME_MAX];
    uint16_t        name_stored;    /* lo que CUPO */
    uint32_t        name_len;       /* largo de la ruta COMPLETA */
    uint32_t        name_hash;      /* FNV-1a del nombre ENTERO */

    uint32_t        refs;           /* cuántos HANDLES lo nombran */
} dave_nt_obj_t;
```

## Principios (del header)

- **El estado señalado SE DERIVA, no se guarda dos veces.** Un semáforo está señalado ⇔ `count > 0`; un mutant ⇔ `owner_tid == 0`. Guardar además un `signaled` sería DOS registros del mismo hecho. Solo EVENT y TIMER guardan la bandera, porque para ellos la señalización ES el estado.
- **`thr_stack` ≠ `thr_stack_top`** — la pila crece hacia ABAJO: el hilo arranca con `rsp` en el tope y la región se libera por la base. Guardar solo la base y usarla también para arrancar pone el puntero en el fondo y el primer push se sale por abajo.
- **`thr_owner_proc_id` es el id de OBJETO, no el pid** — el nombre viejo (`thr_owner_pid`) mentía: guarda `self_process_id` (identidad como objeto), no el pid del TEB. Comparar uno contra el otro hacía que el proceso no se encontrara a sí mismo en la lista.
- **El truncado del nombre no puede fundir identidades** — el oráculo crea nombres de 32766 caracteres y nombres con `\0` en medio (`om.c:731`, `om.c:2863`); comparar solo el prefijo haría que dos nombres distintos fueran el mismo objeto. `name_len` + `name_hash` (del nombre ENTERO) exigen los tres: prefijo, largo y hash.
- **`refs`** — un objeto con nombre vivía para siempre sin esto: cerrar y recrear devolvía `OBJECT_NAME_EXISTS` sobre un objeto que en Windows ya no existía (`sync.c:80`).

## El store

```c
typedef struct dave_nt_objstore {
    dave_nt_obj_t o[DAVE_NT_OBJ_MAX];      /* 256 */
    uint32_t      gen[DAVE_NT_OBJ_MAX];
    uint64_t      next_obj_id;
    uint32_t      n_live;
    uint32_t      n_seed;      /* del namespace sembrado al arrancar */
    uint32_t      n_type[32];  /* ahora */
    uint32_t      hw_type[32]; /* high-water (NtQueryObject ObjectTypeInformation) */

    dave_ioc_entry_t ioc[DAVE_IOC_MAX];    /* el fondo común de avisos */
    uint64_t         ioc_seq;
    uint32_t         n_ioc_dropped;
    uint32_t         n_exhausted;
    uint32_t         n_poll_miss;   /* waits con timeout 0 sin satisfacer */
    uint32_t         n_abandoned;   /* mutants ABANDONADOS entregados */

    struct { uint8_t in_use, release, done; uint64_t obj_id, tid, key; } ke[DAVE_KE_MAX];
    uint32_t         n_ke_dropped;
} dave_nt_objstore_t;
```

> [!note] El pico (`hw_type`) no es adorno
> `NtQueryObject(ObjectTypeInformation)` devuelve `Total` y `HighWater`; el oráculo comprueba `Total <= HighWater` (`om.c:1611`). Ponerlos iguales lo haría pasar y sería MENTIRA en cuanto algo se destruya.

## Los keyed events (`ke[]`)

Un **evento con clave** no se «señala»: es una **cita** entre dos hilos que llegan con la misma clave por lados opuestos. Es el mecanismo debajo de las secciones críticas de Windows con contención. La tabla es del almacén, no del objeto (pocas citas a la vez).

```c
int dave_ke_take(dave_nt_objstore_t *s, uint64_t obj_id, uint64_t tid);
int dave_ke_park(dave_nt_objstore_t *s, uint64_t obj_id, uint64_t tid, uint64_t key, int release);
int dave_ke_match(dave_nt_objstore_t *s, uint64_t obj_id, uint64_t key, int release);
void dave_ke_drop(dave_nt_objstore_t *s, uint64_t obj_id, uint64_t tid);
```

## El wait (dos fases)

```c
int  dave_wait_check  (dave_nt_obj_t *const *objs, int n, int wait_all, uint64_t tid, int *out_index, int *out_abandoned);
void dave_wait_acquire(dave_nt_objstore_t *s, dave_nt_obj_t *const *objs, int n, int wait_all, uint64_t tid, int index);
```

> [!warning] WaitAll no puede consumir tres y después bloquearse
> Esas tres adquisiciones no se devuelven: el semáforo bajó, el evento automático se limpió, y el proceso espera un estado que él mismo destruyó. Por eso **check** y **acquire** son dos fases separadas — la segunda solo corre si la primera dijo que sí.

**Mutants abandonados** — si el dueño muere sin soltar, `dave_objs_abandon_by_tid` marca todos sus mutants `ABANDONED`; el siguiente los consigue con `STATUS_ABANDONED_WAIT_0`. El mutex con nombre es EL patrón del ransomware commodity («¿ya estoy corriendo?»), y una muestra se comporta distinto si lo encuentra abandonado.

## El Object Manager (`om.c`)

- **La pertenencia SE DERIVA del nombre completo** — un directorio no guarda una lista de hijos; es hijo lo que se llama `<dir>\<algo>`.
- `dave_objs_create` devuelve el objeto **existente** (`*existed=1`) si ya hay uno con ese nombre y tipo — es exactamente el mecanismo que usa una muestra para saber si ya corre otra copia.
- Los `_long`/`_cs` (case-sensitive) manejan nombres que pasan de 32000 caracteres y `OBJ_CASE_INSENSITIVE`.

## La API del store

```c
dave_nt_obj_t *dave_objs_create(dave_nt_objstore_t *s, dave_obj_type_t type, const char *name, int *existed);
dave_nt_obj_t *dave_objs_open(dave_nt_objstore_t *s, dave_obj_type_t type, const char *name);
dave_nt_obj_t *dave_objs_by_id(dave_nt_objstore_t *s, uint64_t obj_id);  /* compara GENERACIÓN */
void dave_objs_destroy(dave_nt_objstore_t *s, uint64_t obj_id);
void dave_objs_release(dave_nt_objstore_t *s, uint64_t obj_id);          /* NtClose · refcount */
int  dave_obj_signaled_for(const dave_nt_obj_t *o, uint64_t tid);        /* un mutant es señalado PARA su dueño */
```

> `dave_objs_release` es lo que `NtClose` llama: cerrar un handle **no** destruye el objeto salvo que fuera el último que lo nombraba.

Ver [[STO]], [[03 Nucleo/sto|sto]], [[sync]], [[thread]], [[daVE]].
