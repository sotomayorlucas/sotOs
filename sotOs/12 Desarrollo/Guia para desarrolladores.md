---
tipo: referencia
area: desarrollo
tags: [desarrollo, onboarding, guia]
estado: completo
---

# Guía para desarrolladores

Cómo extender sotOs sin romperlo. Presupone haber leído [[02 Arquitectura/Arquitectura general|la arquitectura]] y [[01 Introduccion/Terminologia|la terminología]].

## Mapa del repo (dónde toca cada cosa)

| Quiero… | Toco |
|---|---|
| agregar una syscall NT (daVE) | `dave/nt_table.c` + un handler en `dave/nt/*.c` |
| agregar una syscall Linux (LucAs) | `src/lucas/dispatch.c` + `src/lucas/handlers_*.c` |
| agregar una distro/persona | `src/test/personas/<id>.manifest` + `src/lucas/backends_static.c` + `src/lucas/persona_session.c` |
| agregar un backend VFS | implementar `vfs_ops_t` + registrarlo en `vfs_install_defaults` |
| agregar un servicio | `src/sotinit/` (unidad INI) |
| agregar un timer | `src/sotcron/` |
| agregar una regla DPO de FS | `src/sotfs/rewrite.c` |
| agregar un perfil de engaño de red | `src/net-synth/response_profiles.c` |

## El principio que lo gobierna todo

> **Un hecho, un dueño.** Nunca dos fuentes de verdad para lo mismo.

Corolarios (repetidos en TODO el código):

1. **Estado derivado, no guardado dos veces** — un semáforo no guarda `signaled` aparte de `count > 0`. Ver [[11 Formal/Wait|Wait]].
2. **Cero stubs silenciosos** — una función que devuelve éxito sin hacer nada es PEOR que una que falla. Ver [[08 daVE/nt-dispatch|nt-dispatch]].
3. **Aritmética separada de ejecución** — la lógica que falla en silencio vive en módulos puros host-testables (`fmap_invalidate`, `backends_union`, `fasync_table`).
4. **Freestanding, pools estáticos** — sin `malloc`; cada módulo de estado es un pool acotado.

> [!danger] Si vas a tocar el VAD, el mapper o el wait
> Lee la spec formal correspondiente ANTES: [[11 Formal/VAD]], [[11 Formal/Mapper]], [[11 Formal/Wait]]. El invariante `I_vad` (regiones ordenadas sin solape) y la atomicidad de `WaitAll` **no se negocian** — el oráculo los comprueba.

## Cómo agregar una syscall NT (daVE)

1. **Declarala en la tabla** (`dave/nt_table.c`):

```c
E("NtMiSyscallNueva", 4, DAVE_NT_STUB, DAVE_HOOK_NONE),
```

   - `argc` = número de argumentos. La más larga de ntdll es `NtCreateFile` (11); WIN32K llega a 15.
   - `hook` = la categoría de deception (`DAVE_HOOK_*`), para que una política la afecte sin enumerarla.

2. **Implementa el handler** y registralo en el archivo correspondiente:

```c
static uint32_t nt_mi_syscall(void *ctx, const uint64_t *args, uint64_t *out) { ... }

int dave_mi_register(void) {
    static const struct { const char *n; dave_nt_handler_t f; } m[] = {
        { "NtMiSyscallNueva", nt_mi_syscall },
    };
    for (...) dave_nt_register(id_of(m[i].n), m[i].f);
}
```

3. **Cubrila con un host test** (si hay un `src/test/dave_*_unit/` que corresponda).

> El estado (`IMPL`/`STUB`) se **deriva** del registro, no se declara. La cobertura (`dave_nt_coverage`) sale sola.

## Cómo agregar una syscall Linux (LucAs)

1. **Registrala** en `dispatch.c` (tabla número → handler).
2. **Implementala** en `handlers_*.c` (fs/mem/net/proc/abi/sched/…).
3. Si tiene efecto sobre el FS, pasa por `vfs_resolve` → backend, no toques el backend directo.

> Un handler que devuelve `ENOSYS` honesto es mejor que uno que miente. El `newfstatat` que truncaba el camino en silencio es el caso canónico de lo que NO hacer.

## Cómo agregar una distro (persona)

1. Importa los binarios con `tools/persona-import.sh` → escribe `src/test/personas/<id>.manifest`.
2. Agrega los entries en `backends_static.c` (`static_entry_t` por distro).
3. Registra la persona en `persona_session.c`.
4. `scripts/gen-persona-packages.sh` regenera la lista de paquetes desde el manifest.

> La lista de paquetes es CIERTA y trazable (sale del manifest con sha256). No la inventes a mano — un `rpm -qa` que contesta paquetes de otra distro se delata en una línea. Ver `docs/agregar-una-distro.md`.

## Cómo agregar un backend VFS

1. Implementa `vfs_ops_t` (open/read/write/stat/getdents/readlink/pin/truncate/mkdir/unlink/rmdir/rename).
2. Registralo en `vfs_install_defaults` con su prefijo de mount.
3. Si es un overlay, usa `union_resolve_layer`/`union_merge_dents` (el núcleo puro) en vez de reimplementar la lógica.

## Los invariantes que NO podés romper

| Invariante | Dónde | Qué pasa si lo rompés |
|---|---|---|
| `I_vad` (regiones ordenadas sin solape) | `dave/vm/vad.c` | `VirtualQuery` miente |
| `I_map` (reservas vivas rastreadas) | `dave/vm/mapper_sel4.c` | cspace agotado / páginas huérfanas |
| `I_export` (tabla ordenada) | `dave/nt/module.c` | búsqueda binaria falla |
| `I_wal` (frames append-only + crc) | `src/sotfs/wal.c` | replay corrupto |
| atomicidad de `WaitAll` | `dave/nt/object.c` | interbloqueo «se cuelga a veces» |
| «no tocar nada en el fallo» | `dave/vm/vad.c` | el programa cree que liberó algo que no |

## El loop de build y test

```bash
just configure        # configura CMake
just build            # compila (lean)
just test-dave        # host tests de daVE (rápidos, sin QEMU)
tools/dave-gate.sh    # el gate del oráculo (QEMU, ~15 min)
just verify           # TLA+ (STO.tla)
just verify-cspace    # TLA+ Teorema 1
```

> **El gate es la red de seguridad.** Un tope que baja es estado que se filtró; un piso que no sube es una mejora que rompió el alcance. Antes de commitear, corré `tools/dave-gate.sh` y fijate que el número de fallos no suba.

## El oráculo es el que manda

Las constantes (`PAGE_*`, `MEM_*`, NTSTATUS) están verificadas contra las cabeceras de Microsoft (`tools/dave-argc-check.py`). La suite de Wine (`external/wine-tests/`) es el oráculo: cada aserción que falla es un *hallazgo*. Ver [[08 daVE/oracle|oracle]] y `docs/dave-oracle.md`.

Ver [[12 Desarrollo/Referencia de APIs|Referencia de APIs]], [[11 Formal/Indice|Especificación formal]], [[09 Validacion/Gates|Gates]].
