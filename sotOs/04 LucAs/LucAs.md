---
tipo: componente
area: lucas
tags: [componente, lucas]
estado: completo
---

# LucAs · el supervisor Linux

**LucAs** (`src/lucas/`, *Linux Unified Compatibility Abstraction Subsystem*) es el supervisor **por sotBox** que hace que el sistema parezca **Linux** al invitado, desde el lado ABI.

## La idea

Un sotBox no ve el kernel real: ve una fachada Linux creíble. Cada syscall Linux del invitado llega como un **fault** al fault loop de orch, se traduce, y se responde con coherencia. LucAs es esa fachada.

## El flujo de una syscall

```mermaid
sequenceDiagram
    participant G as binario Linux invitado
    participant FL as fault loop (orch)
    participant D as dispatch.c (pledge gate)
    participant H as handlers_*
    participant V as vfs.c
    participant B as backends_*
    G->>FL: syscall (6 regs ABI)
    FL->>D: lucas_dispatch_call
    D->>D: pledge gate + set current caller
    D->>H: handler (fs/mem/net/proc/...)
    H->>V: vfs_resolve (longest-prefix)
    V->>B: backend (static/sysroot/sotfs/union/...)
    B-->>G: reply coherente
```

## Las capas

1. **`dispatch.c`** — punto único de entrada; aplica `pledge` y fija el *current caller*.
2. **`handlers_*`** — implementación de las syscalls (fs, mem, net, proc, abi, sched, shm, python, fb).
3. **`vfs.c`** — resolución de mounts por *longest-prefix match* + `vfs_ops_t` pluggable.
4. **`backends_*`** — los filesystems concretos (estático sintético, sysroot, sotfs, union, binstore, proc, shm, …).
5. **`persona_session` / `functor` / `cow_overlay`** — la identidad y el tier por sesión.

## Principios transversales

- **Sintético vs. real** — nunca se filtra el mecanismo (frames del kernel, grafo sotfs): `/proc/self/maps` se sintetiza, no expone frames.
- **Decepción por coherencia (no por ausencia)** — un Linux real casi nunca devuelve `ENOSYS`; los handlers devuelven éxito/`EPERM`/`EEXIST` creíbles.
- **Contención por aislamiento de escritura** — en Tier-2 la base nunca muta; las escrituras van al COW overlay / sotfs-upper / rutas por sesión.
- **Freestanding, pools estáticos** — cada módulo de estado es un pool acotado, host-testable sin dependencias del kernel.
- **Aritmética separada de ejecución** — la lógica que falla en silencio vive en módulos puros testables (`fmap_invalidate`, `backends_union`, `fasync_table`, `reclock_table`).
- **Current-caller thread-local** — `lucas_set_current_caller` fija el *caller real* alrededor de cada syscall, para que `/proc/self` refleje al abridor y el gate de ownership funcione.

## El mapa de archivos

| Familia | Archivos |
|---|---|
| Despacho | `dispatch.c`, `pledge.c` |
| Loader | `elf_loader.c`, `elf_segments.c`, `lucas_l1.c`, `stack_setup.c` |
| VFS | `vfs.c`, `path_matcher.c`, `symlink_table.c`, `fmap_invalidate.c` |
| Handlers | `handlers_{fs,mem,net,proc,abi,sched,shm,python,fb}.c` |
| Backends | `backends_{static,sysroot,sotfs,union,union_ops,binstore,rwbinstore,python_stdlib,cacert,proc,shm,doom_wad,pty}.c` |
| Sesión/tier | `persona_session.c`, `functor.c`, `cow_overlay.c`, `sotfs_session.c`, `sotfs_session_route.c` |
| Infra | `anomaly.c`, `antidos.c`, `signals.c`, `clock.c`, `iomux.c`, `fasync.c`, `fasync_table.c`, `client_setup.c`, `parks.c`, `procd_view.c`, `shellhook.c`, `reclock_table.c`, `audit_ipc.c`, `fault_loop.c`, `threading.c`, `truth_core.c`, `unveil.c`, `vma_table.c`, `vvar_fill.c`, `tty_session.c` |

## El arranque (`lucas_l1.c`)

`create_client_vspace` → cargar ELF (estático o dinámico) → `stack_setup` (auxv + stack) → TCB/fault EP → `fault_loop`.

Ver [[dispatch]], [[elf_loader]], [[VFS y backends]], [[persona_session + functor]], [[Tiers y STAR (funtores)]].
