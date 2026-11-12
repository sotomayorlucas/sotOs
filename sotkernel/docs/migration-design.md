# Migración de sotOs de seL4 a sotKernel: diseño

Objetivo (Lucas, 2026-09-29): **paridad de todos los gates de sotOs sobre sotKernel**; el fin es reemplazar seL4.
Este documento fija el camino, lo que el código de sotOs pide hoy y el orden de trabajo. Las cifras salen de
`grep` sobre `src/`, `include/` y `dave/`; no son estimaciones.

## Qué pide sotOs a seL4 (≈3600 referencias en 194 archivos)

| Uso | Ejemplos (nº de referencias) | Va a |
|---|---|---|
| IPC por registros de mensaje | `seL4_SetMR` 374, `seL4_GetMR` 279, `seL4_Call` 205, `seL4_Reply` 312, `seL4_Recv` 40, `seL4_Send` 36, `seL4_MessageInfo_*` ~630 | IPC con etiqueta, longitud, palabras en registros + buffer, capabilities en el mensaje |
| Asignación de objetos | `vka_*` (`alloc_frame` 34, `alloc_endpoint` 19, `cspace_alloc`/`free`/`make_path` ~170) | retype dentro de una arena |
| Espacios de direcciones | `vspace_*`, `sel4utils_map_page` 42, `dup_and_map` 31, `seL4_X86_Page_Map` 26 | mapear un Frame en un AS |
| Procesos e hilos | `sel4utils_configure_process_custom` 17, `sel4utils_elf_load` 19, `seL4_TCB_*` ~100 | crear/configurar/reanudar hilos |
| Registros de hilos ajenos | `seL4_TCB_ReadRegisters` 35, `WriteRegisters` 25 | LucAs intercepta los syscalls Linux |
| Cspace | `seL4_CNode_Copy/Mint/Delete/SaveCaller` ~70, `cspacepath_t` 106 | operaciones sobre capabilities |
| E/S | `seL4_X86_IOPort_Out8` 17, `seL4_X86_Page_GetAddress` 17 (DMA de virtio), `seL4_DebugPutChar` 22 | puertos y direcciones físicas |

## Lo que se aprendió al construir C1..C5 (2026-09-30)

- El **modelo de objetos escala mal** si se deja como estaba (tablas de 2048 caps, 64 objetos por arena, búsquedas lineales):
  orch usa un CNode de 2^17 slots y ~40 mil frames por `apt`. Se reescribe `kern.c` con ids que llevan el índice, lista de
  hijos, cadena de caps por arena y tabla de objetos por página (misma spec, `k_delete` incorporado al modelo).
- **No se reusa seL4_libs**: su `utspace_split` parte untypeds hasta el tamaño exacto del objeto (endpoint = 16 bytes) y espera
  que el kernel acepte sub-páginas y jerarquía de untypeds con revoke; los objetos de sotKernel son de página. Se reimplementan
  sobre las syscalls nativas las ~247 APIs de seL4/vka/vspace/sel4utils/simple/allocman que sotOs usa (inventario medido).
- El **formato de mensaje es el de seL4** (`info` = longitud|caps|label, buffer de IPC de 1 KiB con el mismo layout), así el shim
  de `seL4_Send/Call/Recv/Reply` no traduce nada.
- Un proceso = una arena: matar el proceso es matar la arena (hilos, CNode, VSpace, frames, endpoints); `vka_free_object` no
  devuelve memoria a la arena (bump), solo la libera al morir el proceso o vía reciclaje en el shim.

## Decisión: capa de compatibilidad, después migración nativa

1. **`libsot`** (nativa): la API de sotKernel, sin semántica de seL4.
2. **`libsel4-compat`**: implementa el subconjunto de seL4/vka/vspace/sel4utils que sotOs usa, *encima de* `libsot`,
   para que `orch`, LucAs y daVE compilen casi sin cambios contra sotKernel. Así se llega a correr los gates sin
   reescribir 96 mil líneas a la vez.
3. Migrar cada módulo de la capa de compatibilidad a `libsot` nativa, de a poco (el roadmap pide cero referencias a
   `seL4_` fuera del backend seL4). El backend seL4 se mantiene compilando hasta el cutover, para poder volver atrás.

## Modelo de objetos del kernel (reusa lo verificado)

El modelo de `core/kern.c` (verificado en L1, y `core/arena.c` en L2) ya tiene arenas con epoch, capabilities con
derivación y revocación, y colas por arena. Se promueve a modelo real en cuatro pasos, cada uno con las pruebas en
verde antes del siguiente:

- **C1, cspace por proceso.** Un `cptr` de usuario indexa una tabla del proceso que apunta a un id de capability del
  modelo. `SOT_RETYPE(arena, tipo, tamaño) → cptr`, `SOT_CAP_COPY/MINT/DELETE/REVOKE` son `k_retype`, `k_derive`,
  `k_revoke`. Los endpoints y notificaciones dejan de ser un pool estático y pasan a ser objetos con carga útil en la
  memoria de su arena (dirección física = base de la arena + offset; el kernel está mapeado por identidad).
- **C2, memoria y espacios de direcciones.** Frame y AS como objetos; `SOT_MAP(as, frame, va, derechos)` (el kernel
  reserva las tablas intermedias de la propia arena del AS). `Page_GetAddress` devuelve la dirección física.
- **C3, hilos.** `SOT_TCB_CONFIGURE/WRITE_REGS/READ_REGS/RESUME/SUSPEND/SET_PRIO`. Un TCB vive en la arena de su
  celda; matar la celda (`arena_kill` + `arena_reap`) mata todos sus hilos en O(1) por epoch.
- **C4, IPC completo.** Mensaje = etiqueta + longitud + palabras (registros + buffer de IPC del usuario) + capabilities
  transferidas; badges; **fault endpoint**: una excepción, un fallo de página o un syscall no reconocido de un hilo
  se convierte en un mensaje al endpoint de fallos y el hilo espera la respuesta. Esto es lo que LucAs usa hoy con
  seL4 (`UnknownSyscall`), así que LucAs funciona sin cambios; el camino rápido por portales lo reemplaza después.
- **C5, E/S.** Capabilities de puertos (`IOPort_In/Out` como llamadas al kernel, igual que seL4), IRQ → notificación,
  MMIO como Frames de dispositivo.

## Qué falta para "paridad de todos los gates"

Los gates de sotOs (`just test-*`, `tools/*-gate.sh`, `scripts/smoke-*`) arrancan la imagen completa: orch + sotfs +
sotnet + net-synth + LucAs + daVE + sottrace + sotshell, con virtio-blk y virtio-net, disco de sysroot de cientos de MiB,
y clientes SSH reales. Cada gate es un objetivo verificable de la migración; el orden natural es el de dependencia:
consola serie, sotfs sobre virtio-blk, red, net-synth (SSH), LucAs (syscalls Linux), la demo completa.

Nada de esto está hecho todavía más allá de la tarea raíz cargada desde un módulo (`root/`) y F0-F5.
