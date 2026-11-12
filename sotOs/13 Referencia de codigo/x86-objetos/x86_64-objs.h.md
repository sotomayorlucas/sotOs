---
tipo: referencia-codigo
area: x86-objetos
fuente: sotkernel/core/arch/x86_64/objs.h
tags: [referencia, codigo, x86-objetos]
estado: completo
---

# core/arch/x86_64/objs.h

**Propósito del archivo:** interfaz pública de la capa de objetos del kernel x86_64 (anillo 0). Declara cuatro funciones, todas definidas en [[x86_64-objs.c]]: el arranque del pool de objetos, el acceso al CSpace de la tarea raíz, el punto de entrada de la syscall `SOT_SYS_OBJ` y la dirección física del pool. El comentario de cabecera resume el reparto de tareas: el modelo verificado (`kern.c`: arenas, retype, derive, revoke, epochs) decide qué existe y quién puede usarlo; esta capa le da una dirección física a los offsets del modelo, pone en cero lo que entrega un retype y mantiene cada mapeo de usuario de un frame atado a la capability que lo autorizó. Incluye `ipc.h` (de ahí vienen `struct cspace`, `struct cap_slot`) y declara por adelantado `struct trapframe`.

## Estructuras y constantes
No define estructuras ni constantes; sólo el guard `SOTK_OBJS_H` y las declaraciones. Los tipos `struct cspace` y `struct cap_slot` se describen en [[x86_64-objs.c]] (sección "Estructuras y constantes").

## Funciones
Las cuatro declaraciones no tienen cuerpo en el encabezado (no son `static inline` ni macros), por lo que el verificador no exige secciones aquí; el contrato de cada una está documentado en [[x86_64-objs.c]]:

- `void obj_boot(void)` — ver `obj_boot` en [[x86_64-objs.c]]. Se llama desde `root.c:128`, antes de que se congele el asignador de arranque.
- `struct cspace *obj_root_cspace(void)` — ver `obj_root_cspace`. Usada en `root.c:146` y `root.c:162`.
- `struct trapframe *obj_syscall(struct trapframe *, struct tcb *cur)` — ver `obj_syscall` y las subsecciones `#### SOT_OBJ_*`. La llama `syscall.c:82` con `sched_current`.
- `uint64_t obj_phys(void)` — ver `obj_phys`. Usada en `root.c:144` (`bi->pool_paddr`); el comentario dice "tests only" pero también la usa el arranque del root.

**Notas:** `obj_xfer` y `obj_payload` no están en este encabezado sino en `ipc.h` (líneas 60 y 61); se definen en `objs.c`.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Modelo de capacidades]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
