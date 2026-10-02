---
tipo: referencia-codigo
area: x86-ipc-sched
fuente: sotkernel/core/arch/x86_64/portal.h
tags: [referencia, codigo, x86-ipc-sched]
estado: completo
---

# core/arch/x86_64/portal.h

**Propósito del archivo:** cabecera de la migración de hilos por portales (hoja de ruta F5). Un hilo invitado cuyo proceso está ligado a un portal no obtiene un IPC de kernel en `syscall`: MIGRA. El kernel guarda el estado de retorno del invitado en un marco de migración, pone los registros del invitado en una página que sólo ve el despachador, pone en cero todos los registros, cambia al espacio de direcciones del despachador (PCID, sin flush) y retorna a la entrada del despachador en anillo 3. El despachador termina con `SYS_MRET`, que saca el marco y reanuda al invitado. Sin búsqueda, sin cola, sin planificador. Implementación en [[x86_64-portal.c]]; pruebas en [[x86_64-test_portal.c]].

## Estructuras y constantes

- `MIG_MAX` = 4: profundidad máxima de migración (marcos apilados por hilo).
- `PORTAL_MIN_NR` = 0x10: los números de syscall menores son llamadas de kernel y nunca migran (`syscall_dispatch` migra sólo con `rax >= PORTAL_MIN_NR`).
- `DISP_BASE` = `0x0000010000000000` (ranura 2 del PML4): memoria sólo del despachador; `DISP_STACK_VA` = `DISP_BASE + 0x100000` (pila del despachador); `REGS_VA` = `DISP_BASE + 0x200000` (página con los registros del invitado).
- `struct guest_regs` (152 bytes, `_Static_assert`; offsets fijos porque el despachador es ensamblador): `rax, rbx, rcx, rdx, rsi, rdi, rbp, r8..r15` (offsets 0..112), `rip` (120), `rsp` (128), `rflags` (136), `nonce` (144). Lo escribe el kernel al migrar y lo lee el kernel al volver (`SYS_MRET`); el despachador puede modificar los registros para devolver un resultado, pero no debe tocar `nonce`.
- `struct mframe` (marco de migración, propiedad del kernel, fuera del alcance del despachador): `m_rip`, `m_rsp`, `m_rflags` (estado de retorno del invitado), `m_as` (su espacio de direcciones, al que se vuelve), `m_nonce` (valor que debe volver intacto en `guest_regs.nonce`).
- `struct portal`: `p_entry` (entrada del despachador, precalculada al ligar: sin búsqueda en el camino rápido), `p_as` (espacio de direcciones del despachador).
- `struct thread` (`cur_thread` es la única instancia): `as` (espacio del invitado), `portal` (NULL = este proceso sólo habla con el kernel), `regs` (vista del kernel de la página mapeada en `REGS_VA`), `mstack[MIG_MAX]` (pila de marcos), `depth` (marcos en uso).
- `mitigate_level`: política de higiene del predictor de saltos al cruzar entre dos espacios que no se confían: 0 nada, 1 relleno de RSB, 2 + IBPB, 3 + VERW (limpia buffers de CPU, Intel MDS). Se fija en el arranque y se mide (`test_portal.c`). Valor por defecto 1 (`portal.c`).
- `extern struct thread cur_thread;` `extern unsigned mitigate_level;`

## Funciones

Ninguna se define en este archivo. Declaraciones: `mitigate_cross`, `mitigate_init`, `portal_migrate`, `portal_mret` — todas documentadas en [[x86_64-portal.c]].

---
Dónde encaja esto: [[sotKernel y libsot]] · [[03 Nucleo/orch|orch]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
