---
tipo: referencia-codigo
area: x86-ipc-sched
fuente: sotkernel/core/arch/x86_64/portal.c
tags: [referencia, codigo, x86-ipc-sched]
estado: completo
---

# core/arch/x86_64/portal.c

**Propósito del archivo:** el camino rápido de portales (F5): migrar un hilo invitado a su despachador de anillo 3 y volver, más la higiene del predictor de saltos al cruzar entre dominios. Corre en el camino de syscall con interrupciones enmascaradas y sin BKL ("un hilo sólo toca su propia pila de migración"). No se confía en nada de anillo 3: el marco de retorno es del kernel, y `SYS_MRET` verifica quién llama y que el `nonce` que dejó el kernel volvió intacto. Tipos y constantes en [[x86_64-portal.h]]; llamado desde `syscall_dispatch` (`syscall.c`); probado en [[x86_64-test_portal.c]].

## Estructuras y constantes

- `cur_thread` (`struct thread`, global): estado de migración del único hilo de la prueba (no hay una por hilo del planificador); `mitigate_level` = 1 por defecto.
- `have_ibpb`, `have_verw` (estáticos): capacidades detectadas por `mitigate_init`.
- `nonce_ctr` = `0x9E3779B97F4A7C15`: estado del generador xorshift del nonce.
- MSR `0x49` = `IA32_PRED_CMD` (escribir 1 = IBPB); selector `0x10` usado como operando de `verw`.

## Funciones

### `mitigate_init`
`void mitigate_init(void)`  ·  `portal.c:21`

**Qué hace:** detecta con `cpuid` si hay IBPB y VERW-limpia-buffers. `cpuid(0)` da el máximo de hojas (`mx[0]`); si `>= 7`, `cpuid(7,0,r7)`. `cpuid(0x80000000)`: si el máximo extendido `>= 0x80000008`, `cpuid(0x80000008)` y `have_ibpb = (ebx >> 12) & 1` (AMD: IBPB). Si `r7[3]` (edx de la hoja 7) tiene el bit 26 (enumeración IBRS/IBPB de Intel), `have_ibpb = 1`. `have_verw = (r7[3] >> 10) & 1` (MD_CLEAR).
**Parámetros/Devuelve:** ninguno.
**Estado que toca:** `have_ibpb`, `have_verw`.
**Precondiciones e invariantes:** debe correr en el arranque antes de usar niveles >= 2.
**Usa:** `cpuid` · **La usa:** `main.c:195`.
**Notas:** si la hoja 7 no existe, `r7` queda en 0 y ambos indicadores permanecen en 0 (o en lo que dé la hoja AMD).

### `rsb_stuff`
`static inline void rsb_stuff(void)`  ·  `portal.c:40`

**Qué hace:** ensamblador en línea: `ecx = 16`; en cada vuelta ejecuta dos `call` anidados cuyas direcciones de retorno apuntan a trampas `pause; lfence; jmp` (nunca se retorna a ellas), de modo que se llenan 32 entradas del RSB con destinos inofensivos; al final `add $(16*2*8), %rsp` descarta las 32 direcciones empujadas.
**Parámetros/Devuelve:** ninguno; `tmp` (ecx) clobberado, memoria y flags clobberados.
**Estado que toca:** pila temporalmente (256 bytes) y el return-stack-buffer de la CPU.
**Precondiciones e invariantes:** necesita 256 bytes libres de pila; al volver `rsp` es el mismo.
**Usa:** — · **La usa:** `mitigate_cross` (nivel >= 1).
**Notas:** el comentario: sobrescribe el RSB "para que un retorno en el próximo dominio no pueda ser dirigido".

### `mitigate_cross`
`void mitigate_cross(void)`  ·  `portal.c:91`

**Qué hace:** según `mitigate_level`: >= 1: `rsb_stuff()`; >= 2 y `have_ibpb`: `wrmsr(0x49, 1)` (IBPB); >= 3 y `have_verw`: `verw` con el selector `0x10` en memoria (limpia buffers de CPU, Intel MDS). Con nivel 0 no hace nada.
**Parámetros/Devuelve:** ninguno.
**Estado que toca:** RSB, predictor de saltos indirectos (IBPB), buffers microarquitectónicos.
**Precondiciones e invariantes:** se llama en cada cruce guest -> dispatcher (`portal_migrate`) y dispatcher -> guest (`portal_mret`).
**Usa:** `rsb_stuff`, `wrmsr` · **La usan:** `portal_migrate`, `portal_mret`.
**Notas:** el nivel es política (se fija en el arranque y se mide en `portal_selftest`). Sin soporte de hardware, los niveles 2/3 degradan en silencio a los inferiores.

### `next_nonce`
`static uint64_t next_nonce(void)`  ·  `portal.c:106`

**Qué hace:** avanza `nonce_ctr` con xorshift64 (`^= <<13; ^= >>7; ^= <<17`) y devuelve `nonce_ctr ^ rdtsc()`.
**Parámetros:** ninguno. **Devuelve:** un valor de 64 bits.
**Estado que toca:** `nonce_ctr`.
**Precondiciones e invariantes:** "sólo tiene que diferir entre marcos": no es criptográfico (el comentario lo dice); un invitado no ve `m_nonce` salvo en la página de registros que ve el despachador.
**Usa:** `rdtsc` · **La usa:** `portal_migrate`.

### `portal_migrate`
`void portal_migrate(struct trapframe *tf)`  ·  `portal.c:115`

**Qué hace:** migra al hilo invitado a su despachador. `t = &cur_thread`, `g = t->regs`.
1. Si `t->depth >= MIG_MAX` (4): `tf->rax = -11` (`-EAGAIN`) y vuelve (rechaza en lugar de crecer; un despachador que sigue llamando portales).
2. `f = &t->mstack[t->depth++]`: guarda `m_rip/m_rsp/m_rflags` de `tf`, `m_as = t->as`, `m_nonce = next_nonce()`.
3. Copia a la página de registros `g` todos los GPR del invitado (rax..r15), `rip`, `rsp`, `rflags` y `g->nonce = f->m_nonce`.
4. Sanea `tf`: rax, rbx, rcx, rdx, rsi, rbp, r8..r15 = 0; `rdi = REGS_VA` (la única forma de que el despachador sepa dónde están los registros); `rip = t->portal->p_entry`; `rsp = DISP_STACK_VA + 4096 - 8`; `rflags = 0x202`.
5. `mitigate_cross()` y `uas_switch(t->portal->p_as)` (cambia a CR3 del despachador, PCID sin flush).
**Parámetros:** `tf` marco de la syscall del invitado (se reescribe para el despachador, que lo reanuda en anillo 3).
**Devuelve:** nada (el resultado es `tf` modificado; `syscall_dispatch` retorna `tf`).
**Estado que toca:** `cur_thread.mstack/depth`, página de registros del invitado, `tf`, CR3.
**Precondiciones e invariantes:** `syscall_dispatch` la llama sólo si `cur_thread.portal != NULL`, `rax >= PORTAL_MIN_NR` y CR3 es el del invitado. El despachador no recibe ningún registro del invitado (todos en 0 salvo `rdi`). `rip` es canónico por construcción (viene de `p_entry`).
**Usa:** `next_nonce`, `mitigate_cross`, `uas_switch` · **La usa:** `syscall.c:68`.
**Notas:** el nonce permite detectar que el despachador perdió o falsificó la página de registros (ver `portal_mret`).

### `portal_mret`
`void portal_mret(struct trapframe *tf)`  ·  `portal.c:150`

**Qué hace:** retorno de la migración (`SYS_MRET`). Valida: `t->portal != NULL`, `t->depth != 0` y CR3 actual (`read_cr3() & 0x000FFFFFFFFFF000`) igual a `v2p(t->portal->p_as->pml4)` (llama el despachador). Si no: `tf->rax = -1` (`-EPERM`) y vuelve. Si sí: `f = &t->mstack[--t->depth]`; si `g->nonce != f->m_nonce` (el despachador perdió o falsificó el marco): `tf->vec = 0x80; user_fault(tf)` (termina el programa con `USER_FAULT(13)`; `user_leave` no vuelve). Si es válido: copia de `g` a `tf` todos los GPR (el despachador pudo cambiar rax, etc. para el resultado) pero `rip`, `rsp`, `rflags` salen del marco `f` del kernel ("nunca de la página de registros"); `mitigate_cross()`; `uas_switch(f->m_as)`.
**Parámetros:** `tf` marco de la syscall `SYS_MRET` del despachador (se reescribe como el estado del invitado).
**Devuelve:** nada; `tf` resultante reanuda al invitado.
**Estado que toca:** `cur_thread.depth`, `tf`, CR3.
**Precondiciones e invariantes:** sólo el despachador, dentro de una migración, puede retornarla; el invitado no puede forjar `rip/rsp/rflags` (kernel-owned). Un `SYS_MRET` fuera de migración o desde el espacio del invitado da `-EPERM` (probado: `prog_mretdirect` -> 0xFFFF).
**Usa:** `read_cr3`, `v2p`, `user_fault`, `mitigate_cross`, `uas_switch` · **La usa:** `syscall.c:117` (SYS_MRET).
**Notas:** `depth` se decrementa antes del chequeo del nonce; con nonce erróneo el programa termina de todos modos. `user_leave` es `noreturn`, así que no se ejecuta la copia posterior.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[03 Nucleo/orch|orch]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
