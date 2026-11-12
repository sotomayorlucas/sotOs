---
tipo: referencia-codigo
area: x86-cpu-smp
fuente: sotkernel/core/arch/x86_64/percpu.h
tags: [referencia, codigo, x86-cpu-smp]
estado: completo
---

# core/arch/x86_64/percpu.h

**Propósito del archivo:** estado por CPU. `gs:0` contiene el puntero a la propia estructura (lo fija `cpu_tables_init`), de modo que `this_cpu()` es una sola carga. Los offsets `gs:8/16/24` los usa el ensamblador de `isr.S` (`syscall_entry`, `user_enter`, `user_leave`); `entry.S` no usa `gs`.

## Estructuras y constantes
- `MAX_CPUS` = 8; `IST_STACK` = 4096 (bytes por pila IST); `KSTACK_SIZE` = 16384.
- `PERCPU_KSTACK` = 8, `PERCPU_USERRSP` = 16, `PERCPU_KCONT` = 24: offsets de `kstack_top`, `user_rsp`, `kcont_rsp` (comprobados con `_Static_assert` contra `offsetof`).
- `struct tss` (packed): TSS de 64 bits. `reserved0`; `rsp[3]` (RSP0..2; `rsp[0]` = pila del kernel al entrar desde anillo 3); `reserved1`; `ist[7]`; `reserved2`; `reserved3`; `iomap_base`.
- `struct percpu`:
  - `self` (gs:0, debe ir primero): puntero a sí misma.
  - `kstack_top` (gs:8): tope de la pila del kernel (entrada de syscall, TSS.rsp0).
  - `user_rsp` (gs:16): rsp de usuario guardado por la entrada de syscall.
  - `kcont_rsp` (gs:24): continuación del kernel guardada por `user_enter()`.
  - `cpu_id`: índice denso, BSP = 0. `apic_id`: x2APIC ID.
  - `gdt[10]`: null, kcode 0x08, kdata 0x10, ucode32 0x18 (layout SYSRET), udata 0x20, ucode64 0x28, tss 0x30 (2 ranuras), fs 0x40 (TLS de un hilo compat32, base reescrita en cada cambio) y ds/ss 0x48 (datos planos de 32 bits).
  - `tss`: TSS de la CPU.
  - `pend` (volatile u64): buzón de shootdown, bit i = la arena i debe invalidarse (I6: atómico, sin lock).
  - `running` (volatile u32): arena que esta CPU ejecuta como "usuario"; 0 = ninguna.
  - `iters` (volatile u64): contador de progreso para el watchdog de deadlock. `shootdowns`: IPIs servidas.
  - `tsd` (`uint8_t`, `percpu.h:40`): `CR4.TSD` está puesto ahora en esta CPU (el hilo que corre tiene reloj virtual); lo mantiene `vtsc_switch` ([[x86_64-vtsc.c]]) para no reescribir CR4 sin necesidad.
  - `cpuidf` (`uint8_t`, `percpu.h:41`): el CPUID faulting está encendido ahora en esta CPU (el hilo que corre oculta el hipervisor); el hermano de `tsd` para el otro mecanismo. Lo ponen en 1 `cpuid_hide_cpu` al armar la trampa en el arranque y lo mantiene `cpuid_switch` en cada cambio de hilo ([[x86_64-cpuid.c]]), para no reescribir `IA32_MISC_FEATURES_ENABLES` sin necesidad.
  - `switch_tsc` (`uint64_t`, `percpu.h:42`): TSC leído en el último cambio de contexto de esta CPU; los ciclos desde entonces son del hilo que corre, y `sched_switch` ([[x86_64-sched.c]]) se los acredita en `tcb.tsc_run` al sacarlo. 0 = todavía no hubo cambio (el primer tramo no se cuenta).
  - `ist_stack[3][IST_STACK]`, `kstack[KSTACK_SIZE]`: pilas alineadas a 16.
- `percpu[MAX_CPUS]` (extern): una por CPU.

## Funciones

### `this_cpu`
`static inline struct percpu *this_cpu(void)`  ·  `percpu.h:51`

**Qué hace:** lee `%gs:0` (el campo `self`) y lo devuelve.
**Devuelve:** la `struct percpu` de la CPU actual.
**Estado que toca:** ninguno (lectura).
**Precondiciones e invariantes:** `cpu_tables_init` ya debe haber fijado la base de GS de esta CPU; antes de eso lee basura. En ring 0 con `swapgs` pendiente (en la entrada de syscall) apuntaría a otra base (no verificado en este archivo).
**La usan:** `bkl_lock`, `bkl_unlock`, `shootdown_ipi`, `shootdown_post`, `sched.c` (`sched_switch`), `objs.c:710`, `vtsc_switch` ([[x86_64-vtsc.c]]) y `cpuid_hide_cpu`/`cpuid_switch` ([[x86_64-cpuid.c]]).

Declaradas pero definidas en otro archivo (`idt.c`): `cpu_tables_init(struct percpu *)` (GDT+TSS+IDT y base de GS) y `syscall_init(void)` (EFER.SCE, STAR, LSTAR, SFMASK).

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Hardware real]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
