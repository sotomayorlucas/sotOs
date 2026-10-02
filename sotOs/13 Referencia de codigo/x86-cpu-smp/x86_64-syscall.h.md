---
tipo: referencia-codigo
area: x86-cpu-smp
fuente: sotkernel/core/arch/x86_64/syscall.h
tags: [referencia, codigo, x86-cpu-smp]
estado: completo
---

# core/arch/x86_64/syscall.h

**Propósito del archivo:** camino de syscall y ejecución de un programa de usuario hasta su fin. Implementación en [[x86_64-syscall.c]]; `user_enter`/`user_leave` están en `isr.S`. Los programas de prueba que usan estos números viven en [[x86_64-user_prog.S]].

## Estructuras y constantes
- ABI de invitado de los programas F5 (rax = número, rdi/rsi/rdx = argumentos, resultado en rax): `SYS_WRITE` = 1 (rdi = buffer, rsi = longitud), `SYS_EXIT` = 2 (rdi = código), `SYS_NOP` = 3, `SYS_MRET` = 4 (solo dispatcher: regresa de una migración de portal), `SYS_YIELD` = 5 (cede el resto del slice), `SYS_SLEEP` = 6 (rdi = ticks). Los números 7..13 son IPC (`ipc.h`) y 14 `SOT_SYS_OBJ`.
- `USER_FAULT(vec)` = `0xFFFF0000 | vec`: resultado de `user_run()` cuando el programa tomó una excepción (macro con parámetro, ver abajo).
- `struct run_cfg`: `code_start`/`code_end` (el guest a copiar), `code_va` (dirección virtual de carga), `entry_off` (offset de entrada dentro del código), `disp_start`/`disp_end` (el dispatcher; NULL = sin portal), `bench_pages` (páginas RW extra para el guest en `BENCH_VA`, legibles por el kernel), `bench` (salida: puntero del kernel a ellas).
- `BENCH_VA` = `0x8000000000 + 0x200000` = `0x8000200000`.

## Funciones

### `USER_FAULT`
`#define USER_FAULT(vec)	(0xFFFF0000ULL | (vec))`  ·  `syscall.h:17`

**Qué hace:** macro que arma el código de retorno de `user_run` para una excepción del programa: bits 31:16 en 1 y el número de vector en los bajos (14 = #PF, 13 = #GP). Un `SYS_EXIT` normal devuelve `rdi & 0xFFFF` (< 0x10000), así que nunca coincide con esa forma.
**Usa:** nada · **La usan:** `user_fault` ([[x86_64-syscall.c]]), `main.c`, `test_portal.c`.

Declaraciones sin cuerpo documentadas en otro archivo: `syscall_dispatch`, `user_fault`, `user_run_cfg`, `user_run`, `console_capture_begin/end` ([[x86_64-syscall.c]]); `user_enter(struct trapframe *)` (`isr.S`: corre `tf` en anillo 3 hasta `user_leave`) y `user_leave(uint64_t code)` (`noreturn`, retoma en `user_enter` con rax = code).

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Hardware real]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
