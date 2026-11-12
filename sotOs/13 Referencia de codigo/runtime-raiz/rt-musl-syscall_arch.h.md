---
tipo: referencia-codigo
area: runtime-raiz
fuente: sotkernel/rt/musl/syscall_arch.h
tags: [referencia, codigo, runtime-raiz]
estado: completo
---

# rt/musl/syscall_arch.h

**Propósito del archivo:** la cabecera `syscall_arch.h` con la que se compila musl para sotOs. En vez de la instrucción `syscall`, cada `__syscallN` de musl llama por puntero a la función guardada en `__sysinfo` (que `init_vsyscall` de [[rt-src-sys.c]] apunta a `sot_vsyscall`). Así toda syscall de musl pasa por la capa de usuario y no entra al kernel salvo las que esa capa decida (exit, write, yield). Corre en anillo 3, es código en línea dentro de musl.

## Estructuras y constantes
- Incluye `<libc.h>` de musl para el símbolo `__sysinfo` (tipo `size_t`).

## Funciones

### `__SYSCALL_LL_E`
`#define __SYSCALL_LL_E(x) (x)`  ·  `rt/musl/syscall_arch.h:1`

**Qué hace:** macro de convención de musl para pasar argumentos de 64 bits en syscalls (extremo bajo/alto); en x86-64 es la identidad.
**Estado que toca:** ninguno. **La usan:** wrappers de musl que pasan `long long`.

### `__SYSCALL_LL_O`
`#define __SYSCALL_LL_O(x) (x)`  ·  `rt/musl/syscall_arch.h:2`

**Qué hace:** igual, para los offsets de 64 bits; identidad.

### `CALL_SYSINFO`
`#define CALL_SYSINFO(n, ...) ((long(*)(long,...))__sysinfo)(n, ##__VA_ARGS__)`  ·  `rt/musl/syscall_arch.h:6`

**Qué hace:** convierte `__sysinfo` (entero) en puntero a función variádica `long (*)(long, ...)` y la llama con el número de syscall y los argumentos dados. `##__VA_ARGS__` permite cero argumentos.
**Notas:** al ser llamada variádica, el llamador pone `al` = número de registros vectoriales (0); `sot_vsyscall` los recoge con `va_arg`. Si `__sysinfo` aún vale 0 (antes de `init_vsyscall`), la llamada salta a 0: por eso `init_vsyscall` va con prioridad 101.
**La usan:** `__syscall0`..`__syscall6`.

### `__syscall0`
`static inline long __syscall0(long n)`  ·  `rt/musl/syscall_arch.h:8`

**Qué hace:** syscall sin argumentos: `CALL_SYSINFO(n)`. **Devuelve:** el de `sot_vsyscall` (valor o `-errno`).

### `__syscall1`
`static inline long __syscall1(long n, long a1)`  ·  `rt/musl/syscall_arch.h:13`

**Qué hace:** `CALL_SYSINFO(n, a1)`.

### `__syscall2`
`static inline long __syscall2(long n, long a1, long a2)`  ·  `rt/musl/syscall_arch.h:18`

**Qué hace:** `CALL_SYSINFO(n, a1, a2)`.

### `__syscall3`
`static inline long __syscall3(long n, long a1, long a2, long a3)`  ·  `rt/musl/syscall_arch.h:23`

**Qué hace:** `CALL_SYSINFO(n, a1, a2, a3)`.

### `__syscall4`
`static inline long __syscall4(long n, long a1, long a2, long a3, long a4)`  ·  `rt/musl/syscall_arch.h:28`

**Qué hace:** `CALL_SYSINFO(n, a1, a2, a3, a4)`. (`sys_mmap` consume 4 de ellos.)

### `__syscall5`
`static inline long __syscall5(long n, long a1, long a2, long a3, long a4, long a5)`  ·  `rt/musl/syscall_arch.h:33`

**Qué hace:** `CALL_SYSINFO(n, a1..a5)`.

### `__syscall6`
`static inline long __syscall6(long n, long a1, long a2, long a3, long a4, long a5, long a6)`  ·  `rt/musl/syscall_arch.h:38`

**Qué hace:** `CALL_SYSINFO(n, a1..a6)`.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[03 Nucleo/root|root]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
