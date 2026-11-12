---
tipo: referencia-codigo
area: runtime-raiz
fuente: sotkernel/rt/src/sys.c
tags: [referencia, codigo, runtime-raiz]
estado: completo
---

# rt/src/sys.c

**Propósito del archivo:** capa de llamadas al sistema de la libc (musl) para un programa sotOs, en anillo 3. musl lee `__sysinfo` en cada syscall y salta a `sot_vsyscall`; aquí se resuelve la minoría que un programa hace por sí mismo: heap estático (`brk` y `mmap` anónimo salen de la misma área), escritura a la consola de depuración, salida y unos stubs. Todo lo demás es `-ENOSYS` (la ABI de invitado Linux la sirve orch, no esta capa). Enrutado desde [[rt-musl-syscall_arch.h]]; arranque en [[rt-src-start.c]].

## Estructuras y constantes
- `SOTRT_MORECORE_BYTES` (1 MiB por defecto, redefinible en compilación): tamaño del heap estático.
- `PAGE` (4096): tamaño de página usado por `sys_mmap`.
- `morecore_area[]`: el heap, alineado a página, en `.bss` (cero inicial).
- `morecore_base` (inicia en el principio del área): es **el break actual** de `brk`, y a la vez el límite inferior que no puede cruzar `mmap`.
- `morecore_top` (inicia en el fin del área): límite superior; `mmap` lo va bajando; `brk` debe quedar estrictamente por debajo.
- `stdio_write` (`write_buf_fn`, por defecto `console_write`): destino de fd 1 y 2; cambia con `sotrt_stdio_hook`. `NULL` descarta lo escrito.
- `__sysinfo` / `__init_libc`: símbolos de musl, extern.

## Funciones

### `sys_brk`
`static long sys_brk(va_list ap)`  ·  `rt/src/sys.c:28`

**Qué hace:** lee un `uintptr_t newbrk`. Si es 0, devuelve el break actual (`morecore_base`). Si `&morecore_area[0] < newbrk < morecore_top`, fija `morecore_base = newbrk` y lo devuelve. En cualquier otro caso devuelve 0 (falla).
**Parámetros:** `ap` — lista variádica con un argumento: el nuevo break.
**Devuelve:** el break (actual o nuevo) o 0 si se rechazó.
**Estado que toca:** escribe `morecore_base`.
**Precondiciones e invariantes:** el break nunca llega al borde inferior (igual a `&area[0]` se rechaza) ni alcanza `morecore_top`, así que no pisa páginas dadas por `sys_mmap`. Permite achicar el break; no pone en cero lo que al re-crecer vuelva a quedar dentro (no verificado si musl depende de ello).
**La usan:** `sot_vsyscall` (`__NR_brk`).

### `sys_mmap`
`static long sys_mmap(va_list ap)`  ·  `rt/src/sys.c:42`

**Qué hace:** lee `addr`, `length`, `prot`, `flags` (ignora `addr` y `prot`; `fd` y offset ni se leen). Casos: `length == 0` → `-EINVAL`; sin `MAP_ANONYMOUS` → `-ENOMEM`; `pages * PAGE > morecore_top` → `-ENOMEM`; si `base = morecore_top - pages*PAGE` queda por debajo de `morecore_base` → `-ENOMEM`. Si todo bien, baja `morecore_top = base` y devuelve `base`.
**Parámetros:** `ap` — `addr`, `length`, `prot`, `flags` en ese orden.
**Devuelve:** dirección de las páginas o `-EINVAL`/`-ENOMEM`.
**Estado que toca:** escribe `morecore_top`.
**Precondiciones e invariantes:** las páginas ya vienen en cero la primera vez (bss) y nunca se reutilizan porque `munmap` es no-op; no hay protección real (`prot` ignorado, todo RW). `MAP_FIXED` no se respeta.
**Notas:** `pages * PAGE > morecore_top` compara un tamaño con una dirección absoluta, pero es exactamente la guarda contra el desborde (underflow) de `morecore_top - pages*PAGE`: sin ella `base` daría la vuelta a un valor enorme que pasaría el chequeo `base < morecore_base`. Dispara cuando el pedido supera el valor numérico de `morecore_top` (los tamaños menores que él los rechaza el chequeo `base < morecore_base`). Con `length` cercano a `SIZE_MAX`, `length + PAGE - 1` desborda y `pages` puede dar 0 (devolvería `morecore_top` sin reservar nada); el `mmap` de musl descarta longitudes `>= PTRDIFF_MAX` antes de llegar aquí (`projects/musllibc/src/mman/mmap.c:21`), así que sería inalcanzable por esa vía.
**La usan:** `sot_vsyscall` (`__NR_mmap`).

### `console_write`
`static size_t console_write(void *data, size_t count)`  ·  `rt/src/sys.c:69`

**Qué hace:** envía `count` bytes a la consola de depuración en trozos de a lo más 128 bytes, cada uno con `sot_syscall3(SOT_SYS_WRITE, ptr, n, 0)`. El kernel (`core/arch/x86_64/syscall.c`, caso `SYS_WRITE`) acepta como máximo 128 bytes por escritura (buffer `char buf[128]`) y rechaza con `-EFAULT` una más larga, sin escribir nada.
**Devuelve:** siempre `count`: ignora el resultado de cada syscall.
**Estado que toca:** consola de depuración del kernel.
**Usa:** `sot_syscall3` · **La usan:** es el valor inicial de `stdio_write`.

### `sotrt_stdio_hook`
`write_buf_fn sotrt_stdio_hook(write_buf_fn fn)`  ·  `rt/src/sys.c:87`

**Qué hace:** reemplaza `stdio_write` por `fn` y devuelve el anterior. `NULL` es válido: `write_one` entonces descarta la salida y la da por escrita.
**Parámetros:** `fn` — nueva función de salida, contrato: recibe `(data, count)` y devuelve bytes escritos.
**Devuelve:** la función que había.
**Estado que toca:** escribe `stdio_write` (sin lock).
**La usan:** programas que redirigen stdout/stderr (API en [[rt-include-sot-rt.h]]).

### `write_one`
`static long write_one(int fd, void *base, size_t len)`  ·  `rt/src/sys.c:96`

**Qué hace:** si `fd` no es `STDOUT_FILENO` ni `STDERR_FILENO` devuelve `-EBADF`. Si `stdio_write == NULL` devuelve `len`. Si no, devuelve lo que devuelva `stdio_write(base, len)`.
**Devuelve:** bytes escritos o `-EBADF`.
**La usan:** `sys_writev`, `sys_write`.
**Notas:** stdout y stderr comparten destino.

### `sys_writev`
`static long sys_writev(va_list ap)`  ·  `rt/src/sys.c:104`

**Qué hace:** lee `fd`, `iov`, `iovcnt`. `iovcnt <= 0` o `> IOV_MAX` → `-EINVAL`. Suma los largos; si la suma supera `SSIZE_MAX` → `-EINVAL`. Suma 0 → devuelve 0 sin llamar a nadie. Después llama `write_one` por cada elemento (también los de largo 0) y acumula; ante el primer error devuelve ese error, **perdiendo** el conteo de lo ya escrito.
**Devuelve:** total escrito o un error negativo.
**Usa:** `write_one` · **La usan:** `sot_vsyscall` (`__NR_writev`).

### `sys_write`
`static long sys_write(va_list ap)`  ·  `rt/src/sys.c:132`

**Qué hace:** lee `fd`, `buf`, `count`. Si `count == 0` devuelve 0 (aun con `fd` inválido); si no, `write_one(fd, buf, count)`.
**La usan:** `sot_vsyscall` (`__NR_write`).

### `sys_exit`
`static long sys_exit(va_list ap)`  ·  `rt/src/sys.c:143`

**Qué hace:** lee un `int code` y llama `sotrt_exit(code)`; no retorna (declarada `long` por uniformidad con la tabla).
**Usa:** `sotrt_exit` · **La usan:** `sot_vsyscall` (`__NR_exit`, `__NR_exit_group`).

### `sot_vsyscall`
`long sot_vsyscall(long sysnum, ...)`  ·  `rt/src/sys.c:155`

**Qué hace:** despacha por número de syscall de Linux x86-64 (`bits/syscall.h`):
- `brk` → `sys_brk`; `mmap` → `sys_mmap`.
- `munmap`, `madvise`, `rt_sigprocmask`, `ioctl`, `prlimit64`, `set_thread_area` → 0 (`munmap` no devuelve la memoria; `set_thread_area` es no-op porque el thread pointer se fijó al arrancar y el bloque propio de musl no se instala).
- `mremap` → `-ENOMEM`.
- `write` → `sys_write`; `writev` → `sys_writev`.
- `sched_yield` → `sot_syscall3(SOT_SYS_YIELD)` y 0.
- `exit`, `exit_group` → `sys_exit`.
- `tgkill`, `tkill` → `sotrt_exit(134)` (se interpreta como autodestrucción/abort; no mira a qué hilo apunta).
- `gettid`, `getpid` → 0.
- `open`, `openat`, `access` → `-ENOENT` (no hay sistema de archivos).
- `close`, `read`, `readv`, `lseek` → `-EBADF`.
- `set_tid_address` y cualquier otro → `-ENOSYS`.
**Parámetros:** `sysnum` — número Linux; el resto de argumentos se leen con `va_arg` según el caso.
**Devuelve:** resultado Linux-style (valor o `-errno`).
**Estado que toca:** el de las funciones que llama; no toca nada propio.
**Precondiciones e invariantes:** `__sysinfo` debe apuntar a esta función (`init_vsyscall`).
**Usa:** `sys_*`, `sotrt_exit`, `sot_syscall3` · **La usan:** musl, vía `CALL_SYSINFO` de [[rt-musl-syscall_arch.h]].

### `init_vsyscall`
`static void init_vsyscall(void)` (`constructor(101)`)  ·  `rt/src/sys.c:222`

**Qué hace:** `__sysinfo = (size_t)sot_vsyscall`. Prioridad 101: corre antes que cualquier constructor de prioridad por defecto y antes de `init_libc`.
**Estado que toca:** `__sysinfo` de musl.
**La usan:** `run_constructors` (`start.c`), por `__init_array`.

### `init_libc`
`static void init_libc(void)` (`constructor(102)`, `noinline`)  ·  `rt/src/sys.c:228`

**Qué hace:** guarda `sot__ipcbuf`, llama `__init_libc(sotrt_envp(), sotrt_argv()[0])` y restaura `sot__ipcbuf`.
**Estado que toca:** estado interno de musl; `sot__ipcbuf` queda como estaba.
**Precondiciones e invariantes:** corre después de `init_vsyscall` y con el TLS ya listo. `argv[0]` es `NULL` si `argc == 0`.
**Usa:** `__init_libc`, `sotrt_envp`, `sotrt_argv` · **La usan:** `run_constructors`.
**Notas:** el guardar y restaurar protege el puntero al buffer IPC de que `__init_libc` pise el TLS (motivo inferido; el código no lo comenta).

---
Dónde encaja esto: [[sotKernel y libsot]] · [[03 Nucleo/root|root]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
