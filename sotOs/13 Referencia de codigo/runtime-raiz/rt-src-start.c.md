---
tipo: referencia-codigo
area: runtime-raiz
fuente: sotkernel/rt/src/start.c
tags: [referencia, codigo, runtime-raiz]
estado: completo
---

# rt/src/start.c

**Propósito del archivo:** arranque de un programa de usuario de sotOs (sotrt), en anillo 3 y antes de `main`. Interpreta la pila de arranque que arma el kernel o el cargador (`argc`, `argv`, `envp`, `auxv`, ver `sot/stack.h`), le da al primer hilo su TLS estático (variante II) y su buffer IPC, corre los constructores, llama a `main` y al volver corre los destructores y sale con `SOT_SYS_EXIT`. Lo enlaza `crt0.S` (`_start` llama a `sotrt_start_c`); las rutinas de salida y el gancho de syscalls de musl están en [[rt-src-sys.c]]. Declaraciones públicas en [[rt-include-sot-rt.h]] y privadas en [[rt-src-rt.h]].

## Estructuras y constantes
- `MIN_ALIGN` (16): alineación mínima del bloque TLS.
- `ROUND_UP(x, a)`: macro, redondea `x` hacia arriba al múltiplo de `a` (división entera; `a` no puede ser 0).
- `AT_NULL` (0): tipo de la entrada que termina el vector auxiliar.
- `sot__ipcbuf` (`__thread struct sot_ipcbuf *`): puntero, por hilo, al buffer IPC del hilo. Lo lee `sot/ipc.h`. Vive en TLS, así que sólo es escribible después de que `%fs` apunte al TLS (`SOT_OBJ_SET_TLS`).
- `sot__faultframe` (`__thread volatile uint64_t *`): puntero por hilo a la página de marco de falta; este archivo sólo lo define (queda en cero, `.tbss`); lo lee `sot__xfer` (`include/sot/ipc.h:122,126`) y lo fija solo `src/orch/fault_loop.c:205` (`fl_enable_faultframe`, tras `SOT_OBJ_SET_FAULTFRAME`).
- `static_tls[SOTRT_STATIC_TLS]` (16384 bytes por defecto, `rt.h`), alineado a 16: bloque donde se arma el TLS del primer hilo.
- `env` (struct estático): estado de arranque del proceso. Campos: `process_name` (basename de `argv[0]`, o `NULL`), `argc`, `argv`, `envp`, `auxv`, `ipcbuf` (valor de `SOT_AT_IPC_BUFFER_PTR`, o `NULL`), y `tls` = { `image` (dirección en memoria de la imagen inicial de `.tdata`, tomada de `p_vaddr`), `image_size` (`p_filesz`), `memory_size` (`p_memsz` redondeado a `p_align`), `region_size` (bytes que necesita el bloque completo), `align` }. Lo escribe `parse_start_stack`/`sotrt_start_main`; no hay lock (se escribe una sola vez, antes de `main`, en el hilo inicial).
- `routine`: `void (*)(void)`. Símbolos del enlazador: `__preinit_array_*`, `__init_array_*`, `__fini_array_*`, y `_init`/`_fini` (de [[rt-src-crti.S]]).

## Funciones

### `ROUND_UP`
`#define ROUND_UP(x, a) ((((x) + (a) - 1) / (a)) * (a))`  ·  `rt/src/start.c:12`

**Qué hace:** macro con forma de función. Redondea `x` al múltiplo de `a` inmediatamente superior o igual (suma `a-1`, divide, multiplica). No es potencia-de-2 específica, funciona con cualquier `a > 0`. No protege contra desborde de `x + a - 1`.
**Parámetros:** `x` — valor; `a` — múltiplo, no puede ser 0 (división por cero). Evalúa sus argumentos varias veces: no pasar expresiones con efectos.
**Devuelve:** el valor redondeado.
**Estado que toca:** ninguno.
**Usa:** nada · **La usan:** `region_size`, `tls_base_of`, `parse_start_stack`.
**Notas:** en `parse_start_stack` se protege de `p_align == 0` pasando `1`.

### `sotrt_process_name`
`const char *sotrt_process_name(void)`  ·  `rt/src/start.c:34`

**Qué hace:** devuelve `env.process_name`.
**Parámetros:** ninguno.
**Devuelve:** el basename de `argv[0]` (puntero dentro de la pila de arranque, no es copia) o `NULL` si `argc == 0`. Antes de `sotrt_start_main` es `NULL`.
**Estado que toca:** lee `env`.
**Precondiciones e invariantes:** el puntero vive tanto como la pila de arranque.
**Usa:** nada · **La usan:** código de programas (API pública de [[rt-include-sot-rt.h]]).

### `sotrt_argc`
`int sotrt_argc(void)`  ·  `rt/src/start.c:35`

**Qué hace:** devuelve `env.argc`, el `argc` con el que se arrancó.
**Devuelve:** el número de argumentos (0 antes del arranque).
**Estado que toca:** lee `env`. **Usa:** nada · **La usan:** programas.

### `sotrt_argv`
`char const *const *sotrt_argv(void)`  ·  `rt/src/start.c:36`

**Qué hace:** devuelve `env.argv`, el arreglo de punteros a argumentos (terminado en `NULL`).
**Devuelve:** el puntero, o `NULL` antes del arranque.
**Estado que toca:** lee `env`. **Usa:** nada · **La usan:** `init_libc` (`sys.c`, pasa `sotrt_argv()[0]` a `__init_libc`) y programas.

### `sotrt_envp`
`char const *const *sotrt_envp(void)`  ·  `rt/src/start.c:37`

**Qué hace:** devuelve `env.envp`, el arreglo de variables de entorno (terminado en `NULL`).
**Estado que toca:** lee `env`. **Usa:** nada · **La usan:** `init_libc` (`__init_libc(sotrt_envp(), ...)`).

### `copy_bytes`
`static void copy_bytes(void *dst, const void *src, size_t n)`  ·  `rt/src/start.c:40`

**Qué hace:** copia `n` bytes de `src` a `dst`, byte a byte, con escrituras por un puntero `volatile unsigned char`.
**Parámetros:** `dst`, `src` — no deben solaparse en sentido destructivo (copia hacia adelante); `n` — bytes.
**Devuelve:** nada.
**Estado que toca:** escribe en `dst`.
**Notas:** existe porque en este punto no hay libc; el `volatile` impide que el compilador reconozca el bucle y lo convierta en una llamada a `memcpy` (inferido: no hay comentario que lo diga).
**La usan:** `init_static_tls`.

### `zero_bytes`
`static void zero_bytes(void *dst, size_t n)`  ·  `rt/src/start.c:50`

**Qué hace:** pone `n` bytes de `dst` a cero, byte a byte, por puntero `volatile`.
**Notas:** misma razón que `copy_bytes` (evitar `memset`). **La usan:** `init_static_tls` (para la parte `.tbss` del TLS).

### `region_size`
`static size_t region_size(size_t mem_size, size_t align)`  ·  `rt/src/start.c:60`

**Qué hace:** calcula cuántos bytes necesita un bloque TLS de variante II: `align + ROUND_UP(sizeof(uintptr_t), align) + ROUND_UP(mem_size, align)`. Es decir: margen para alinear la base, hueco para el puntero propio del thread pointer, y el TLS redondeado.
**Parámetros:** `mem_size` — `p_memsz` ya redondeado; `align` — alineación (>= 16).
**Devuelve:** el tamaño de la región en bytes.
**Estado que toca:** ninguno (función pura).
**Usa:** `ROUND_UP` · **La usan:** `parse_start_stack` (guarda el resultado en `env.tls.region_size`).
**Notas:** sin TLS (`mem_size = 0`, `align = 16`) da 32.

### `tls_base_of`
`static uintptr_t tls_base_of(unsigned char *region)`  ·  `rt/src/start.c:66`

**Qué hace:** devuelve la dirección del thread pointer para una región: `ROUND_UP(region + env.tls.memory_size, env.tls.align)`. El bloque TLS queda justo por debajo de esa dirección, y en ella se guarda su propia dirección (variante II).
**Parámetros:** `region` — inicio de la región (aquí `static_tls`).
**Devuelve:** la base alineada a `env.tls.align`.
**Estado que toca:** lee `env.tls`.
**Precondiciones e invariantes:** `env.tls.*` ya fue llenado por `parse_start_stack`. Como `base = ROUND_UP(region + memory_size, align) >= region + memory_size`, se cumple `base - memory_size >= region` (aunque `memory_size` sea múltiplo de `p_align` y no necesariamente de `env.tls.align`, que es `max(p_align, 16)`), y `base + 8` cabe en `region_size`.
**Usa:** `ROUND_UP` · **La usan:** `init_static_tls`.

### `init_static_tls`
`static void init_static_tls(void)`  ·  `rt/src/start.c:72`

**Qué hace:**
1. Si `env.tls.region_size > sizeof(static_tls)` el programa no puede arrancar: escribe por `SOT_SYS_WRITE` el mensaje «sotrt: this program needs more thread-local storage than the runtime's static block (SOTRT_STATIC_TLS); not started» (tope de 128 bytes), termina el proceso con `SOT_SYS_EXIT` código **127** y, si la syscall volviera, entra en un bucle de `ud2`. Ya no continúa sin `%fs` ni `sot__ipcbuf`.
2. Calcula `base = tls_base_of(static_tls)` y `tls = base - memory_size`.
3. Copia `image_size` bytes de la imagen (`.tdata`) a `tls` y pone a cero el resto hasta `memory_size` (`.tbss`).
4. Escribe `base` en `*(uintptr_t *)base` (el thread pointer apunta a sí mismo, lo que espera `%fs:0`).
5. Llama `sot_obj(SOT_OBJ_SET_TLS, base, ...)` para que el kernel cargue `base` como base de `%fs` del hilo; el resultado se descarta.
6. Si `env.ipcbuf != NULL`, asigna `sot__ipcbuf = env.ipcbuf` (ya con TLS activo, porque `sot__ipcbuf` es `__thread`).
**Devuelve:** nada.
**Estado que toca:** `static_tls`, la base de TLS del hilo en el kernel, `sot__ipcbuf`, lee `env`.
**Precondiciones e invariantes:** corre una sola vez, en el hilo inicial, tras `parse_start_stack` y antes de los constructores. Si la región no entra no retorna (sale con 127 y el mensaje de arriba), así que después de ella el TLS siempre está bien configurado.
**Usa:** `region_size` (indirecto), `tls_base_of`, `copy_bytes`, `zero_bytes`, `sot_obj`, `sot_syscall3` · **La usan:** `sotrt_start_main`.
**Notas:** `env.tls.image` puede ser `NULL` si no hay `PT_TLS`; en ese caso `image_size == 0` y `memory_size == 0`, así que no se copia nada y sólo se escribe el puntero propio.

### `parse_start_stack`
`static void parse_start_stack(struct sot_auxv const *auxv)`  ·  `rt/src/start.c:98`

**Qué hace:**
1. Recorre `auxv` hasta `type == AT_NULL`: recuerda `SOT_AT_PHDR` (puntero a las cabeceras de programa), `SOT_AT_PHNUM` (cuántas) y `SOT_AT_IPC_BUFFER_PTR` (guarda en `env.ipcbuf`). Ignora los demás tipos.
2. Inicializa `env.tls` sin TLS: `image = NULL`, `align = MIN_ALIGN`, tamaños 0.
3. Recorre las `phnum` cabeceras; para cada `PT_TLS` fija `image = p_vaddr`, `align = max(p_align, 16)`, `image_size = p_filesz`, `memory_size = ROUND_UP(p_memsz, p_align ? p_align : 1)`. Si hubiera varios `PT_TLS`, gana el último.
4. Calcula `env.tls.region_size` con `region_size`.
**Parámetros:** `auxv` — vector auxiliar de la pila de arranque, terminado en tipo 0.
**Devuelve:** nada.
**Estado que toca:** escribe `env.ipcbuf` y `env.tls`.
**Precondiciones e invariantes:** `p_vaddr` se usa como dirección directa (programa estático, no reubicado). Si `phnum > 0` y `phdrs == NULL` desreferencia `NULL` (no hay comprobación; `sot_stack_build` agrega `AT_PHDR`, `AT_PHNUM` y `AT_PHENT` juntos o ninguno, y `src/root/start.c:49-50` da `PHNUM=1` con `PHDR` apuntando a su propio `tls_header`).
**Usa:** `region_size`, `ROUND_UP` · **La usan:** `sotrt_start_main`.
**Notas:** `env.ipcbuf` no se reinicia si el auxv no trae `SOT_AT_IPC_BUFFER_PTR`: queda en `NULL` por ser estático.

### `run_constructors`
`static void run_constructors(void)`  ·  `rt/src/start.c:137`

**Qué hace:** ejecuta, en este orden: cada función de `__preinit_array`, luego `_init()` (el fragmento de `.init` de crti/crtn), luego cada función de `__init_array`.
**Estado que toca:** el que toquen los constructores. En sotrt incluye `init_vsyscall` (prioridad 101) e `init_libc` (102) de [[rt-src-sys.c]], que ordena el enlazador dentro de `.init_array`.
**Usa:** `_init` · **La usan:** `sotrt_start_main`.

### `run_destructors`
`static void run_destructors(void)`  ·  `rt/src/start.c:147`

**Qué hace:** corre los destructores UNA sola vez: usa un indicador `static int done`; si ya está en 1 retorna sin hacer nada; si no, lo pone en 1, recorre `__fini_array` de atrás hacia adelante llamando a cada rutina y luego llama `_fini()`. Evita la doble ejecución cuando el `exit()` de musl ya los corrió y `_Exit` llega a `sotrt_exit`.
**Estado que toca:** `done` (variable estática).
**Usa:** `_fini` · **La usan:** `sotrt_exit`.

### `sotrt_exit`
`void sotrt_exit(int code)`  ·  `rt/src/start.c:160`

**Qué hace:** corre los destructores y llama `sot_syscall3(SOT_SYS_EXIT, code, 0, 0)` (termina el hilo/proceso en el kernel). Si la syscall volviera, entra en un bucle infinito de `ud2`.
**Parámetros:** `code` — código de salida, se pasa tal cual en `rdi`.
**Devuelve:** no retorna (`noreturn`).
**Estado que toca:** el de los destructores; termina al llamador.
**Usa:** `run_destructors`, `sot_syscall3` · **La usan:** `sotrt_start_main` (al volver `main`), `sys_exit` y el caso `tgkill/tkill` (código 134) de `sot_vsyscall`.
**Notas:** al volver `main` no se llama `exit()` de musl (ni `atexit`, ni vaciado de stdio): sólo `__fini_array`/`_fini`. `exit_group` de musl llega aquí vía `sys_exit`: si musl ya corrió los destructores en su `exit()` (`__libc_exit_fini`), `run_destructors` no los repite (corren una sola vez).

### `sotrt_start_main`
`void sotrt_start_main(int (*main_fn)(int, char **, char **), int argc, char const *const *argv, char const *const *envp, struct sot_auxv const *auxv)`  ·  `rt/src/start.c:170`

**Qué hace:** entrada común de todo programa:
1. `parse_start_stack(auxv)`.
2. `env.process_name` = `argv[0]` si `argc > 0`; luego se avanza al carácter siguiente a la última `/` (basename).
3. `init_static_tls()`.
4. Guarda `argc`, `argv`, `envp`, `auxv` en `env`.
5. `run_constructors()`.
6. `sotrt_exit(main_fn(argc, argv, envp))`.
**Parámetros:** `main_fn` — el `main` del programa; `argc`/`argv`/`envp` — tal cual de la pila; `auxv` — vector auxiliar.
**Devuelve:** no retorna.
**Estado que toca:** `env`, TLS del hilo, todo lo que hagan constructores y `main`.
**Precondiciones e invariantes:** `argv` tiene `argc+1` entradas (la última `NULL`); `argc == 0` deja `process_name == NULL`. El orden importa: el TLS debe estar antes de los constructores (`init_libc` lee `sot__ipcbuf`).
**Usa:** `parse_start_stack`, `init_static_tls`, `run_constructors`, `sotrt_exit` · **La usan:** `sotrt_start_c` y la tarea raíz de producción (`src/root/start.c:53`, que arma un `auxv` con un `PT_TLS` propio); el `_start_c` de pruebas de `root/root_main.c` define el suyo y no la llama (ver [[root-root_main.c]]).

### `sotrt_start_c`
`void sotrt_start_c(void const *stack)`  ·  `rt/src/start.c:192`

**Qué hace:** desarma la pila de arranque cuyo tope recibe: `argc = *(unsigned long *)stack`, `argv = &stack[1]`, `envp = &argv[argc+1]`; cuenta las entradas de `envp` hasta `NULL` y toma `auxv = &envp[envc+1]`. Llama `sotrt_start_main(main, argc, argv, envp, auxv)`.
**Parámetros:** `stack` — valor de `rsp` en la entrada de `_start` (apunta a `argc`).
**Devuelve:** no retorna.
**Estado que toca:** sólo lectura de la pila.
**Precondiciones e invariantes:** la pila tiene el formato de `sot_stack_build` (argc, argv, 0, envp, 0, auxv, (0,0)).
**Usa:** `sotrt_start_main`, `main` (símbolo externo) · **La usan:** `_start` en [[rt-src-crt0.S]].

---
Dónde encaja esto: [[sotKernel y libsot]] · [[03 Nucleo/root|root]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
