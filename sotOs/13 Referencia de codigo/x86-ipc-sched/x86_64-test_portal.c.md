---
tipo: referencia-codigo
area: x86-ipc-sched
fuente: sotkernel/core/arch/x86_64/test_portal.c
tags: [referencia, codigo, x86-ipc-sched]
estado: completo
---

# core/arch/x86_64/test_portal.c

**Propósito del archivo:** pruebas de arranque del camino rápido F5 (código de prueba, no cuenta en el TCB). Funcional: un invitado llega a su despachador, recibe un resultado, conserva TODOS sus registros y el despachador no ve ninguno. Hostil: toda forma de romper el aislamiento o el marco debe terminar el programa y dejar al kernel en pie. Luego los números: p50/p99 de la syscall nula y del viaje redondo por portal. Los programas están en `user_prog.S`. Usa `user_run_cfg` (`syscall.c`), que arma el espacio del invitado y el del despachador, ejecuta y devuelve el código de salida. Ver [[x86_64-portal.c]].

## Estructuras y constantes

- Macro `X(n)`: declara `extern const uint8_t n##_start[], n##_end[]`. Programas de invitado: `prog_portal`, `prog_call`, `prog_readdisp`, `prog_mretdirect`, `prog_regfuzz`, `prog_badrsp`, y de medición `prog_b_empty`, `prog_b_null`, `prog_b_portal`. Despachadores: `disp_ok` (devuelve resultado), `disp_trivial` (vuelve de inmediato: mide la migración), `disp_peek` (lee memoria del kernel: falta), `disp_cli` (instrucción privilegiada: falta), `disp_forge` (retorna con nonce falso: falta), `disp_reenter` (hace sus propias syscalls dentro del despachador).
- `RUN(g, d)` y `RUN_NODISP(g)`: macros que expanden a `run(g##_start, g##_end, d##_start, d##_end)` (con `0, 0` en `RUN_NODISP`: sin despachador, el proceso no tiene portal).
- `SAMPLES` = 4096: muestras por medición; `bench_pages_kva`: dirección de kernel de las páginas de muestras (8 bytes cada una, `SAMPLES * 8 / 4096` páginas).
- `USER_FAULT(vec)` (de `syscall.h`) = `0xFFFF0000 | vec`: código con que `user_run_cfg` informa que el programa tomó una excepción.

## Funciones

### `X`
`#define X(n) extern const uint8_t n##_start[], n##_end[]`  ·  `test_portal.c:17`

**Qué hace:** macro de declaración: para un programa `n` declara los dos símbolos de ensamblador que delimitan su código. No genera código.
**Parámetros:** `n` prefijo del programa. **Estado que toca:** ninguno.
**La usa:** el bloque de `X(...)` de la cabecera del archivo.

### `RUN`
`#define RUN(g, d) run(g##_start, g##_end, d##_start, d##_end)`  ·  `test_portal.c:23`

**Qué hace:** ejecuta el invitado `g` con el despachador `d` mediante `run`.
**Parámetros:** `g` nombre de programa invitado · `d` nombre del despachador.
**Devuelve:** el código de salida del programa (`uint64_t`).
**La usa:** `portal_selftest`.

### `RUN_NODISP`
`#define RUN_NODISP(g) run(g##_start, g##_end, 0, 0)`  ·  `test_portal.c:24`

**Qué hace:** ejecuta `g` sin despachador (`disp_start == NULL`: no hay portal, el proceso sólo habla con el kernel).
**La usa:** `portal_selftest` (caso `prog_mretdirect` sin despachador).

### `run`
`static uint64_t run(const uint8_t *gs, const uint8_t *ge, const uint8_t *ds, const uint8_t *de)`  ·  `test_portal.c:27`

**Qué hace:** arma `struct run_cfg { code_start=gs, code_end=ge, code_va=USER_BASE, disp_start=ds, disp_end=de }` y llama `user_run_cfg`. Luego `KASSERT(cur_thread.depth == 0 && cur_thread.portal == NULL)`: la pila de migración no deja marcos colgados ni el portal ligado tras el programa.
**Parámetros:** `gs/ge` código del invitado · `ds/de` código del despachador (o 0/0).
**Devuelve:** el valor de salida del programa (o `USER_FAULT(vec)`).
**Estado que toca:** lee `cur_thread`; `user_run_cfg` ejecuta el programa y modifica `cur_thread`.
**Usa:** `user_run_cfg` · **La usan:** `RUN`, `RUN_NODISP`.

### `shell_sort`
`static void shell_sort(uint64_t *a, unsigned n)`  ·  `test_portal.c:40`

**Qué hace:** ordena `a[0..n-1]` ascendente con shell sort (gap = n/2, luego /2).
**Parámetros:** `a` arreglo de muestras · `n` cantidad.
**Devuelve:** nada.
**Estado que toca:** `*a`.
**La usa:** `bench`.

### `bench`
`static void bench(const char *what, const uint8_t *gs, const uint8_t *ge, const uint8_t *ds, const uint8_t *de, uint64_t *out)`  ·  `test_portal.c:54`

**Qué hace:** ejecuta un programa de medición con `run_cfg` con `bench_pages = SAMPLES * 8 / 4096` y `bench = &bench_pages_kva` (`user_run_cfg` reserva las páginas y devuelve su dirección); `KASSERT(rc == 0)`; ordena las 4096 muestras (ciclos de TSC por iteración); `out[0]` = mediana, `out[1]` = p99 (`s[4096*99/100]`), `out[2]` = mínimo; imprime `bench: <what>: min= p50= p99= cycles`.
**Parámetros:** `what` rótulo · `gs/ge` programa · `ds/de` despachador (0 si no hay) · `out` 3 valores.
**Devuelve:** nada.
**Estado que toca:** `bench_pages_kva`, consola, `out`.
**Usa:** `user_run_cfg`, `shell_sort`, `kprintf` · **La usa:** `portal_selftest`.

### `portal_selftest`
`void portal_selftest(void)`  ·  `test_portal.c:70`

**Qué hace:** corre la batería y las mediciones. Escenarios y lo que esperan (todos `KASSERT`):
- `RUN(prog_portal, disp_ok)` -> 1234: el resultado vuelve, todos los registros sobreviven y el despachador no vio ninguno (detecta migrar sin sanear o `MRET` que no restaura).
- `RUN(prog_readdisp, disp_ok)` -> `USER_FAULT(14)`: el invitado no ve la memoria del despachador (aislamiento: PML4 slot 2 sólo del despachador).
- `RUN(prog_call, disp_peek)` -> `USER_FAULT(14)`: el despachador no ve el kernel.
- `RUN(prog_call, disp_cli)` -> `USER_FAULT(13)`: una falta del despachador durante un portal termina el programa.
- `RUN(prog_call, disp_forge)` -> `USER_FAULT(13)`: un marco de retorno falsificado (nonce incorrecto) se rechaza (`portal_mret` -> `user_fault` con vec 0x80 -> 13).
- `RUN(prog_mretdirect, disp_ok)` y `RUN_NODISP(prog_mretdirect)` -> `0xFFFF`: `SYS_MRET` sin migración da `-EPERM` (el programa devuelve el código bajo 16 bits).
- `RUN(prog_call, disp_reenter)` -> 777: las syscalls del propio despachador no migran otra vez (porque `syscall_dispatch` exige que CR3 sea el del invitado).
- Para `mitigate_level` 0..3: `RUN(prog_regfuzz, disp_ok)` -> 0: 2000 llamadas x 10 registros conservados en cada nivel de mitigación. Luego `mitigate_level = 1`.
- `RUN(prog_badrsp, disp_ok)` -> `USER_FAULT(14)`: un rsp hostil es falta del propio invitado, no del kernel.
Imprime "portal: registers preserved, isolation both ways, faults/forged frames/mret misuse contained". Mediciones: imprime si PCID está activo (`pcid_enabled`); mide `prog_b_empty` (sobrecosto del cronómetro lfence;rdtsc..rdtscp, `e`), `prog_b_null` (syscall nula, `n`) y `prog_b_portal` con `disp_trivial` (`p`); imprime los p50/p99 netos (restando `e[0]`, saturando en 0). Luego, para cada nivel 0..3, mide el viaje por portal e imprime "MITIGATION LEVEL n (none / RSB stuffing / RSB + IBPB / RSB + IBPB + VERW)". Deja `mitigate_level = 1`.
**Defectos que detectaría:** fuga de registros hacia el despachador, falta de restauración, aislamiento de direcciones roto, `MRET` aceptado desde fuera de una migración o con nonce falso, migración recursiva, un `rsp` de usuario hostil que haga fallar al kernel.
**Estado que toca:** `mitigate_level`, `cur_thread` (indirecto), consola.
**Precondiciones e invariantes:** corre una vez en el arranque tras `mitigate_init`; sin planificador activo.
**Usa:** `run`, `bench`, `RUN`, `RUN_NODISP`, `kprintf` · **La usa:** `main.c:197`.
**Notas:** los resultados numéricos son medición, no aserción (excepto `rc == 0` en `bench`). No hay ramas `MUT_*` en este archivo.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[03 Nucleo/orch|orch]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
