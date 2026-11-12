---
tipo: referencia-codigo
area: nucleo-verificacion
fuente: sotkernel/core/test_arena.c
tags: [referencia, codigo, nucleo-verificacion]
estado: completo
---

# core/test_arena.c

**Propósito del archivo:** prueba hosted (L0) de `core/arena.c` y de `core/overflow.h`, compilada con ASan+UBSan (`just test-sotkernel-core`: `clang -std=c11 -Wall -Wextra -Werror -Wvla -fsanitize=address,undefined -fno-sanitize-recover=all ... test_arena.c arena.c`). Refleja las operaciones de la especificación ejecutable ([[spec-arena_spec.py]]) y fija el comportamiento que F0 ya determina; el fuzzer diferencial que compara paso a paso con el C es [[spec-difftest.py]]. No es parte del TCB. Corre como programa de usuario del host; imprime `sotkernel core: OK` o `sotkernel core: FAIL` y sale con 0/1.

## Estructuras y constantes
- `fails` (`static int`, `test_arena.c:28`): contador de aserciones que fallaron.
- `CHECK(c)` (macro, `test_arena.c:29`): ver su sección.
- Usa `arena_tab` (de `arena.c`, indexada por id), `struct arena`, `struct cap`, `EPOCH_MAX`, `A_FREE`, `A_LIVE`, `A_DYING`, `ck_add`, `ck_mul`, `ck_align_up`, `cap_valid`, `arena_init/retype/enter/kill/ack/reap/reuse`.

## Funciones

### `panic`
`void panic(const char *fmt, ...)`  ·  `test_arena.c:17`

**Qué hace:** implementa el `panic` que `KASSERT` espera: imprime el mensaje formateado en `stderr`, un salto de línea y llama a `abort()`. Así un `KASSERT` roto en `arena.c` mata el proceso (y ASan lo reporta) en vez de continuar.
**Parámetros:** `fmt` — formato `printf`; el resto, variádicos.
**Devuelve:** no retorna.
**Estado que toca:** `stderr`.
**La usan:** los `KASSERT` de `arena.c` (p. ej. `arena_kill` exige `A_LIVE`).

### `CHECK`
`#define CHECK(c)`  ·  `test_arena.c:29`

**Qué hace:** si `c` es falsa imprime `FAIL archivo:línea: <expresión>` por `stdout` e incrementa `fails`; no aborta (las pruebas siguen para listar todos los fallos).
**Usa:** `printf`, `fails` · **La usan:** todas las funciones `test_*`.

### `test_overflow`
`static void test_overflow(void)`  ·  `test_arena.c:32`

**Qué hace:** pruebas de la aritmética comprobada de `overflow.h` con `r = 0xdead` centinela. `ck_add(UINT64_MAX, 1, &r) == -1` y `r` sigue en `0xdead` (no se escribe `*r` si falla); `ck_mul(2^40, 2^40, &r) == -1`; `ck_align_up(UINT64_MAX-1, 4096, &r) == -1` (sumar `al-1` desborda); `ck_align_up(5, 3, &r) == -1` (3 no es potencia de dos); `ck_align_up(4097, 4096, &r) == 0` con `r == 8192`.
**Devuelve:** nada. **Estado que toca:** ninguno global.
**Qué defecto detectaría:** un `ck_*` que envolviera en vez de rechazar, escribiera `*r` en el error, o aceptara una alineación que no es potencia de dos.
**Usa:** `ck_add`, `ck_mul`, `ck_align_up`.

### `test_align_forms`
`static void test_align_forms(void)`  ·  `test_arena.c:44`

**Qué hace:** comprueba que la forma con la que se demostró `ck_align_up` (`t - t % al`, sin teoría de bit-vectors) es igual a la forma habitual `t & ~(al - 1)` para toda potencia de dos. Para cada `al = 2^sh`, `sh` en 0..63, hace 4000 iteraciones; en cada una avanza un xorshift64 (`x`, semilla `88172645463325252`) y toma `t` = `k` (k<8), `UINT64_MAX-(k-8)` (k<16) o `x`. Afirma `t - t % al == (t & ~(al-1))`. Si `t <= UINT64_MAX-(al-1)` espera `ck_align_up(t, al, &r) == 0` con `r == ((t+al-1) & ~(al-1))`, `r >= t` y `r - t < al`; si no, espera `-1`.
**Devuelve:** nada. **Estado que toca:** ninguno global (`x` local).
**Qué defecto detectaría:** que `ck_align_up` se desviara de la definición con máscara, o un redondeo que fallara en los bordes (`UINT64_MAX`, 0..7, `al = 1` ó `2^63`). Es la justificación de L0 para que el modelo L2 sea fiel.
**Usa:** `ck_align_up`.

### `test_retype`
`static void test_retype(void)`  ·  `test_arena.c:69`

**Qué hace:** arena en la pila de base `0x1000`, tamaño `0x4000` (fin `0x5000`). Afirma: `arena_init(...) == 0`; primer `arena_retype(&a, 0x1000, 0x1000, &off)` da `off == 0x1000`; el segundo da `off == 0x2000` (sin solape, **I2**); `arena_retype(&a, UINT64_MAX, 1, &off) == -1` (desbordamiento de tamaño, no envuelve); `arena_retype(&a, 0x3000, 1, &off) == -1` (se pasaría de `a_end`); **I1** `a_base <= a_mark <= a_end` tras los fallos; `arena_init(&a, UINT64_MAX-10, 100) == -1` (base+tamaño desborda).
**Devuelve:** nada. **Estado que toca:** solo la `struct arena` local.
**Qué defecto detectaría:** `retype` sin cota de `a_end`, sin avanzar la marca de agua (mutante "retype_overlap" de la spec), con aritmética que envuelve, o que dejara `a_mark` movido tras un fallo (I1).
**Usa:** `arena_init`, `arena_retype`.

### `test_kill_reap`
`static void test_kill_reap(void)`  ·  `test_arena.c:84`

**Qué hace:** ciclo de vida completo sobre `arena_tab[3]`. Inicializa base `0x10000`, tamaño `0x8000`; hace un retype; arma una capacidad `c` con `c_ref = (3<<48) | off` y `c_epoch = a_epoch` y comprueba `cap_valid(&c)`. Entra con las CPU 0 y 5 (`arena_enter`), mata la arena (`arena_kill`) y afirma: `!cap_valid` (**I5**: muerta apenas cambió la época); `arena_reap == -1` sin acks; con ack de la CPU 0 sigue `-1`; con el de la CPU 5 devuelve 0, estado `A_FREE` y `a_mark == a_base` (**I6**: reap exige todos los acks). Un retype sobre arena FREE da -1. `arena_reuse == 0` deja `A_LIVE` con `a_epoch == 2`; la capacidad vieja NO revive (`!cap_valid`); un retype nuevo da `off == 0x10000`.
**Devuelve:** nada. **Estado que toca:** `arena_tab[3]`.
**Qué defecto detectaría:** `arena_kill` que no sube la época, `arena_reap` que ignora acks (mutante `reap_ignores_acks`), `arena_reuse` que reinicia la época (resucitaría capacidades viejas), retype sobre arena no LIVE.
**Usa:** `arena_init`, `arena_retype`, `arena_enter`, `arena_kill`, `arena_ack`, `arena_reap`, `arena_reuse`, `cap_valid`.

### `test_epoch_saturation`
`static void test_epoch_saturation(void)`  ·  `test_arena.c:114`

**Qué hace:** caso de saturación de época sobre `arena_tab[4]` (base `0x40000`, tamaño `0x4000`). Tras un retype fuerza `a_epoch = EPOCH_MAX - 1`, arma la capacidad con esa época y llama `arena_kill`: la época pasa a `EPOCH_MAX` y la capacidad ya no es válida; `arena_reap == 0` (no hay CPUs congeladas: `a_cpus == a_acks == 0`); `arena_reuse == -1` y el estado sigue `A_FREE` (arena retirada, no revivida). Luego prepara a mano otra muerte: `a_state = A_DYING; a_cpus = a_acks = 0; a_epoch = EPOCH_MAX; a_state = A_LIVE` (el `A_DYING` intermedio es redundante: queda `A_LIVE`), llama `arena_kill` y afirma que `a_epoch` sigue en `EPOCH_MAX` (satura, no vuelve a 0).
**Devuelve:** nada. **Estado que toca:** `arena_tab[4]`.
**Qué defecto detectaría:** `a_epoch++` sin tope (envolvería a 0 y resucitaría capacidades), o `arena_reuse` que reviva una arena con época máxima.
**Usa:** `arena_init`, `arena_retype`, `arena_kill`, `arena_reap`, `arena_reuse`, `cap_valid`.

### `main`
`int main(void)`  ·  `test_arena.c:135`

**Qué hace:** ejecuta en orden `test_overflow`, `test_align_forms`, `test_epoch_saturation`, `test_retype`, `test_kill_reap`; imprime `sotkernel core: FAIL` si `fails != 0` y `sotkernel core: OK` si no.
**Devuelve:** `fails != 0` (0 = éxito, 1 = hubo fallos). Un `KASSERT` roto aborta antes con `abort()`.
**Notas:** el orden importa solo porque `test_epoch_saturation` y `test_kill_reap` usan slots distintos de `arena_tab` (4 y 3); no comparten estado.

---
Dónde encaja esto: [[Gates]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
