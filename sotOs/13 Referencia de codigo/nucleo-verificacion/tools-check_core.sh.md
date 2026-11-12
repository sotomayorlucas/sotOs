---
tipo: referencia-codigo
area: nucleo-verificacion
fuente: sotkernel/tools/check_core.sh
tags: [referencia, codigo, nucleo-verificacion, herramientas]
estado: completo
---

# tools/check_core.sh

**Propósito del archivo:** comprueba el núcleo (`core/arena.c` y `core/kern.c`) contra las reglas de Ring 0 que un compilador puede ver. Lo llama `just test-sotkernel-core` después de [[test_arena.c]].

**Argumentos:** ninguno (se ubica en `core/`).
**Qué comprueba (cada resultado `OK`/`FAIL`, sale 1 si falla alguno):**
1. Compilación freestanding `clang -std=c11 -ffreestanding -O2 -Wall -Wextra -Werror -Wvla -Wframe-larger-than=2048` de `arena.c` y `kern.c`.
2. Símbolos indefinidos (`nm -u`): los únicos permitidos son `memset|memmove|memcpy|panic|kst|arena_tab|arena_*|ck_*`: sin libc ni asignador.
3. Sin recursión directa: un script Python embebido recorre los `*.c` de `core/` (salvo `test_*`), localiza definiciones con la forma `nombre(...)\n{` en columna 0 y falla si el nombre aparece como llamada dentro de su propio cuerpo (contando llaves).
**Qué defecto detecta:** un `malloc` o dependencia de libc, un VLA, un marco de pila excesivo o recursión directa en el núcleo.
**Notas:** la comprobación de recursión también recorre `cbmc_*.c`; solo detecta recursión directa, no mutua; las llamadas en comentarios o cadenas dentro del cuerpo contarían (no verificado si ocurre).
**Funciones:** ninguna (el Python embebido no define funciones).

---
Dónde encaja esto: [[Gates]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
