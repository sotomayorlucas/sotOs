---
tipo: referencia-codigo
area: nucleo-generico
fuente: sotkernel/core/arena.h
tags: [referencia, codigo, nucleo-generico]
estado: completo
---

# core/arena.h

**Propósito del archivo:** declara las arenas «untyped» con época (F2; invariantes I1, I2, I5, I6): una región contigua con marca de agua de la que se cortan objetos por retype; nada se libera de a uno, la arena muere entera. `arena_kill` sólo sube la época y publica, nunca espera (I6); `arena_reap` completa cuando todas las CPUs que pueden tener estado viejo dieron ack. Especificación ejecutable: `spec/arena_spec.py`. Implementación en [[arena.c]]; pruebas formales en [[arena_proofs.c]]; usada por [[kern.c]].

## Estructuras y constantes
- `enum arena_state`: `A_LIVE=0` (se puede retipar), `A_DYING=1` (matada, esperando acks), `A_FREE=2` (reapeada, reutilizable).
- `struct arena` (56 bytes, `_Static_assert`; `a_epoch` en offset 40): `a_base`/`a_mark`/`a_end` (I1: `a_base <= a_mark <= a_end`; `a_mark` es el próximo byte libre), `a_cpus` (máscara de CPUs congelada al matar; se va acumulando mientras vive), `a_acks` (máscara de CPUs que dieron ack), `a_epoch` (I5: una cap vale sii su época coincide; 64 bits para no dar la vuelta), `a_state`, `a_pad[7]`.
- `EPOCH_MAX` (`UINT64_MAX`): una arena que llega a esa época queda «retirada»: se puede matar pero no reutilizar, porque una vida nueva en la misma época revalidaría las caps de la anterior.
- `struct cap` (24 bytes): `c_ref` (arena:16 | offset:48; nunca un puntero, I3), `c_epoch`, `c_type`, `c_rights`, `c_flags`, `c_pad`.
- `ARENA_MAX` (64 por omisión), `CAP_SPAN` (2^48): divisor para separar arena y offset en `c_ref`.
- Predicados ACSL `arena_inv` (I1 y estado ≤ `A_FREE`) y `cap_ok` (I5: la arena existe, está viva y la época coincide).
- `extern struct arena arena_tab[ARENA_MAX]`: tabla global (definida en `arena.c`). Las funciones devuelven 0 o un valor negativo; ninguna asigna memoria.

## Funciones

### `CAP_ARENA`
`#define CAP_ARENA(c) ((unsigned)((c)->c_ref / CAP_SPAN))`  ·  `arena.h:53`

**Qué hace:** id de arena de una `struct cap` (`c_ref` dividido por 2^48; el compilador lo vuelve un shift).
**Parámetros:** `c` — puntero a `struct cap`. **Devuelve:** `unsigned`; puede ser ≥ `ARENA_MAX` (lo valida el llamador). **Estado que toca:** ninguno.
**La usan:** `cap_valid` en [[arena.c]]. **Notas:** división en vez de shift para que el prover razone sin teoría de bit-vectors.

### `CAP_OFF`
`#define CAP_OFF(c) ((c)->c_ref % CAP_SPAN)`  ·  `arena.h:54`

**Qué hace:** offset de 48 bits de la cap (`c_ref` módulo 2^48).
**Parámetros:** `c` — puntero a `struct cap`. **Devuelve:** `uint64_t`. **Estado que toca:** ninguno.
**La usan:** nadie (verificado con grep en todo `sotkernel/`: sólo aparece su definición).

### Declaraciones (sin cuerpo en este archivo)
`arena_init`, `arena_retype`, `arena_kill`, `arena_ack`, `arena_enter`, `arena_reap` (0 = liberada, -1 = faltan acks), `arena_reuse` (FREE→LIVE conservando la época; -1 si retirada) y `cap_valid` (I5) se documentan en [[arena.c]].

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Modelo de capacidades]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
