# Estilo de código · CUPID en sotOs

El código de sotOs se escribe para ser leído por alguien que está aprendiendo
el sistema: un tesista que toma un PD, un revisor de la comunidad de seL4, vos
dentro de seis meses. La guía es CUPID (Dan North): cinco propiedades que se
pueden mirar en un archivo y decir si están o no.

## Las cinco propiedades, en este repositorio

### C · Componible

- **Un PD, una responsabilidad, un directorio.** Lo que un PD necesita de otro
  lo recibe por un contrato de `core/ipc_contracts/`, nunca incluyendo código
  ajeno.
- **Las bibliotecas no tienen estado global.** `vt_t`, `wlc_t`, `sot_ring_t`,
  `mc_capsule_ctx_t`: el estado vive en una estructura que pasa el llamador.
  Así una biblioteca sirve en dos PDs, en una prueba de host y dos veces en el
  mismo PD.
- **Dependencias mínimas y visibles.** Cada archivo incluye solo lo que usa. Si
  un módulo de lógica pura necesita Microkit, está mal partido.

### U · Filosofía Unix

- **Cada función hace una cosa y su nombre la dice.** `frame()` delimita,
  `on_request()` decide, `tap_put()` muestrea. Si para nombrar una función hace
  falta "y", son dos.
- **Los datos cruzan los límites en formatos simples y documentados**: bytes,
  registros con longitud, texto por líneas.

### P · Predecible

- **Hace lo que parece.** Sin efectos escondidos en macros ni en getters.
- **Los errores son valores.** Las funciones devuelven un código o un booleano;
  el caso de error se trata al lado de la llamada.
- **Sin asignación dinámica ni recursión** en los PDs. Todo límite es una
  constante con nombre (`ADU_MAX`, `PEND_MAX`, `SOT_STREAM_MAX_CONNS`).
- **Toda entrada de otro PD se valida antes de usarse**, y la validación está
  junta, al principio, no repartida.
- **Observable.** Cada PD con canal de control responde `status` con sus
  contadores; lo que se descarta se cuenta.

### I · Idiomático

- C11 freestanding. Rust 2021 `no_std` donde ya venía de MercuriOS.
- Nombres en inglés para identificadores; comentarios y documentación en
  castellano, como en los dos proyectos de origen.
- Las convenciones de Microkit se respetan tal cual: `init()`, `notified()`,
  `fault()`, símbolos `setvar` como variables globales con el nombre del SDF.

### D · Basado en el dominio

- **Los nombres son los del problema**: `capsule`, `slot`, `profile`,
  `attenuation`, `tap`, `twin`. No `data2`, `tmp_buf`, `handle_msg`.
- **La estructura de directorios es la arquitectura**: quien lee `ls` ve el
  diagrama de PDs.

## Reglas de formato

Son pocas y mecánicas.

1. **Encabezado de archivo.** Qué es, por qué existe, qué garantiza y qué no.
   Si el archivo viene de sotOs o de MercuriOS, de dónde y qué cambió.
2. **Una sentencia por línea.** Nada de `a = 1; b = 2;` ni de cuerpos de `if`
   en la misma línea que la condición, salvo guardas de salida temprana de una
   sola palabra (`if (!p) return;`).
3. **Llaves siempre** en `if`/`else`/`for`/`while` cuyo cuerpo no sea una
   guarda de salida temprana.
4. **Funciones cortas.** Si no entra en una pantalla (unas 50 líneas), se parte
   por pasos con nombre. El `switch` de un despachador puede ser largo; cada
   `case` llama a una función.
5. **Orden dentro de un archivo, de arriba hacia abajo como se lee**:
   encabezado, includes, constantes, tipos, estado, funciones de ayuda, lógica
   del dominio, y al final los puntos de entrada de Microkit.
6. **Secciones con un separador y un título** cuando el archivo tiene más de
   un tema:
   ```c
   /* ------------------------------------------------------------------ */
   /* Delimitación de mensajes                                           */
   /* ------------------------------------------------------------------ */
   ```
7. **Los comentarios explican el porqué y el límite**, no repiten el código.
   Un comentario que dice qué garantiza una función y qué no vale más que diez
   que narran sus líneas.
8. **Lo pendiente se marca** `TODO(clementina):` con una frase que diga qué
   falta, y se lista en `docs/MIGRATION_REPORT.md`.
9. Sangría de 4 espacios, 110 columnas, llave de apertura en la misma línea
   salvo en definiciones de función.

`.editorconfig` y `.clang-format` en la raíz fijan lo mecánico.

## Excepciones

- **Código de terceros** (`third_party/`): no se toca.
- **Código migrado sin cambios** (por ejemplo `mercury/langsec/`, que viene de
  MercuriOS, y `userland/sotsh/history.c`): conserva su estilo de origen. Se
  prefiere poder hacer `diff` contra el original antes que uniformar.
- **Código generado** (`build/gen/`): no se edita.
