# `MAP_SHARED` escribible entre procesos · diseño

Estado al 2026-12-19. Corresponde al marcador `TODO(mmap-shared):` de
`src/lucas/handlers_mem.c`.

## Qué hace LucAs hoy

`lucas_sys_mmap` con un archivo y `MAP_SHARED`:

| Caso | Resultado |
| --- | --- |
| Solo lectura | Páginas sembradas con el contenido del archivo. El mapeo se anota por inodo (`g_file_maps`, 32 entradas) para que una escritura al archivo pueda volver a sembrar la vista. |
| Escribible, un solo proceso tiene ese inodo mapeado así | Funciona de verdad: un frame por página al mapear (hasta 8 MiB), y el contenido vuelve al archivo en `msync`, `munmap` y al salir. No se escribe más allá del fin del archivo. |
| Escribible, **otro proceso ya lo tiene mapeado** | `-ENOSYS`, a propósito. Entregar una copia privada a quien pidió compartir es peor que un error: el error se maneja y la mentira no. |
| Cadena de wine | Copia por proceso sembrada a cero, porque `__wine_user_shared_data` solo necesita que el mapeo exista. |

Lo que falta es el tercer caso: dos procesos que mapean el mismo archivo escribible y cada uno
ve lo que escribe el otro. Lo usan bases de datos (SQLite en modo WAL con su `-shm`, LMDB),
`apt` y `dpkg` en algunas rutas, y cualquier IPC por archivo mapeado. Hoy esos programas
reciben `-ENOSYS` y, si no lo manejan, fallan de una forma que un Linux real no muestra.

## Por qué no alcanza con mapear los frames del primero en el segundo

Es la idea obvia y tiene un problema de propiedad: los frames de un mapeo se crean en la
arena de la sotBox que mapea. Cuando esa caja termina, orch mata su arena y con ella mueren
los frames; la copia de la capacidad que tuviera el segundo proceso queda inválida en su
siguiente uso (es justo lo que garantizan las épocas). El segundo proceso perdería la memoria
compartida porque el primero salió, y en Linux la conserva.

Los frames compartidos tienen que pertenecer a algo que viva más que cualquiera de los
procesos que los mapean.

## Diseño

Una **caché de páginas por inodo**, propiedad de orch.

- **Clave**: (inodo de sotFS, número de página). **Valor**: un frame de una arena de orch,
  cuántos mapeos lo usan, y si está sucio.
- **Mapear** (`MAP_SHARED`, lectura o escritura): por cada página se busca en la caché; si no
  está, se crea el frame y se siembra desde el archivo. Se instala en el espacio del proceso
  una copia de la capacidad del frame, con los derechos del mapeo. El registro `g_file_maps`
  pasa a apuntar a entradas de la caché en vez de a frames propios.
- **Escribir por `write(2)`** al mismo archivo: si la página está en la caché, la escritura va
  también a ese frame. Es lo que hace que un mapeo vea un `write` de otro proceso, y reemplaza
  al mecanismo actual de volver a sembrar las vistas.
- **Leer por `read(2)`**: si la página está en la caché y sucia, se lee de ahí.
- **Volver al archivo**: en `msync`, cuando el último mapeo de una página se va, y al cerrar
  el sistema de forma ordenada. Sin detección de páginas sucias por hardware, una página
  mapeada escribible se trata como sucia.
- **Soltar**: cuando el contador de una página llega a cero y ya se escribió, el frame se
  libera.
- **Truncar**: las páginas más allá del nuevo fin se desprenden de todos los espacios que las
  mapean (el camino de `SIGBUS` que ya existe) y se sueltan.
- **`fork`**: el hijo recibe copias de las capacidades y el contador sube. No se copia la
  página: es la semántica de `MAP_SHARED`.
- **`MAP_PRIVATE`** no cambia: sigue con su copia.

### Tiers

Una página de la caché es estado real compartido, y un proceso de tier 2 no puede tocar
estado real. La regla: **la caché se comparte solo entre procesos de la misma sesión y el
mismo tier.** La clave lleva la sesión cuando el mapeo viene de tier 2, y las escrituras de
esa sesión van a su capa (`cow_overlay` o los inodos de sesión de sotFS), no al archivo base.
Dos intrusos en sesiones distintas no comparten memoria aunque mapeen la misma ruta; los
procesos de una misma sesión sí, que es lo que esperan ver.

### Límites que hay que fijar con números

- Tamaño de la caché, en frames. Tiene que salir del presupuesto de memoria de orch, y
  cargarse a la sesión que mapea (hoy una sesión tiene un tope de 32 MiB en sotFS).
- Qué pasa cuando se llena: `-ENOMEM` al mapear. No se desalojan páginas mapeadas.
- El tope de 8 MiB por mapeo y las 32 entradas de `g_file_maps` se revisan con la caché.

## Pasos

Cada uno deja el sistema funcionando.

### M1 · La caché como módulo puro, con prueba de host

Tabla (inodo, página) → entrada con contador y bit de sucio; buscar, tomar, soltar, listar las
sucias de un inodo, truncar. Sin frames ni kernel: la entrada lleva un identificador opaco.
Prueba de host bajo ASan/UBSan con mutantes (soltar sin decrementar, truncar sin desprender).

- Hecho cuando: `just test-page-cache-unit` en la lista de `test`, con dos mutantes
  detectados. Nada de `handlers_mem.c` cambia.
- **Hecho** el 2026-12-24: `include/lucas/page_cache.h` y `src/test/page_cache_unit/`.

### M2 · El caso de un solo proceso pasa por la caché

El mapeo escribible que hoy funciona usa frames de la caché. No se añade ningún caso nuevo.

- Hecho cuando: los casos de `MMapFileTest` del oráculo de gVisor que hoy pasan siguen
  pasando (`just gate-gvisor-oracle MMap`), y `just test` pasa.
- Riesgo: es el paso que mueve la propiedad de los frames. Si algo se rompe, se rompe aquí.

### M3 · `write(2)` y `read(2)` pasan por la caché

- Hecho cuando: una prueba de invitado hace `mmap` compartido, `write` al mismo archivo por
  otro descriptor, y lee el cambio por el mapeo; y al revés.

### M4 · Segundo proceso

Se quita el `-ENOSYS`. Dos procesos de la misma sesión comparten.

- Hecho cuando: una prueba de invitado con `fork` y otra con dos procesos independientes ven
  cada uno las escrituras del otro; el primero sale y el segundo conserva la memoria y su
  contenido; después de que salen los dos, el archivo tiene los datos. Y la prueba de
  contención: dos sesiones de tier 2 mapean la misma ruta y **no** se ven.

### M5 · Presupuesto

- Hecho cuando: llenar la caché desde una sesión da `-ENOMEM` en esa sesión y no afecta a
  otra; al desconectar la sesión, sus páginas se liberan (medido con el contador de frames).

## Lo que no entra

- Detección de páginas sucias por bit de hardware, y escritura diferida en segundo plano.
- `MAP_SHARED` sobre objetos de `/dev/shm`: desde el 2026-12-29 son archivos de sotFS y tienen lo que tenga
  cualquier archivo (antes, una página por objeto).
- Memoria compartida entre una caja Linux y una caja NT.
