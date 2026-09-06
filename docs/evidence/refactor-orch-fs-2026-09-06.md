# Consolidación y archivos del operador en orch

Fecha: 2026-09-06. Primer tramo de R7, autorizado por el propietario después
de la consolidación. R6 mantiene pendiente su aceptación integral por serial;
esta extracción usa una referencia independiente y no cierra R0 ni todo R7.

## Consolidación

Los cambios acumulados desde `89d950f` quedaron en nueve commits ordinarios,
reconstruidos con los snapshots de fuente de cada tramo. No se modificaron los
bytes del árbol de trabajo para obtener esas divisiones. Se verificaron todos
los hashes de los snapshots y la igualdad entre el árbol final capturado y
HEAD. El índice y el árbol de trabajo quedaron limpios antes del trabajo nuevo.

| Commit | Tramo |
| --- | --- |
| `415d307431` | Supervisión y cancelación del combo |
| `4e824b9104` | Consola y sesión de sotnano |
| `6636506fa0` | Ejecución de líneas y servicios |
| `960366cb8d` | Archivos y directorio actual |
| `1a04382e43` | Dominios de comandos y spawn |
| `a1c9438dcc` | Catálogo común para despacho, ayuda y Tab |
| `e5d6c0b938` | Parser, glob y readline |
| `0c55a8cc46` | Buffer, edición y terminal de sotnano |
| `01402d5bb8` | Pruebas host y retiro de temporales |

El registro de árboles, respaldo del índice y script quedan en
`evidence/consolidate-orch-20260906T191626Z/`. Esa división conserva las
validaciones históricas de cada lote; no implica que se hayan vuelto a ejecutar
todas sobre cada commit intermedio.

Una reconstrucción completa descubrió una omisión del lote de sotnano: el
fixture guest todavía enlazaba sólo `sotnano.c`. El commit separado `f8fac3f`
añade los módulos de buffer y terminal. Build completo y `[sotnano-unit] ALL PASS`
en QEMU verifican la reparación; la [adenda del editor](refactor-editor-2026-09-06.md)
conserva el fallo y su alcance.

## Cambio C

`src/orch/main.c` pasa de **6.406 a 6.166 líneas**. Las siete operaciones
`LS`, `CAT`, `INSTALL`, `WRITE_AT`, `READ_AT`, `MKDIR` y `RM` quedan en
`operator_fs.c`, de 304 líneas, con helpers privados de rutas, decodificación
y respuesta. Se eliminan siete copias de la decodificación y se comparten
los envíos de estructuras y códigos de estado. El marshalling copia cada
palabra mediante `memcpy`, sin tratar una estructura como un array de otro tipo.

El despacho se llama en el mismo tramo de la ventana de consola nativa;
recepción, badge, grants, capacidades y bucles siguen bajo su dueño anterior.
El handler responde una vez a operaciones reconocidas y deja intactas las
ajenas. Los tres backends y orch comparten ahora el tipo de entrada de
directorio y las declaraciones de accesores en `include/lucas/operator_fs.h`.
Los cuerpos de los backends permanecen iguales; sus dos alias locales de
dirent remiten al tipo compartido.

Se documentan préstamos de buffers, formato de respuestas, rutas, errores y
orden de trazas en [el mapa de orch](../../src/orch/README.md). Los cinco
archivos nuevos de C y headers adoptan el estilo fijado; el alcance total del
formateador pasa de 60 a **65 archivos**. El resto de `main.c` conserva el
trabajo de separación y comentarios pendiente.

## Validación

- **295 referencias exactas**, capturadas de los helpers y ramas anteriores a
  la extracción. El test compila el módulo nuevo con headers IPC productivos,
  `-O2`, warnings como errores, ASan y UBSan. Compara todos los bytes del reply,
  incluido padding, argumentos de backends y orden de trazas. Cubre rutas,
  mensajes cortos, límites, errores, raíz sin duplicados y operaciones ajenas.
- **51/51 suites host**, incluida `just test-orch-unit` con ocho grupos de
  pruebas. Los dos tests adicionales con deuda anterior siguen fuera de esa
  selección; este resultado no los declara reparados.
- **Imagen completa reconstruida**, mediante
  `ninja -C build sotOs-shell rootserver_image`. El log incluye compilación de
  `operator_fs.c`, enlace de orch y regeneración del CPIO/rootserver. El símbolo
  del nuevo dispatcher está en el ELF retenido.
- **52 intercambios QEMU por imagen**, con iguales comandos, patrones y
  observaciones antes/después. Cada ensayo usa el mismo kernel y sotShell y
  una copia privada del disco, con el rootserver correspondiente. Incluye
  backends estático/sysroot/sotFS, errores, instalación, borrado de archivo,
  edición, guardado de 660 bytes y continuación de lectura desde offset 512.
  Ambos arranques imprimen `[sotnano-unit] ALL PASS`.
- **Combo nuevo INCONCLUSIVE**: prompt y watch presentes; cliente SSH rc=0,
  verificador operador rc=2, verificador de faults rc=0. Faltan una cadena
  cruda de credenciales/sesión/ruta y apertura/cierre COM1 intactos para LIVE.
  Se conserva el resultado sin trasladar los PASS de binarios anteriores.
- **Formato 65/65** sin diferencias; inventario sin problemas de rutas ni
  clasificación. El disco original conserva su hash después de los ensayos.

Los primeros intentos de control quedan retenidos. Uno esperaba indebidamente
que `rm` eliminara directorios; el backend anterior ya responde rc=-2. Otro
exigía un payload de 660 bytes contiguo en el serial, pero la imagen anterior
ya intercala registros entre páginas y no entrega esa secuencia intacta. La
comprobación final de archivo largo acredita el guardado, offset/count de
continuación y reapertura con 61 líneas; **no acredita un transcript serial
completo byte por byte**. La igualdad binaria de respuestas se verifica en
la frontera host, cuyo alcance es diferente.

También se conservan las peculiaridades anteriores de `MKDIR`/`RM` con
`/tmpfile`, el routing de `READ_AT` sin fallback estático y la longitud
reenviada por `WRITE_AT`. El corpus observa longitudes superiores a 256 sin
leer fuera del buffer del stub; no afirma que sean seguras en el backend real.
Esas correcciones funcionales requieren su propio cambio de contrato.

## Evidencia y procedencia

Bundle local: `evidence/refactor-orch-fs-20260906T192600Z/`. Contiene fuente
anterior, manifiesto, extracción exacta de las ramas, 295 salidas host, scripts,
ELFs, imágenes rootserver, builds, controles fallidos y aprobados, combo crudo
y comparación. `comparison.json` verifica hashes y rangos crudos de cada
observación; `final-checks.json` registra las comprobaciones finales del lote.

| Artefacto | SHA-256 |
| --- | --- |
| Fuente anterior ZIP | `052f1b830bbda652679bfebe1b4ad456ff9ae9d2ccadcc462485d49cf4f71646` |
| Orch anterior | `70fd7aa17d48ff672ccd50e7dbef62a9d7730a06b7aae17c37ca5aa649e843d2` |
| Orch nuevo | `08d69c82d42fc6916d751ad12b5d1b8b0ef2a33db61e0424b133485aafd56790` |
| Rootserver anterior, fixture reparado | `4a302a213140d777e6b6ef0d093443fcb912b27c9446a4bdd48a218180d74188` |
| Rootserver nuevo | `b720c9a1b2a59458180f1afa1af4aca26a88da434a759a010ff6e24e6ee82d67` |
| SotShell común | `d05bd18be429de3f717ecd35a1339e7aa4646c974deffb4ffea302108270582a` |
| Serial control final anterior | `54d0fe7a1003d07dfc3c6d7549de851798b6e7201fef0d3f9bf2d694cd3e33ee` |
| Serial control nuevo | `3983383743fec32a1a38125da0ec398f02b7f13c2af749cc02cb293cb0688a11` |
| Serial combo nuevo | `39de4dc86cb79e568160de4e083d8976ce1eef3620bfa15d7567693b2e0b9206` |
| Disco original, antes/después | `9a764dd478549e89ed7a1004e4360489c7f0f73650d12d2eadfdcf52e1cfd6a5` |

Los scripts y artefactos grandes se conservan bajo la política de evidencia
local. Las referencias host permanentes y los tests se versionan. No se
repite la comprobación física de legibilidad ni se afirma una campaña FULL.

Siguiente frontera de R7: selección y carga de ELF, con propiedad y préstamos
del buffer explícitos, antes de abordar sesiones SSH y bombas de eventos.
