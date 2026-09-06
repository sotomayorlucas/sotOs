# Selección y almacenamiento de imágenes de programas

Fecha: 2026-09-06. Segundo tramo de R7, sobre `b6ae306`, después de
[archivos del operador](refactor-orch-fs-2026-09-06.md). Se conserva abierto
el combo integral; este lote verifica su frontera de carga por separado.

## Cambio

`src/orch/program_image.c` reúne selección de fuente, buffer pequeño y copia
para `bininstall`, con una interfaz privada documentada. `main.c` pasa de
**6.166 a 6.055 líneas**. El módulo nuevo tiene 141 líneas. La adquisición del
staging, validación ELF, creación de procesos y copia de segmentos permanecen
en sus dueños actuales. Los consumidores de main usan la nueva interfaz; el
despacho IPC de instalación conserva su decodificación y su respuesta.

Se mantiene la política anterior, incluidas sus diferencias:

- Una ruta absoluta se lee desde el grafo sotFS hasta 2 MiB, sin fallback.
- Un nombre busca primero `rwbinstore`. Su ausencia, lectura incompleta o falta
  de buffer permite probar `binstore`.
- Si `binstore` tiene una entrada positiva, una lectura incompleta o falta de
  buffer termina en error. CPIO sólo se consulta cuando no hay esa entrada.
- `bininstall` copia desde sotFS o `binstore`, sin buscar en `rwbinstore`/CPIO,
  y conserva la aceptación de lecturas cortas positivas.
- Una carga fallida no cambia los tres outputs; no implica que haya preservado
  los bytes de un préstamo anterior. La validación de ELF sigue a la carga.

El buffer privado de 2 MiB pertenece al módulo. El staging de 28 MiB pertenece
a `spawn.c` y también lo usan `execve.c` y el intérprete dinámico de
`lucas_l1.c`. El header describe préstamos y sobrescritura, sin atribuir una
reserva exclusiva a `orch_spawn_stage()`. CPIO proporciona memoria inmutable
durante la vida del proceso. Los tests hacen visible la diferencia entre
préstamo privado reutilizable, staging compartido y archivo CPIO.

Se actualiza la apertura de `main.c`, que todavía anunciaba hitos T2/T3/T6
futuros. La lista de fuentes de CMake queda en una línea por archivo. Los
cinco archivos C/headers adoptados llevan el formato del proyecto; el alcance
del formateador pasa de 65 a **70 archivos**. No se añade otro directorio
de implementación fuera del componente existente.

## Comprobaciones

- **158 referencias del código anterior**, con registro de orden de llamadas,
  origen del buffer, capacidad, cantidad leída, digest de bytes y resultados.
  Cubre rutas, prioridad, errores, outputs intactos, CPIO vacío, lecturas
  cortas, límites de 2/28 MiB y sobrescritura por otro usuario del staging.
- **13 grupos de pruebas de orch**, con 453 referencias en total: las 295 de
  archivos del operador y las 158 nuevas. Compilan los módulos productivos
  con `-O2`, warnings como errores, ASan y UBSan. Sólo se sustituyen las fronteras
  de IPC/almacenamiento/staging/CPIO; no se afirma probar sus implementaciones
  mediante esos stubs.
- **51/51 suites host** aprobadas y **70 archivos** sin diferencias de formato.
  La selección general no incluye los dos tests adicionales con deuda previa.
- **Build completo** de `sotOs-shell` y `rootserver_image`: compila
  `program_image.c`, enlaza orch y regenera la imagen raíz. Los símbolos de
  carga e instalación están presentes en el ELF retenido.
- **15 comandos QEMU antes/después**, con iguales observaciones y secuencia de
  fuente/tamaño de diez cargas. Se usan el mismo sotShell y kernel, imágenes
  raíz identificadas y copias privadas del disco original.
- **Combo nuevo INCONCLUSIVE**: cliente SSH rc=0, verificador operador rc=2,
  faults rc=0. Prompt y watch presentes, pero faltan una cadena cruda completa
  y apertura/cierre COM1 intactos para correlacionar LIVE.

La prueba guest instala texto inválido y conserva el rechazo del loader;
comprueba rutas ausentes; carga TCC desde `binstore`, lo instala en el almacén
escribible y comprueba que éste pasa a tener prioridad. Compila un C de 25
bytes a un ELF de 6.880 bytes y lo ejecuta desde sotFS. El fixture de syscalls
se carga desde CPIO y emite `ALL PASS`. Python se carga desde un ELF de
**24.430.960 bytes**, usando el staging de 28 MiB, y ejecuta el script que
imprime `731947`. Se conserva el `ALL PASS` de sotnano en ambos arranques.

El primer control se conserva como fallido: la forma inline
`python "print(731947)"` pasó al fallback BusyBox después de perder las
comillas en el procesamiento de la consola y terminó en error de sintaxis.
Para verificar el camino de carga grande se usa `install` más `inject-script`,
que prepara directamente la petición de spawn de Python. No se modifica la
consola ni se declara reparado ese comportamiento.

La equivalencia guest se limita a las observaciones registradas y a la
secuencia de cargas, no a un transcript completo idéntico. El resultado
inconcluso del combo permanece separado de esos PASS.

## Propiedad pendiente

`g_hx_elf` conserva un puntero de staging recibido de `execve` y puede volver
a encolarse cuando el pool heavy está ocupado. Ese camino no adquiere su
imagen mediante el nuevo resolver. El refactor no añade un mecanismo de
reserva para la cola ni prueba que otros usuarios no sobrescriban ese préstamo.
La siguiente frontera de R7 debe tratar dueño, consumo, cancelación y reintentos
de peticiones diferidas junto con las transiciones de las sesiones SSH.

## Evidencia

Bundle: `evidence/refactor-orch-image-20260906T200800Z/`. Retiene el snapshot
anterior y su manifiesto, extracción del resolver y cuerpo de instalación,
158 salidas host, drivers, ELF/rootserver anterior y nuevo, build, logs crudos,
control inicial fallido, controles finales y combo. `comparison.json` verifica
rango/hash de cada observación y la secuencia de cargas. `final-checks.json`
registra las comprobaciones del lote y el hash del ZIP de cambios.

La imagen de control reutiliza el build completo del lote anterior: se
verifican los hashes de sus fuentes modificadas y los cuatro artefactos contra
la evidencia de `b6ae306`. No se presenta como una nueva reconstrucción del
binario anterior. La imagen posterior sí se reconstruye en este lote.

| Artefacto | SHA-256 |
| --- | --- |
| Fuente anterior ZIP | `381b5f4d2cc589cec8fb618defb67c45cf8def386ab8ebd4277a28304853356f` |
| Orch anterior | `08d69c82d42fc6916d751ad12b5d1b8b0ef2a33db61e0424b133485aafd56790` |
| Orch nuevo | `3280b4ff82a199699e4c5e6f629845b8da4990a6728b556a57bc9e995b840e65` |
| Rootserver anterior | `b720c9a1b2a59458180f1afa1af4aca26a88da434a759a010ff6e24e6ee82d67` |
| Rootserver nuevo | `975e0f343fe8d86c5c9413c28520f4ecf970ba1290068178769ca8258c9296cf` |
| SotShell común | `d05bd18be429de3f717ecd35a1339e7aa4646c974deffb4ffea302108270582a` |
| Serial control anterior | `a17b8b72583021e8d740ed6f807b1a272cd5615007806346b3a222e29a1a2b18` |
| Serial control nuevo | `ba29bac3a70cef4f95490f9d32f2fac39c39f9bbb26422e970e02f0095653c4d` |
| Serial combo nuevo | `5b393fa238015bf5d2b3da297307dac922cd36ea96314b9e4af82abcbcfbed10` |
| Disco original, antes/después | `9a764dd478549e89ed7a1004e4360489c7f0f73650d12d2eadfdcf52e1cfd6a5` |

La selección de fuentes y pruebas es de este tramo. No acredita una campaña
FULL, cierre de framing serial ni finalización de todo el orquestador.
