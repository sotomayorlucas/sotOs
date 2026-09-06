# Núcleo de sotnano: buffer, edición y terminal

Fecha: 2026-09-06. Continuación de R6 sobre la
[entrega de entrada](refactor-input-2026-09-06.md). El lote trabaja sobre el
código C del editor nativo y conserva las modificaciones locales anteriores.

**Adenda de integración, 2026-09-06:** al reconstruir `rootserver_image`
durante la consolidación, el fixture guest `sotOs-sotnano-unit` no enlazó:
su CMake conservaba sólo `sotnano.c`. Se añaden `sotnano_buffer.c` y
`sotnano_terminal.c`, que el ejecutable de consola ya incluía. El build
completo vuelve a pasar y el fixture imprime `[sotnano-unit] ALL PASS` en
el primer arranque QEMU de control. Se conservan fallo y reparación en
`evidence/refactor-orch-fs-20260906T192600Z/build-before.log`,
`build-before-repaired.log` y `guest-before/operator.log`. Esto amplía la
validación anterior del ejecutable de consola; no convierte su combo en PASS.

## Cambios

`sotnano.c` pasa de 364 a 229 líneas y concentra movimiento, búsqueda, clipboard
y undo. `sotnano_buffer.c` contiene las operaciones del gap buffer y el mapa de
líneas, sin I/O ni asignación. `sotnano_terminal.c` reúne render ANSI, prompt y
consulta de tamaño. La carga/guardado por IPC y el bucle de teclas permanecen en
`sotnano_session.c`. Los helpers compartidos quedan en `sotnano_internal.h`;
el header público documenta capacidad, unidades, préstamos y efectos.

Las nueve funciones públicas del gap buffer conservan los tokens de sus cuerpos.
Se comparte el recorrido hasta el fin de una línea entre movimiento, corte y
render. El render cuenta las líneas una vez por cuadro y recorre las filas
visibles en orden, evitando repetir el recorrido del archivo por cada fila.
No se atribuye una mejora de tiempo medida: se comprueba la salida equivalente.
La búsqueda comparte la comparación de un intervalo para avance y wrap.
Undo y clipboard tienen nombres privados explícitos; se corrige el comentario
que describía un ring cuando la implementación desplaza un stack acotado.

Los tres archivos del núcleo, los dos headers y su prueba adoptan las reglas
del piloto. El alcance del formateador pasa de 54 a **60 archivos**, incluidos
los **43 archivos C y headers propios de sotShell**. `main.c` sigue en 316 líneas.
El resto del sistema conserva las entregas pendientes del plan.

**Corrección funcional identificada:** una respuesta de tamaño con 30 dígitos
provoca overflow de `int` en el acumulador decimal anterior, reproducido con
UBSan. El nuevo helper satura en `INT_MAX` antes de multiplicar; los valores
fuera de rango conservan el tamaño de fallback. La misma operación protege
los parámetros CSI del bucle de sesión, donde existía la misma multiplicación.
Los parámetros válidos y los límites de tamaño no cambian. Se conserva el log
del fallo anterior y se añaden regresiones permanentes para fila, columna y
tecla con parámetros largos. No se afirma una explotación ni un fallo guest
observado por esa entrada.

## Referencias y comprobaciones

Antes de editar el núcleo se compiló su implementación original con ASan/UBSan
y un driver de entrada/stdout. `legacy-editor.json` congela **202 trazas** de
texto serializado, cursor, coordenadas, dirty, paste, scroll, retornos, salida
ANSI, consumo de entrada y polling. Los tests comparan sus hashes; no regeneran
las referencias al ejecutarse. El bundle conserva también cada salida original.

El corpus cubre texto vacío, finales de línea, líneas largas, bytes de control,
movimiento, límites, cortar/pegar, búsqueda y wrap, cancelación, ocho niveles de
undo y descarte del más antiguo, lotes y bracketed paste, render y tamaños de
terminal válidos, inválidos y fragmentados. Incluye 25 secuencias deterministas
de 75 teclas. Un modelo independiente de texto plano llena los 8.192 bytes,
comprueba rechazo al llenarse y compara **12.000 operaciones** de inserción,
borrado y movimiento; verifica invariantes, serialización completa/parcial y
coordenadas después de cada operación.

Las **202 referencias coinciden** tras el refactor. Las **17 pruebas host de
sotShell** pasan con sanitizers, incluidos los corpus anteriores y la sesión
con el protocolo IPC productivo. Ésta prueba carga/guardado por chunks, truncate,
archivo vacío, ENOENT, errores y reintento, además de búsqueda, undo y CSI largo.
La comprobación del formato inicial conserva los tokens de ocho archivos; el
cambio funcional y las simplificaciones se registran aparte de esa comparación.
Build incremental seL4 default LEAN de `sotOs-shell` aprobado.

La batería general final da **50/50 suites host aprobadas**. clang-format
18.1.8 comprueba 60 archivos sin diferencias; el inventario no encuentra
problemas de clasificación o rutas ni raíces locales desconocidas.

En QEMU/KVM, **32/32 intercambios por binario** y **32 observaciones seleccionadas
iguales**: abrir, consultar y cambiar tamaño, buscar, insertar, undo, cortar,
pegar, guardar, bracketed paste con undo, crear un archivo, aceptar guardado al
salir y descartar una modificación. Cada boot usa `just run-demo`, el ELF
correspondiente y una copia privada del disco. No se ejecuta FULL ni se
reconstruye la imagen completa. Los logs crudos conservan offsets y patrones de
cada observación; no se afirma igualdad de toda la salida de ambos boots.

El primer ensayo del binario anterior se detuvo porque el patrón del driver
esperaba CRLF o LF y el render por consola produjo CRCRLF. Se conserva el intento
como `guest-before-harness-newline`, con el pegado visible y el fallo del patrón.
Sólo se corrigió ese patrón de salto de línea; luego ambos ensayos completos
pasaron. No se alteró ni normalizó el serial guardado.

El combo del nuevo ELF queda **INCONCLUSIVE**: prompt y watch presentes,
cliente SSH rc=0, checker del operador rc=2 y scan de faults rc=0. El cliente
confirma identidad, escritura y lectura; el operador no encuentra una cadena
cruda completa de credencial/sesión/ruta y falta un LIVE íntegro correlacionado.
Los logs y el veredicto se conservan. El ELF anterior ya presentó ese resultado
en la entrega de entrada; aquí no se hizo otro combo de control con él. Los
PASS históricos conservan su ejecución y hash. El cierre con SIGTERM pertenece
al runner y no constituye por sí solo un fallo del sistema.

## Límites y estado del piloto

Los contratos del [mapa de sotShell](../../src/sotshell/README.md#núcleo-del-editor)
describen las particularidades conservadas: texto por bytes, clipboard global
sin newline, pegado parcial, búsqueda limitada al prefijo de wrap, undo sin redo
y dirty independiente de comparar con el archivo guardado. Sólo hay un editor
activo. Reiniciar undo no borra físicamente los snapshots ni reinicia clipboard
o búsqueda. La consulta de tamaño espera 20.000 polls inactivos consecutivos;
entrada continua puede prolongarla. Los fragmentos malformados no reinician los
acumuladores de filas/columnas. Este lote no amplía garantías de esos contratos.

La revisión C del piloto R6 está implementada, incluyendo todos sus módulos y
el núcleo que quedaba pendiente. **R6 mantiene pendiente su aceptación integral**
por el combo serial del ELF vigente. M-SERIAL, R7 del orquestador, LucAs y la
organización de las familias restantes siguen en el
[plan](../plans/repository-cleanup.md); el refactor de sotShell no los cierra.

## Evidencia y recuperación

Bundle local: `evidence/refactor-editor-20260906T171331Z/`.
HEAD de referencia: `89d950f98858a410f548abc806d2fda71fc36ee5`, con trabajo local
previo. El snapshot conserva **2.036 archivos**. Los hashes identifican los
bytes retenidos, sin normalizar la evidencia serial.

| Artefacto | SHA-256 |
| --- | --- |
| `source.zip` previo | `d763160fab2c63dd981a6cc6d78b822c7fb8807e0617f7d53c7567d8004b7afc` |
| ELF anterior | `45fb025bdbcf75784109658d953601900025534485e1a2e5aa68f6d4bf290fad` |
| ELF nuevo | `d05bd18be429de3f717ecd35a1339e7aa4646c974deffb4ffea302108270582a` |
| Disco original conservado | `9a764dd478549e89ed7a1004e4360489c7f0f73650d12d2eadfdcf52e1cfd6a5` |
| Serial del combo nuevo | `fada717124f0cb773ed225d4283a254b94fd3a8082aea39bba54b984d7e960d1` |

Se retienen snapshot/manifiesto, ambos ELF, ejecutable host original, corpus y
trazas, reproducción UBSan, extracción previa a simplificación, fuentes/driver
ejecutados, logs de build/tests, formato y reportes de los ensayos. `lot.zip` y
`lot-manifest.json` delimitan las modificaciones contra el comienzo del tramo;
`working-tree-vs-head.patch` incluye también trabajo anterior. `final-checks.json`
registra verificación de hashes, enlaces, suites, disco y procesos propios.
