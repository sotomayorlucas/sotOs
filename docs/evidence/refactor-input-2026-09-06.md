# Parser, glob y readline de sotShell

Fecha: 2026-09-06. Continuación de R6 sobre la
[entrega del catálogo](refactor-catalog-2026-09-06.md). El lote modifica los tres
módulos de entrada y sus contratos en C; conserva el trabajo local anterior.

## Cambios

- Parser comparte el reconocimiento de operadores al comenzar un token y
  dentro de una palabra. La expansión de comodines tiene un helper propio;
  las cuatro redirecciones comparten validación del destino. Se conservan
  almacenamiento, errores, orden, diagnósticos y límites.
- Readline mantiene buffer, longitud, cursor y capacidad en un estado local.
  Historial, movimiento CSI, borrado e inserción son operaciones privadas;
  la entrada pública coordina el polling y tres estados de escape. Se elimina
  la duplicación de inserción y de carga del historial sin cambiar los bytes
  emitidos ni el momento de consumir entrada.
- Glob sustituye el matcher recursivo por un recorrido con un punto de
  retroceso y espacio de pila constante. Los casos con estrellas alternadas
  ya no abren ramas recursivas. La copia del resultado literal se comparte
  entre patrones sin comodines y búsquedas sin coincidencias que quepan.
- Los comentarios explican contratos actuales: propiedad de cadenas,
  resultados parciales, límites del protocolo y comportamiento del teclado.
  Se retiran descripciones de funciones inexistentes, etapas de desarrollo e
  includes que ya no se utilizan. Los seis archivos adoptan el estilo fijado.

Las líneas C pasan de 339 a 335 en parser, de 179 a 160 en glob y de 234 a 214
en readline. La separación de responsabilidades, además del formato, es el
resultado de este tramo. `main.c` sigue en 316 líneas.

**Corrección funcional identificada:** glob leía los nombres del reply como
cadenas sin comprobar el campo de 32 bytes. Un reply sin terminadores provocó
`stack-buffer-overflow` en `strlen` con ASan sobre el binario host anterior.
Ahora se copia cada campo a 33 bytes y se añade el terminador antes del matcher
y de la construcción de rutas. El caso queda en la prueba permanente; no se
afirma que un peer productivo haya emitido ese reply durante los ensayos guest.

## Referencias y verificación

Antes de editar las implementaciones se compiló el conjunto real de parser,
glob, readline, history, completion y catálogo. Sólo se sustituyeron polling
y VFS IPC. `legacy-input.json` congela **548 trazas** con hashes de salida,
representación del parser, offsets dentro del pool, rutas, consumo de entrada,
historial final y cantidad de consultas/yields.

El corpus incluye **85.995 pares patrón/nombre**: todos los patrones de longitud
0–5 sobre `ab*?` y nombres de longitud 0–5 sobre `ab`. También contiene comillas,
tokens largos, operadores, límites de argv/pipeline/pool, comodines, listas
vacías/parciales, replies sobredimensionados, capacidades de salida y secuencias
de edición con buffers de 2, 5, 64 y 512 bytes. La generación aleatoria del
subconjunto del parser tiene semilla fija; los tests comparan el corpus guardado
y no lo regeneran.

Todos los casos conservan sus hashes con el refactor. Dos comprobaciones
adicionales cubren nombres de 32 bytes sin NUL y un patrón con 64 estrellas
alternadas sobre un nombre de 1.024 bytes, con y sin coincidencia. Los módulos
productivos se compilan con ASan/UBSan y warnings como errores. Las 16 pruebas
host de sotShell pasan, incluidos los corpus anteriores del router y dominios.
El formateo inicial conserva los tokens de los siete archivos adoptados; la
última pasada confirma que los ajustes finales ya tienen el formato esperado.

Build incremental seL4 default LEAN aprobado para `sotOs-shell`. En QEMU/KVM,
**28/28 comandos por binario**, con **28 observaciones iguales** antes/después.
Se ejecutan glob simple y entre comillas, expansión múltiple, comillas vacías
y sin cerrar, pipeline, redirección y append históricos, historial, flechas,
Home/End, inserción/borrado, parámetros CSI, Tab y entrada/salida de watch.
Los dos boots usan `just run-demo` con una copia privada del disco y el ELF de
la versión comparada. No se cambia el disco original ni se ejecuta FULL.

El combo del nuevo binario queda **INCONCLUSIVE**: prompt y watch presentes,
cliente SSH rc=0, scan de faults rc=0, checker del operador rc=2 y sin evento
LIVE íntegro correlacionado. Los logs conservan escrituras aisladas, pero el
checker no encuentra una cadena cruda de credencial/sesión/ruta completa.
El contraste nuevo con el ELF anterior también da INCONCLUSIVE, con los mismos
resultados de cliente, checker y faults. El PASS de la entrega anterior mantiene
su corrida y fecha; no se traslada a estos boots. El SIGTERM final corresponde
al cierre deliberado del runner.

La primera batería general dio **49/50**: falló la prueba de cierre de clientes
de churn, cuyo plazo de un segundo podía vencer antes de que arrancara el
cliente. El control aislado, sin cambiar aún sus fuentes, pasó; ese resultado
no borró el fallo retenido. Se corrigió el fixture host para fijar inicio y
deadline y avanzar su reloj sólo después de registrar un cliente. La prueba
introduce ahora dos segundos deliberados de demora en ese arranque y conserva
las aserciones de grupo/sesión y ausencia de descendientes vivos tras el cierre.
El caso sincronizado pasa; la batería final da **50/50 suites aprobadas**.
clang-format 18.1.8 verifica **54 archivos sin diferencias**, y el inventario
no detecta problemas de clasificación ni rutas.
No se cambian relojes ni plazos de los runners
productivos, ni se sustituye la comprobación de cleanup por un stub.

## Límites conservados y siguiente tramo

Los headers y el [README de sotShell](../../src/sotshell/README.md) explicitan
comportamientos que necesitan cambios funcionales separados:

- Las comillas no impiden glob; las vacías desaparecen y las no cerradas se
  aceptan. Los tokens largos se dividen a 127 bytes. Las expansiones pueden
  conservar listas parciales y la reconstrucción no escapa operadores.
- El ejecutor sólo ejecuta el primer segmento de un pipeline y `>>` sigue
  reemplazando. `2>` comparte el destino de stdout.
- Glob relativo consulta `/tmp` y sólo recibe hasta 16 entradas, sin paginar
  ni ordenar. Se conserva la interpretación histórica del label del reply.
- Readline devuelve la línea al llenar el buffer incluso antes de Enter;
  los bytes pendientes siguen en el backend. CSI ignora parámetros numéricos,
  borrar conserva la navegación del historial y el redibujado usa `sotos> `
  en vez del prompt con cwd.

Estos contratos están caracterizados, no presentados como semántica POSIX.
R6 continúa con el núcleo de sotnano; el resto del sistema y las familias del
árbol siguen en sus entregas del [plan](../plans/repository-cleanup.md).

## Evidencia y recuperación

Bundle local: `evidence/refactor-input-20260906T163514Z/`.
HEAD de referencia: `89d950f98858a410f548abc806d2fda71fc36ee5`, con trabajo local
previo. El snapshot conserva **2.033 archivos**. Los hashes son de los bytes
retenidos, sin normalización del serial.

| Artefacto | SHA-256 |
| --- | --- |
| `source.zip` previo | `f0e7555f0cc47ef8d43f29bf8975eaf574980182b2aa1265e30a41b300a86923` |
| ELF anterior | `1f9b983cee9c38c56d4e05f58c0f2127c0987c21da9765ff7d60401a3e9ac3ea` |
| ELF nuevo | `45fb025bdbcf75784109658d953601900025534485e1a2e5aa68f6d4bf290fad` |
| Disco original conservado | `9a764dd478549e89ed7a1004e4360489c7f0f73650d12d2eadfdcf52e1cfd6a5` |
| Serial del combo nuevo | `8c47cf63a3e1075ebf662a91e87b46af2bd8ef911d04d4277e8cd2f00169915d` |

Se conservan snapshot/manifiesto, ambos ELF, ejecutable host anterior, corpus
y trazas originales, reproducción ASan, scripts ejecutados, logs de build/tests,
pruebas de formato y comandos/offsets/reportes de los ensayos. `lot.zip` y
`lot-manifest.json` delimitan los cambios contra el comienzo del tramo;
`working-tree-vs-head.patch` incluye además el trabajo previo. Los nuevos
archivos están en el árbol y en los ZIP. `final-checks.json` registra el cierre
de hashes, suites, enlaces, disco y procesos propios.
