# Catálogo común, ayuda y Tab de sotShell

Fecha: 2026-09-06. Continuación de R6 sobre el árbol local de la
[entrega de comandos](refactor-shell-2026-09-06.md). Se preservan los cambios
anteriores y los 32 traslados documentales ya preparados.

## Resultado

`main.c` pasa de **416 a 316 líneas** y queda dedicado al arranque y los bucles.
`dispatch.c` reúne el router y las acciones locales; `command_catalog.c` declara
los **116 nombres y alias** con grupo, argumentos y descripción. Despacho,
ayuda y autocompletado consultan esa misma tabla. Los siete módulos de comandos
usan IDs internos; no se transmiten por IPC ni se guardan en disco.

La tabla es C ordinario, con inicializadores designados y metadatos inmutables.
No necesita generación durante el build ni un lenguaje de macros. Los headers
declaran duración de préstamos y resultados inválidos. Cada dominio conserva
su interfaz, interpretación de argumentos y política de ejecución. El catálogo
no administra endpoints ni hace llamadas externas.

Cambios funcionales identificados dentro de este lote:

- `help` muestra todos los nombres por grupo; `help <comando>` muestra uso y
  descripción. La consulta desconocida devuelve 1. Las descripciones reflejan
  límites existentes, como `kill` sin implementar y `run` con sólo argv[0].
- Tab pasa de una lista independiente de 20 nombres al catálogo completo.
  Las coincidencias múltiples no se cortan a 32; se presentan en líneas de
  hasta 78 columnas. Los nombres y alias ejecutables permanecen iguales.
- Completion rechaza un cursor mayor que la longitud, longitud fuera de la
  capacidad, terminador ausente y NUL interior antes de modificar la línea o
  consultar al VFS. El código anterior podía entregar `SIZE_MAX` a `memmove`
  para `"help"`, longitud 4 y cursor 5. Se reprodujo con ASan antes de corregirlo;
  no se afirma que readline genere ese estado en uso normal.
- Los nombres recibidos del directorio se leen e imprimen dentro de su campo
  de 32 bytes. Un prefijo más largo no puede comparar más allá de ese campo.

Las rutas absolutas mantienen prioridad al completar. También se conserva
la sugerencia de comandos en palabras posteriores y los prefijos históricos
de `python` e `inject-script` al ejecutar. Ayuda y Tab usan nombres canónicos.
No cambian los opcodes, payloads, política de spawn ni el fallback de BusyBox.

## Referencias y pruebas

El snapshot se tomó antes de editar el catálogo. De él se obtuvo el router
anterior completo y se congelaron **276 casos adicionales**: los 115 nombres
distintos de help, alias por prefijo, desconocidos, errores, tokens largos y
líneas preparadas por parser/glob, ante replies de label 0 y 37.
`legacy-dispatch.json` fija hashes de salida, payload IPC, retorno y número de
llamadas. Los tests no regeneran esos valores.

La nueva prueba compila router, siete módulos, execute, parser, glob, spawn
y utilidades productivas con ASan/UBSan. Sólo sustituye fronteras IPC, entrada
y entrada al editor. Verifica además la lista completa de ayuda y las 116
consultas individuales sin IPC. Los tres corpus anteriores conservan sus
276 casos de módulos; son referencias distintas, con cobertura solapada.

La prueba de completion compila el módulo completo. Cubre coincidencias únicas
y múltiples, capacidad exacta/insuficiente, cursor intermedio, conservación del
sufijo, entradas inválidas, solicitudes VFS con padding, archivos/directorios,
endpoint ausente, respuestas vacías/sobredimensionadas y nombres sin NUL.

Una comparación de tokens de los siete dominios permite sólo la sustitución
de nombres por IDs y su lookup; el resto coincide con el snapshot. Otra
comparación conserva los tokens de los 16 archivos formateados antes/después
del pase mecánico. Estas comprobaciones complementan las pruebas de ejecución.

## Ejecución y límites

Build incremental seL4 default LEAN de `sotOs-shell`: aprobado. Las **50/50 suites
host** pasan, incluidas **15 pruebas de sotShell** con ASan/UBSan. El chequeo de
clang-format 18.1.8 cubre **47 archivos sin diferencias** y el inventario no
detecta problemas de clasificación ni rutas. Los controles finales se registran
en `final-checks.json` del bundle.

En QEMU/KVM se ejecutaron **44 comandos con cada binario**, en un arranque por
versión: ambos PASS, **44/44 observaciones seleccionadas iguales**. Incluyen
procesos, archivos, servicios, DNS, watch, trazas, errores y dos lanzadores.
La comparación verifica respuestas concretas; no exige igualdad del estado
dinámico completo ni acredita que todos los fixtures del catálogo hayan pasado.

El ensayo adicional del binario nuevo completa **14/14 casos** de ayuda y
teclas: ayuda general/específica/desconocida, comandos terminados por Tab,
coincidencias múltiples sin modificar la línea y terminación de archivos y
directorios mediante el VFS real. No es una nueva inspección física de F12 ni
del framebuffer; la legibilidad confirmada por el usuario conserva su fecha.

Se retienen los intentos fallidos del ensayo y de los tests:

- La primera prueba host de completion esperaba cursor 14 para una cadena de
  15 bytes. Se corrigió la expectativa; el módulo no cambió por ese fallo.
- El primer ensayo UI llegó a 11 respuestas correctas y falló al intentar
  completar una carpeta desde `/tmp`: el reply ya contenía 16 entradas y no
  incluía esa carpeta. Se mantuvo el límite existente y se verificó el caso
  de directorio dentro de una carpeta controlada. La respuesta incompleta del
  VFS sigue siendo un límite funcional; no se convierte el primer ensayo en PASS.
- La preparación inicial de casos tuvo un error de combinación tuple/list,
  corregido antes de arrancar QEMU. No fue un fallo del sistema operativo.

**Combo SSH del binario nuevo: PASS**, corrida iniciada a las 15:48:07 UTC.
Cliente, comprobación del operador y scan de faults devuelven 0; prompt, watch
y LIVE están presentes. La comprobación conserva una cadena cruda de
credencial → sesión → creación aislada para conn=1, procd_slot=5, y un evento
de sesión íntegro en COM1. El propio checker advierte que la atribución del
emisor sigue sin verificarse. Este resultado no cierra el framing general ni
reescribe los combos INCONCLUSIVE de lotes anteriores.

Los ensayos usan `just run-demo` con discos privados y el shell reempaquetado.
Se conserva el disco original; no se ejecutó FULL ni un build limpio de todos
los componentes. El cierre por SIGTERM del runner es deliberado y queda en la
traza. Los procesos QEMU propios deben terminar antes del chequeo final.

## Evidencia y recuperación

Bundle local: `evidence/refactor-catalog-20260906T152418Z/`.
HEAD de referencia: `89d950f98858a410f548abc806d2fda71fc36ee5`, con cambios locales
anteriores. `source.zip` contiene **2.025 archivos** previos al lote.

| Archivo o artefacto | SHA-256 |
| --- | --- |
| Snapshot `source.zip` | `58b446bf85751a14c4bf3092aa249c0304e250c762a904d61574c39911cab73c` |
| ELF sotShell anterior | `71f7f7dca358c283247601807c0b7819c07325790d76eb8bf4118d0fd893e38c` |
| ELF sotShell nuevo | `1f9b983cee9c38c56d4e05f58c0f2127c0987c21da9765ff7d60401a3e9ac3ea` |
| Disco original sin modificar | `9a764dd478549e89ed7a1004e4360489c7f0f73650d12d2eadfdcf52e1cfd6a5` |
| Serial del combo nuevo | `9c826d631bbcbbbcabfc86a06c830bb085bb76a7fcaadb179d58a6b7ee1fe9ca` |

El bundle conserva manifiesto previo, ELF anterior/nuevo, router host previo,
276 trazas crudas, reproducción ASan, pruebas de tokens, logs de build/tests,
comandos y offsets de cada ensayo, serial sin normalizar y reportes del combo.
`lot.zip` y `lot-manifest.json` delimitan este tramo contra el snapshot inicial;
`working-tree-vs-head.patch` incluye también trabajo previo. Los archivos nuevos
están en los ZIP, además de su copia en el árbol.

El [README del componente](../../src/sotshell/README.md) y la
[guía de estilo](../development/style.md) registran los contratos mantenibles.
R6 continúa con parser, glob, readline y núcleo del editor. R3 conserva su
primera migración; otros componentes, herramientas, fixtures y publicaciones
siguen sujetos a las entregas del [plan](../plans/repository-cleanup.md).
