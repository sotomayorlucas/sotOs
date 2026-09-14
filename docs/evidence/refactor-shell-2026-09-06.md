# Refactor de comandos y limpieza de sotShell

Fecha: 2026-09-06. Continuación de R6 sobre el árbol local de la
[entrega de archivos y rutas](refactor-files-2026-09-06.md). Conserva las
modificaciones anteriores, incluidos los traslados de documentación y paper.

## Resultado

El C de `main.c` pasa de **4.304 a 416 líneas**. Quedan inicialización,
selección de modo, bucles de entrada/demo, ayuda y router. Los handlers pasan
a módulos con contratos y estado privados:

| Módulo | Líneas C | Responsabilidad |
| --- | ---: | --- |
| `commands_process.c` | 789 | Estado, promociones, pledge, Python/TCC y BusyBox |
| `commands_fixtures.c` | 704 | 35 descriptores de lanzamiento y cuatro comandos con control propio |
| `commands_network.c` | 425 | Flujos, DNS y perfiles sintéticos |
| `commands_observe.c` | 776 | Anomalías, trazas, watch, incidentes, heap y TPM |
| `commands_system.c` | 464 | Sistema/sotctl y 27 operaciones delegadas sin payload |

`spawn.c` transmite el request completo con copia por palabra, sin asumir
alineación ni aliasing del struct. Cada llamador sigue definiendo binario,
argv, tier, confianza y pledge. Los descriptores hacen visible esa política
y sustituyen cuerpos repetidos; no infieren una política común.

Se revisaron comentarios, precondiciones y nombres de interfaces; el relato
histórico queda recuperable en el snapshot. Se retiró una segunda rama `clear`
inalcanzable: la primera siempre limpiaba la pantalla y retornaba. La ayuda
ahora describe ese comportamiento y el modo archivo de `inject-script` y las
opciones realmente inyectadas por TCC. Esos tres textos de ayuda son cambios
intencionales; no se afirma igualdad de toda la salida de help.

El [README de sotShell](../../src/sotshell/README.md) explica los préstamos,
serialización, límites y particularidades conservadas. No cambia el ABI,
opcodes, structs, capabilities ni política de ejecución. Un label de spawn
no es el exit status del hijo; varios comandos siguen devolviendo cero ante
un label de error. Las campañas mantienen 250/300/30 iteraciones y su orden
original de corte/continuación.

## Evidencia de equivalencia

Primero se guardaron las extracciones sin simplificar ni formatear. La
comparación de tokens confirma 40 cuerpos de fixtures y 56 de red,
observación y sistema contra el snapshot original. Los bucles de teclado,
serial, demo y arranque también conservan sus tokens, normalizando las tres
funciones exportadas y retirando el cast redundante de argc.

Las pruebas permanentes compilan módulos completos con headers IPC de
producción, ASan y UBSan. Las fronteras IPC e input tienen replies controlados:

- 82 casos de fixtures: bytes/padding de requests, política, mensajes,
  retornos y número de llamadas/iteraciones ante éxito y label 37.
- 70 casos de red/observación: solicitudes, DNS, páginas de payload/graph,
  orden de trazas, replies vacíos, errores, TPM y salida de watch por tecla/F12.
- 124 casos de sistema: operaciones delegadas, verificación de archivos,
  benchmark, selectores de sotctl y retornos de quit/poweroff/simreboot.
- La prueba de procesos comprueba argumentos, flags TCC, máscaras pledge,
  traducción de rutas, cwd, errores, PID visible/sintético y recursos.

Los tres corpus JSON congelan hashes de trazas obtenidas antes de simplificar.
No se regeneran durante los tests. El bundle conserva también las trazas crudas
y los ejecutables host de referencia. Esto prueba contratos de consola con
replies controlados; no que los 39 fixtures hayan pasado dentro del sistema.

## Verificación

- Build seL4 default LEAN aprobado con Ninja. Se compiló el target sotShell;
  no se reconstruyó desde cero todo el kernel/rootserver.
- **50/50 suites host aprobadas** en la corrida final; **13 pruebas de módulos
  de sotShell** dentro de esa batería, con los 276 subcasos de referencia.
- Formato: clang-format 18.1.8, **39 archivos sin diferencias**. Inventario:
  2.025 entradas y cero problemas de clasificación/rutas. Pasan también los
  consumidores de estado/recursos, ciclo de vida, política de egress e IPC.
- El primer intento general dio 49/50: el linter de marcadores dependía de
  comentarios retirados de main para reconocer tres tags. Sus emisores reales
  se verificaron en `tools/eval/t5-syscall/{vdso_probe,ubench_libc,fastpath_probe}.c`
  y se registraron con su procedencia en la lista prevista para emisores
  externos a src. No se cambiaron los patrones de los gates ni los logs.
- El test de nombres de estado ya omitía `WAIT_TIMER` antes de este refactor.
  Se conserva ese fallo de baseline y se añade la expectativa del estado que
  ya existe en enum/protocolo; también se actualizan cuatro rutas de consumidores.

**QEMU/KVM:** 44 comandos por binario, en dos arranques de 22 comandos cada uno,
todos con prompt y respuesta esperados. Cubren estado/promoción, errores,
BusyBox, cwd, dos lanzadores, servicios/archivos, DNS, observación, watch,
verificación y sotctl. En las observaciones seleccionadas, 43 son iguales.
`anomaly-log` recibe cinco eventos antes y seis después: en el boot con el nuevo
sotShell, el reply contiene además `PROCD_PROC_BORN` para synthetic=4. Los replies completos
se retienen; no se normalizó ese evento ni se declara igualdad de los estados
dinámicos de dos boots.

Cada arranque usa el comando público `just run-demo` y el empaquetador
productivo. Se reutilizan kernel/rootserver y se reemplaza sólo la entrada
sotShell en una copia privada del disco. El SHA-256 del disco original se
mantiene en
`9a764dd478549e89ed7a1004e4360489c7f0f73650d12d2eadfdcf52e1cfd6a5`.
El scan no detectó `Invocation of invalid cap`, `CapFault` ni `code=139`.

**Combo SSH:** INCONCLUSIVE con el binario nuevo y con el anterior. En ambos
arranca la consola, se activa watch, el cliente SSH termina con rc=0 y el
scan de faults retorna 0. El verificador operador devuelve 2: no encuentra
una cadena cruda íntegra de credenciales/sesión/ruta; tampoco hay apertura/cierre
COM1 íntegros para correlacionar LIVE. Esto conserva el pendiente de evidencia
serial y no se transforma en PASS por el resultado del cliente. Se guardan
los crudos y las salidas de los verificadores de ambas corridas.

Los cuatro boots comparativos y los dos combos cerraron sus procesos propios.
No queda QEMU ejecutándose. Estos ensayos no acreditan framebuffer/F12 físico,
attestation real del TPM ni el catálogo FULL.

También se conservan dos errores de preparación del arnés: el primer baseline
esperaba el eco de BusyBox sin su prefijo guest, y la primera invocación del
driver combo incluyó el salto de línea del archivo de ruta. Se corrigieron
sólo esas expectativas/rutas; las corridas válidas tienen carpetas distintas.

## Evidencia local y recuperación

Bundle: `evidence/refactor-shell-20260906T141822Z/`.
Base Git: `89d950f98858a410f548abc806d2fda71fc36ee5`, con cambios locales previos.
El snapshot de este lote contiene **2.005 archivos**. SHA-256 de `source.zip`:
`5f724382b5600ea0405a9be5c254797bad0c3d86c086becdee4fe300be017c4a`.

| Artefacto | SHA-256 |
| --- | --- |
| Binario anterior | `623bdd5c79dbcc1cf0cf4c6cd8cd27f4008c895dec1d19ee2ebb04b66a0e36b8` |
| Binario actual | `71f7f7dca358c283247601807c0b7819c07325790d76eb8bf4118d0fd893e38c` |
| Serial procesos anterior | `2523898b584af56842fb75abf9f7eff3d59f81572d427d005fa59216504060c8` |
| Serial procesos actual | `cda9b869c7f03d8866b222488108e323d40fc5f69b671903a408be1b9c55cc17` |
| Serial dominios anterior | `7f2d7dc145c69cb5e704aeba671912497364bbb96dc4468587378c51cc8a7d03` |
| Serial dominios actual | `d4a15b1bb2d8e19fa487bef27a782214c4a4d722d24025d801c6b8562dc64930` |

Se retienen binarios, extracciones, checkpoints de estilo, manifiestos,
corpus/trazas, scripts de ensayo, logs completos y fuentes ejecutadas. El
`lot.zip` y su manifiesto comparan contra el snapshot al comenzar este tramo;
`working-tree-vs-head.patch` incluye también cambios locales anteriores.
La evidencia es local, bajo la política de retención de `evidence/`.

R6 sigue abierto: falta unificar despacho/ayuda/completion y revisar parser,
glob, readline y el núcleo del editor. El resto del plan —orch, LucAs, imports,
herramientas y publicaciones— conserva sus entregas pendientes. El refactor
no cierra framing serial, timeout histórico de disco ni la campaña FULL.
