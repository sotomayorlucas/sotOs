# sotShell

Consola nativa del operador. Recibe capabilities de endpoints y de dos registros
UART; consulta al orquestador mediante IPC. Los comandos que lanzan un programa
Linux lo hacen dentro de un sotBox, con la política indicada por cada handler.

| Archivo | Responsabilidad actual |
| --- | --- |
| `main.c` | Inicialización, transporte UART/framebuffer, selección de modo, despacho, handlers y shutdown; todavía requiere descomposición |
| `demo.c`, `demo.h` | Catálogo del guion headless y selección LEAN/FULL; sin IPC ni ejecución |
| `demo-scenarios.json`, `demo-config.cmake` | Prefijos por escenario y generación dentro del build |
| `readline.c`, `readline.h` | Edición de línea, secuencias ANSI e integración de historial/completion |
| `history.c`, `history.h` | Historial en RAM y cursor de navegación; devuelve copias al llamador |
| `completion.c`, `completion.h` | Comandos sugeridos y consulta de rutas al VFS |
| `parser.c`, `parser.h` | Tokenización y representación de comandos/redirecciones |
| `glob.c`, `glob.h` | Expansión de patrones consultando el VFS |
| `sotnano.c`, `sotnano.h` | Editor de texto de la consola |

## Contrato del guion

`sotshell_demo_count()` incluye los slots deshabilitados. El bucle consulta
`sotshell_demo_command(i)`: `NULL` significa omitir ese slot o índice fuera de
rango. Las cadenas pertenecen al módulo y viven todo el proceso. Conservar sus
bytes, orden y slots mantiene comandos y numeración de progreso entre builds.
`SOTOS_DEMO_FULL` se define desde CMake sólo al habilitar FULL.

El catálogo describe qué intentar. Los resultados pertenecen al ejecutor y a
los gates; terminar el guion no demuestra que cada escenario haya pasado. El
banner histórico de cierre y su conteo de fallos aún necesitan una revisión
funcional separada: el bucle cuenta retornos negativos, aunque algunos handlers
devuelven errores positivos, y el banner enumera escenarios omitidos en LEAN.

Restricciones de orden y exclusión del catálogo base:

- Las pruebas rápidas de memoria/ABI preceden a las gráficas. El widget factory
  permanece como último cliente Wayland del guion; no introducir un reemplazo
  que dependa de cosecharlo por fuerza.
- Los cuatro benchmarks permanecen consecutivos. La evidencia temprana,
  validate y soak preceden a la cola lenta de compilación y persistencia.
- `bbsh` capturaría el arranque headless en una sesión interactiva. `bbsh-auto`
  conserva la selección según teclado. `quit` cerraría la ventana de comandos
  IPC que la consola necesita después del guion.
- `protnone` provoca faults deliberados incompatibles con gates que esperan
  cero faults en el mismo boot. `wine`, `egress-dns` y `egress-probe` siguen como
  pruebas manuales/aisladas; esta extracción no revalida sus limitaciones.
- El servicio canary guest no se añade al guion: competiría por el listener de
  puerto 80 con el responder del orquestador.

Los siete consumidores históricos seleccionan ahora un escenario de build, por
ejemplo `SOTOS_DEMO_SCENARIO=bbsh just build`. El prefijo generado se antepone al
catálogo base y conserva la numeración que antes producía la inserción temporal.
Las herramientas ya no dependen del nombre ni del formato de la tabla privada.
La selección no se persiste en CMakeCache: un build posterior sin esa variable
vuelve al catálogo base. [Contrato del generador y metadatos](../../tools/build/README.md).

## Validación y estilo

```sh
just test-sotshell-unit
just format-check
```

Las pruebas compilan `demo.c` en ambos perfiles y `history.c` completos, con
AddressSanitizer/UndefinedBehaviorSanitizer. Cubren orden, exclusiones, equivalencia
con los siete prefijos históricos, cambios incrementales Ninja/Make, navegación,
duplicados, wraparound y límites de buffers. No extraen
funciones con regex ni simulan que una prueba host es un arranque FULL.

El piloto de [estilo](../../docs/development/style.md) abarca catálogo e historial;
el resto conserva su formato hasta su lote. El [plan](../../docs/plans/repository-cleanup.md)
y su [estado](../../docs/status/repository-cleanup.md) registran las extracciones
pendientes de transporte, IPC, comandos y ejecución.
