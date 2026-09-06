# Orquestador

Proceso nativo que posee recursos de seL4, crea procesos y atiende los bucles
de consola, servicios y fallos de los huéspedes. El protocolo fuera del
fault endpoint está en [orch/proto.h](../../include/orch/proto.h).

## Mapa del código

| Archivos | Responsabilidad |
| --- | --- |
| `main.c` | Arranque, recepción y despacho principal; aún contiene sesiones SSH, carga de programas, bombas de eventos y comandos pendientes de separación |
| `operator_fs.c`, `operator_fs.h` | Siete operaciones de archivos de la consola, rutas a los backends, marshalling y respuesta IPC |
| `bootstrap.c`, `arena.c` | Recursos delegados y entorno de asignación |
| `spawn.c`, `spawn_native.c`, `sotbox_table.c` | Creación y registro de procesos |
| `fork.c`, `execve.c`, `fault_loop.c` | Ciclo de vida y atención de fallos/syscalls del huésped |
| `procd_client.c`, `sotguard_pump.c` | Clientes de procd y bombeo de observaciones |
| `console_fb.c`, `fb_blit.c`, `virtio_input.c`, `virtio_mouse.c`, `keymap.c` | Consola gráfica y entrada |

La separación restante se guía por el [plan R7](../../docs/plans/repository-cleanup.md#r7-orquestador).
No se debe transportar estado de sesión mediante nuevas variables globales
para simplificar una extracción: primero hay que identificar su dueño y vida útil.

## Frontera de archivos del operador

`orch_operator_fs_dispatch()` se llama en la ventana de comandos del endpoint
que ya recibió la consola nativa. Su llamador mantiene la recepción y las
comprobaciones existentes. El módulo no autentica principales, crea grants ni
recibe en otro endpoint. Una operación reconocida consume las palabras
disponibles, completa el resto con ceros y envía una respuesta. Una operación
desconocida devuelve cero sin efectos, para continuar el despacho.

Cada petición y respuesta vive en el stack del handler. Los backends reciben
préstamos válidos durante la llamada; no deben retener esos buffers. Las
respuestas completas se inicializan a cero, incluido su padding. Las trazas
de lecturas y escrituras conservan su posición después del reply, con slot -1
y PID 0 para el operador.

El contrato de los accesores está en
[lucas/operator_fs.h](../../include/lucas/operator_fs.h). El tipo de entrada
de directorio se comparte entre productor y consumidor; el formato IPC sigue
definido por `orch/proto.h`.

| Operación | Ruta / resultado conservado |
| --- | --- |
| `LS` | sotFS para `/tmp`, sysroot para `/usr` y `/lib`, árbol estático para el resto; completa `/` sin duplicar nombres. Un error produce una lista vacía |
| `CAT` | Mismas rutas; ante `ENOENT` estático intenta sotFS. Si también falla, conserva el error estático |
| `INSTALL` | sotFS, contenido limitado a 256 bytes; label 0/1 y código en MR0 |
| `WRITE_AT` | sotFS; conserva offset, longitud y truncado. Error negativo en el label, respuesta sin palabras |
| `READ_AT` | sysroot para `/usr` y `/lib`; sotFS para el resto. Máximo 512 bytes, sin fallback al árbol estático |
| `MKDIR`, `RM` | Rutas internas de sotFS, label 0/1 y código en MR0 |

Hay comportamientos anteriores que requieren correcciones separadas: la
conversión de rutas de `MKDIR`/`RM` también quita el prefijo de `/tmpfile`;
`WRITE_AT` confía en que el cliente nativo limite `len` al buffer de 256 bytes;
`READ_AT` no continúa archivos del backend estático. El refactor los caracteriza,
sin declarar segura una longitud superior al buffer. `RM` tampoco implementa
la eliminación de directorios.

## Comprobación

Desde la raíz del repositorio:

```sh
just test-orch-unit
just test
ninja -C build sotOs-shell rootserver_image
```

La prueba host compila el módulo productivo con los headers IPC reales;
sustituye únicamente seL4, los accesores de backend y la emisión de trazas.
Las 295 referencias incluyen respuestas byte por byte, rutas, errores, pedidos
cortos, límites, orden de eventos y ausencia de efectos en operaciones ajenas.
No sustituyen el ensayo de la imagen reconstruida en QEMU ni la aceptación
integral del combo. Consultar el [registro del lote](../../docs/evidence/refactor-orch-fs-2026-09-06.md).
