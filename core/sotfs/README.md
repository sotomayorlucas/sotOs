# sotFS · estado orientado a grafos y trazabilidad

**No migrado en v0.1. Este directorio no contiene código.**

En sotOs, sotFS es un grafo tipado en memoria (inodos, aristas con nombre,
mapeos de bloques) cuyos cambios son reescrituras todo-o-nada, con un WAL de
registros con secuencia y CRC64 que además guarda eventos de procd, anomalías y
red sintética. Unas 3.500 líneas de núcleo sin llamadas al kernel.

Por qué no se trajo todavía:

- `graph.c` y `rewrite.c` incluyen `blkdev.h` (borrar un archivo libera
  bloques): el grafo no compila sin el dispositivo.
- Usan `sotos/string.h`, vendorizado de OpenBSD (ISC). Es compatible con MIT,
  pero hay que traerlo con su aviso.
- Los backends eran virtio-blk PCI con polling; acá corresponde `virtio_blk` de
  sDDF.
- `op_log.c` no es un log de operaciones (colapsa líneas repetidas de consola).
  La trazabilidad está en el WAL.

Plan (OPEN_PROBLEMS P-11). TODO(clementina).

1. Separar el grafo de la asignación de bloques con una interfaz, y traer
   grafo, reescrituras, WAL y CRC con sus pruebas de host.
2. Un PD `sotfs` detrás de `virtio_blk` de sDDF, conectado solo a
   `mercury_shadow` y `sotsh_orch`.
3. Usarlo para lo que hoy es una constante de build: la imagen del invitado de
   cada slot, la bitácora de Mercury y los hallazgos de Shadow Twin.

Mientras tanto no hay almacenamiento persistente: los eventos viven en anillos
en RAM y se pierden al apagar.
