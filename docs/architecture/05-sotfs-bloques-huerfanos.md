# sotFS · bloques sin dueño después de una caída · diseño

Estado al 2026-12-19. Corresponde al marcador `TODO(sotfs-session):` de
`src/lucas/backends_sotfs.c`.

## El problema, corregido

El marcador decía: «anotar en el WAL la liberación de una sesión como una unidad, para que
una caída a mitad de la desconexión se reproduzca consistente». Leído el código, **eso no es
lo que falta**:

- Lo que una sesión de tier 2 crea y escribe en sotFS **no se anota en el WAL**, a propósito
  (`backends_sotfs.c`, el comentario del sitio de creación): si se anotara, un reinicio lo
  resucitaría como archivo base, sin dueño y a la vista del operador.
- Por eso el grafo que el arranque reconstruye desde el WAL nunca contiene archivos de sesión.
  Da igual si la caída fue antes, durante o después de `lucas_sotfs_session_reap`: el grafo
  queda consistente sin anotar nada.

Lo que una caída sí deja es otra cosa. El **mapa de bits de bloques** del disco persiste
(`blkdev.c` lo relee al montar), y los datos de los archivos de sesión ocupan bloques de ese
mapa. Tras una caída con una sesión abierta, esos bits siguen marcados y ningún registro dice
de quién eran. Nadie los puede liberar: lo único que los nombraba era el grafo en memoria.

El mismo hueco tiene otras dos entradas, que el código ya conoce:

- Un mapeo de bloques que no logra reengancharse en la reproducción (`apply FAILED`) deja sus
  bloques marcados y sin dueño.
- Un borrado que no se anotó deja el bloque marcado si el archivo no vuelve.

## Qué hay ahora

- La línea de arranque `[sotfs] blkdev · post-init · used=… live=… orphaned=… aliased=…`
  existía y daba la cuenta por resta (`used − live`).
- Desde este corte la cuenta se hace bloque por bloque (`sotfs_blk_audit_begin`,
  `_claim`, `_orphans` en `blkdev.c`, con prueba de host y mutante en `just test-blkdev-unit`)
  y la línea añade los primeros identificadores sin dueño. La resta no podía nombrar un
  bloque, y un par de mapeos con alias le escondía un huérfano.
- Medido en un arranque de la imagen de desarrollo con una sesión SSH: `used=212 live=211
  orphaned=1`, el bloque 212.

No se libera nada todavía.

## Por qué no liberar sin más

Liberar al arrancar todo bit que el grafo no reclama parece inocuo y no lo es:

1. **Un mapeo que falló hoy puede reengancharse mañana.** El registro de bloques sigue en el
   WAL. Si se libera su bloque y otro archivo lo toma, el arranque siguiente encuentra el
   registro viejo apuntando a un bloque que ahora es de otro. La regla de «nunca alias»
   (`graph.c`) lo rechaza si el nuevo dueño sigue ahí; si el nuevo dueño se borró entretanto,
   el registro viejo se reengancha a un bloque con **contenido ajeno**. Eso es mostrarle a un
   archivo los datos de otro.
2. **El momento importa.** El arranque reinstala fixtures después de la reproducción; un
   bloque puede no tener dueño después de la reproducción y tenerlo después de la instalación.
3. **Liberar es irreversible** y la cuenta de fallos de reproducción varía entre arranques
   (el código cita entre un 5 % y un 55 % de registros en algunas imágenes).

## Diseño

Recuperar solo lo que se puede demostrar que no es de nadie.

**Regla.** Un bloque marcado se libera al arrancar si y solo si:

- ningún mapeo del grafo lo reclama después de la instalación de fixtures, **y**
- ningún registro de bloques **presente en el WAL** lo nombra, se haya podido aplicar o no.

La segunda condición es la que cierra el riesgo 1: un bloque que el WAL todavía nombra no se
toca, aunque hoy no tenga dueño. Lo que queda son exactamente los bloques que ningún registro
conoce: los de archivos de sesión, y los de archivos cuyo historial ya se compactó.

**Cómo.** La reproducción ya recorre todos los registros. Durante ese recorrido se reclama en
la auditoría cada bloque que un registro de bloques nombra, se aplique o no. Después de la
instalación de fixtures se reclaman los del grafo. Lo que sigue marcado y sin reclamar se
libera, se vuelca el mapa, y se imprime cuántos y los primeros.

**Compactación.** La compactación reescribe el WAL desde el grafo. Un registro que no se pudo
aplicar desaparece ahí, y con él la única mención de su bloque: en el arranque siguiente ese
bloque pasa a ser recuperable. Es correcto (el archivo ya no existe en ningún sitio), pero hay
que escribirlo en la prueba para que no sorprenda.

**Qué no cambia.** El formato del WAL y el del mapa de bits. No hay registro nuevo.

## Pasos

### B1 · Contar por separado lo que el WAL todavía nombra

La auditoría distingue dos clases de bloques sin dueño: «nombrado por el WAL» y «de nadie».
Solo se imprime. Sirve para saber, en imágenes reales, cuánto recuperaría la regla.

- Hecho cuando: la línea de arranque da las dos cifras; prueba de host con un registro que
  falla al aplicarse (su bloque cuenta como nombrado) y un bloque que nadie nombra.

### B2 · Prueba de caída con sesión abierta

Gate de arranque: abrir una sesión de tier 2, escribir un archivo de varios bloques, matar
QEMU sin desconectar, arrancar otra vez sobre la misma imagen.

- Hecho cuando: el segundo arranque reporta como «de nadie» al menos los bloques de ese
  archivo, y el archivo no existe en el grafo. Hoy esto debería verse ya con B1; el gate lo
  deja fijado.

### B3 · Liberar los «de nadie»

- Hecho cuando: en el gate de B2, el tercer arranque hereda un `used` menor en exactamente esa
  cantidad; `tools/heap-leak-gate.sh` sigue pasando; el mutante que libera también los
  nombrados por el WAL es detectado por una prueba que provoca un fallo de reenganche y
  comprueba que su bloque sobrevive.
- Riesgo: alto. Es la única parte que escribe en disco. No entra en un turno desatendido sin
  B1 y B2 medidos en imágenes reales.

## Relación con M-BLK

Ninguna directa. M-BLK es la causa de un plazo agotado en una escritura de virtio-blk; esto es
contabilidad de bloques. Comparten una consecuencia: los dos se investigan mejor con caídas
provocadas, y el gate de B2 es el primero que mata QEMU a mitad de una escritura.
