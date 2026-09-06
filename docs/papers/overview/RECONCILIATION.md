# Relación entre los borradores de sotOs

Fecha: 2026-09-05.

La fuente editable canónica es [sotos-paper.md](sotos-paper.md). Los originales se conservan para comparación e historial:

| Original | Último commit del cuerpo al reconciliar | SHA-256 antes de añadir la nota de archivo |
| --- | --- | --- |
| [docs/paper-sotos-draft.md](../archive/legacy-drafts/paper-sotos-draft.md) | `58e1dc4`, 2026-08-27 | `4c2b5f6919ac3d0a735bbe8dc38fa5eedf1a0733174bd5743860550fe569ebbf` |
| [docs/paper/sotos-paper-draft.md](../archive/legacy-drafts/sotos-paper-draft.md) | `e7667b5`, 2026-06-30 | `e257a89069532f2029702cd5f964893d2645d404d88618e66775748aec0ccdb5` |

No se eligió el documento más nuevo como autoridad de todos los resultados. Wine usa `docs/wine-spike.md`; recon conserva el resultado T3 retenido (7/30) y distingue los fixes posteriores; endurance conserva la hora de relanzamientos y el uptime máximo de 143 segundos. El costo de reclaim incluye la limpieza complementaria. La tabla vDSO se mantiene como antecedente histórico del banco, pendiente de bundle preciso antes de envío.

Se retiraron del canónico las afirmaciones de verificación global, TCB reducida universalmente al kernel, compatibilidad Windows general e indistinguibilidad completa. Se explicita la responsabilidad de servicios privilegiados y las modificaciones de entrada de syscall de seL4.

Los cuerpos originales no se reescribieron: sólo llevan una nota inicial apuntando al canónico. `docs/paper-sotos-draft.docx`, `docs/paper-sotos-draft.updated.docx` y `docs/paper-sotos-draft-final.docx` siguen siendo derivados históricos, no tres fuentes paralelas a mantener. Si se necesita una nueva entrega DOCX/PDF académica, debe generarse desde el canónico después de congelar evidencia y verificar bibliografía. El informe de estado solicitado es un artefacto distinto, en `output/pdf/estado-sotos-2026-09-05.{tex,pdf}`.

Las series `docs/papers/s*.tex` y `docs/papers/p*.tex` son artículos de componentes y verificación. Conservan su alcance y no se sustituyen por esta reconciliación.

El 2026-09-06 se reunió el principal en `docs/papers/overview/` y los cinco
archivos históricos en [archive/legacy-drafts](../archive/README.md). Las rutas
originales de la tabla y del párrafo de derivados identifican su procedencia;
el [manifiesto de traslados](../../reference/relocations-2026-09-06.json) registra
sus destinos actuales y SHA-256. Los borradores archivados conservan sus bytes.
