# Papers sotOs

El [paper principal reconciliado](../paper/sotos-paper-reconciled.md) describe
la propuesta general. Su [registro de reconciliación](../paper/RECONCILIATION.md)
identifica los borradores archivados y los derivados históricos.

Los nueve artículos de este directorio estudian componentes y verificación.
Conservan su fuente LaTeX, cuerpo en español y resumen bilingüe. Son
publicaciones distintas del principal, con sus propios alcances de evidencia.

| Publicación | Fuente editable | Salida y reproducción |
| --- | --- | --- |
| Paper principal | [Markdown reconciliado](../paper/sotos-paper-reconciled.md) | La generación editorial se organiza en R11; los DOCX antiguos son archivo |
| Serie sistema, seis artículos | `s1-*.tex` a `s6-*.tex` | PDF homónimos; `just papers` |
| Serie verificación, tres artículos | `p1-*.tex` a `p3-*.tex` | PDF homónimos; `just papers` |
| Informe de estado 2026-09-05 | `output/pdf/estado-sotos-2026-09-05.tex` | Entrega local fechada; resultado y fuentes en la [nota de mantenimiento](../evidence/maintenance-closure-2026-09-05.md) |

Los PDF versionados de estas series son entregas conservadas. La limpieza de
salidas no los elimina ni los convierte en nuevas mediciones.

## Serie SISTEMA (`s*`) — los componentes

| | Paper | Tesis |
|---|---|---|
| I | `s1-arquitectura-confinamiento` | Confinar **autoridad** es estructural y casi gratis en seL4; confinar **recursos** no es ninguna de las dos cosas, y ahí ocurre toda la ingeniería. |
| II | `s2-host-abi-linux` | La syscall como fallo. El costo está dominado por el microkernel (~99,7 %), así que la instrumentación de engaño es una **política**, no un gasto. |
| III | `s3-superficie-engano` | Diseñar hacia atrás desde el fingerprint: **imitar donde se mide, decir la verdad donde no**. |
| IV | `s4-plano-de-datos` | La disciplina productor-RW/consumidor-RO prohibió el control de flujo canónico. La solución —publicar en lo que uno produce— es un patrón reutilizable. |
| V | `s5-ilusion-de-sistema` | Dejar escribir sin dejar cambiar nada. Y la narrativa de persistencia que el código no implementa. |
| VI | `s6-registro-y-politica` | El producto es el registro. La diferencia entre **observación** y **evidencia** es la forma en que los datos salen. |

## Serie VERIFICACIÓN (`p*`) — el trabajo medido

| | Paper | Tesis |
|---|---|---|
| I | `p1-grafo-capabilities` | 116 delegaciones inventariadas. La invariante se cumple, y con más fuerza de la documentada. Ocho divergencias. |
| II | `p2-defectos-silenciosos` | Siete defectos. Ninguno hizo caer nada: todos eran silenciosos, y en un sistema de engaño el silencio es **mudo hacia adentro y ruidoso hacia afuera**. |
| III | `p3-cuando-el-instrumento-miente` | Once fallas del aparato contra siete del producto. Un falso FALLA cuesta una investigación; un falso PASA cuesta el defecto. |

## Los dos registros, y por qué no se mezclan

Las dos series hacen afirmaciones de fuerza distinta, y eso está declarado en el
método de cada paper:

- **`p*`** reporta trabajo **medido**. Cada cifra en negrita es una medición.
- **`s*`** describe **diseño**, respaldado por `archivo:línea`. Donde hay
  mediciones son del banco del propio proyecto y se citan como tales; donde una
  magnitud sólo vive en un comentario, se cita como reporte del equipo y no como
  resultado derivable del fuente.

Cada paper de sistema tiene su sección de *Amenazas a la validez* diciendo qué
no se ejecutó.

## Un hallazgo transversal

Las seis lecturas de sistema encontraron, cada una por su lado, **afirmaciones
del árbol que su propio código no sostiene**: un reclamo documentado como *O(1)*
que hace hasta 8192 syscalls, un W^X que es política de ABI y no propiedad del
hardware, una «frontera de fsync» que resuelve a `return 0`, un comentario que
describe una implementación que ya no existe, una cadena de integridad que no se
puede verificar sobre nada que el sistema exporte, y tres reglas de política que
no pueden dispararse.

No es prolijidad. En un sistema cuya propiedad de seguridad **no es local**, la
descripción es lo que alguien va a leer para juzgar si un cambio la rompe.

## Compilar

```
just papers        # los nueve, dos pasadas
```

Falla si quedan referencias sin resolver: un `\ref` roto deja `??` en el PDF y
**no** hace fallar la compilación — la misma clase de defecto silencioso que
documenta el Paper III de verificación.

Requiere `pdflatex` (MiKTeX en Windows; el árbol Fedora no tiene LaTeX).
Sobreescribible con `PDFLATEX=/ruta/a/pdflatex`.
