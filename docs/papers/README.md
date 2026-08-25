# Serie de papers sotOs

Tres papers sobre el período de verificación y endurecimiento de agosto de 2026.
Cuerpo en español, resumen bilingüe (patrón JAIIO), igual que
`docs/paper/sotos-paper-draft.md`, del que son complemento y no reemplazo.

| | Paper | Qué sostiene |
|---|---|---|
| I | `p1-grafo-capabilities` | El inventario de 116 delegaciones, la invariante productor-RW/consumidor-RO (que se cumple con más fuerza de la documentada), y ocho lugares donde el grafo no dice lo que el sistema afirma. |
| II | `p2-defectos-silenciosos` | Siete defectos corregidos. Ninguno hizo caer nada; todos eran silenciosos, y en un sistema de engaño el silencio es el peor modo de falla. Incluye un control: un caso idéntico que resultó ser fidelidad. |
| III | `p3-cuando-el-instrumento-miente` | Once fallas del aparato de verificación contra siete del producto, y por qué todas se leían como resultados sobre el producto. |

## Compilar

```
just papers          # los tres, dos pasadas, y falla si quedan \ref sin resolver
```

Requiere `pdflatex` (MiKTeX en Windows — el árbol de Fedora no tiene LaTeX).
Sobreescribible con `PDFLATEX=/ruta/a/pdflatex`.

## Nota sobre las cifras

Todo número marcado en negrita en los papers es una medición, no un argumento.
Las afirmaciones obtenidas leyendo el código y no ejecutándolo están declaradas
como tales en la sección de método o de amenazas a la validez de cada paper.
