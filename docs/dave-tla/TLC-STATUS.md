# TLC · estado de verificación de daVE

## HandleTable.tla

**Estado: ✓ verificada**

- Config: `Rights={r1,r2,g1}, Generic={g1}, Objects={o1,o2}, MaxHandles=3`
- Resultado: 15.117.049 estados generados · 2.517.504 distintos · profundidad 19 · 40 s
- Invariantes: `TypeOK`, `NoEscalation`, `NoEscalationTransitive`, `NoRawGeneric`
- Propiedad temporal: `AccessNeverGrows`
- Sin violaciones.

El modelo es chico a propósito. Con 3 handles y 3 derechos el espacio se
recorre **entero**, y eso da una respuesta en vez de una muestra. La propiedad
no depende del tamaño: si una cadena de 3 no puede escalar, una de 300 tampoco,
porque cada paso es una intersección.

### Lo que encontró, que no era un error de sintaxis

La primera versión de la spec se colgó con `StackOverflowError` recorriendo la
cadena de ancestros. La causa es un **defecto de diseño real**, no del modelo:

> Un valor de handle se **recicla** cuando su ranura se libera, así que usarlo
> como referencia duradera crea ciclos.

La secuencia tiene cuatro pasos: crear `h1`, duplicar a `h2`, **cerrar `h1`**,
duplicar `h2` hacia la ranura libre de `h1`. Queda `parent(h1)=h2` con
`parent(h2)=h1`.

Es la misma clase de defecto que la sesión de lucAs pagó varias veces —una
identidad reutilizable guardada como si fuera estable: el registro de mapeos
indexado por pid, el cursor de directorio contando registros en vez de ranuras.

El arreglo son **generaciones por ranura**, en la spec y en
`dave/handle/handle_table.c` a la vez. Una referencia a una ranura reusada ya
no resuelve y la cadena se corta en vez de morderse la cola.

El código C nunca se colgó con esto —su invariante era de un solo nivel— así
que el defecto habría quedado latente hasta que algo recorriera la cadena
completa: la telemetría de procedencia, que es justo lo que el goal pide.

## Cómo correrla

```
just tlc-dave          # o: TLA_DIR=docs/dave-tla bash tools/tlc.sh HandleTable.cfg HandleTable.tla
```

`tools/tlc.sh` acepta el directorio por `TLA_DIR` · tener dos copias del script
para dos carpetas sería el defecto de siempre, dos caminos para un hecho.
