---
tipo: referencia
area: referencia
tags: [referencia, indice]
estado: completo
---

# Índice de código

Tabla dinámica de todas las notas del vault, generada por **Dataview**. Agrupa por `area` y `tipo`.

> [!note] Requiere Dataview
> Este bloque se renderiza solo si tenés el plugin de comunidad **Dataview** habilitado (Ajustes → Plugins de comunidad → instalar "Dataview").

```dataview
TABLE tipo, estado
FROM "01 Introduccion" OR "02 Arquitectura" OR "03 Nucleo" OR "04 LucAs" OR "05 sotfs" OR "06 Red" OR "07 Consola" OR "08 daVE" OR "09 Validacion" OR "10 Referencias" OR "11 Formal" OR "12 Desarrollo"
SORT file.folder ASC, file.name ASC
```

## Por área

```dataview
TABLE length(rows) AS "notas"
FROM "01 Introduccion" OR "02 Arquitectura" OR "03 Nucleo" OR "04 LucAs" OR "05 sotfs" OR "06 Red" OR "07 Consola" OR "08 daVE" OR "09 Validacion" OR "10 Referencias" OR "11 Formal" OR "12 Desarrollo"
GROUP BY area
```

## Mapa estático (por si Dataview no está)

Ver [[Home]] para el mapa completo por sección.
