# Figuras y capturas

| Carpeta | Contenido | Procedencia y uso |
| --- | --- | --- |
| [captures](captures/README.md) | Comparaciones atacante/operador, grabación SSH y grafos | El índice distingue las capturas de ejecuciones y las figuras representativas |
| `cine/` | Cinco capturas del framebuffer | [Storyboard](../operations/cinematic-storyboard.md); herramienta `tools/cine-capture.sh` |

Los archivos se trasladaron el 2026-09-06 sin volver a renderizar imágenes,
grabaciones ni grafos. El [manifiesto de traslados](../reference/relocations-2026-09-06.json)
conserva ruta original, destino y SHA-256 anterior al traslado. Para esos
artefactos el hash sigue siendo idéntico. Su mudanza no constituye una nueva
ejecución ni amplía el alcance de las pruebas que documentan.

Los generadores de `tools/captures/` escriben ahora en `docs/assets/captures/`.
Los SVG históricos conservan sus leyendas y el enlace anterior a su índice.
Las capturas de campañas y los logs crudos siguen en sus bundles de evidencia;
no se mezclan con las figuras para documentación.
