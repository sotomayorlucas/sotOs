# Pruebas del repositorio

Las pruebas host organizadas viven en [`host/`](host/README.md). Se ejecutan
contra fuentes productivas o artefactos identificados; una prueba host no
equivale a arrancar sotOs ni a repetir el experimento de un reporte.

```sh
just test
```

Este comando conserva su batería de 50 suites. Hay comprobaciones adicionales
con comandos propios, descritas en el [inventario de gates](../docs/gate-inventory.md).

La migración está en curso: los programas guest y varios tests C todavía viven
en `src/test/`; los gates que arrancan QEMU siguen en `tools/` y `scripts/`.
Los dos tests C sueltos de este directorio conservan por ahora su compilación
manual documentada. No se debe ejecutar recursivamente todo `src/test/` como
si fueran pruebas del host: también contiene binarios y bibliotecas guest.
