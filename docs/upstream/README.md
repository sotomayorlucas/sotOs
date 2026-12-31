# Reportes para upstream

Hallazgos sobre dependencias que aparecieron durante la migración. Los dos de
sDDF se enviaron el 2026-12-31, después de repetir la comprobación contra el
`main` de ese día (`94cdb7e`, del 2026-12-09) y contra `0.7.0` (`650ace5d`).

| Archivo | Proyecto | Qué | Estado |
|---|---|---|---|
| `sddf-virtio-net-version1.md` | au-ts/sddf | el driver virtio-net no negocia `VIRTIO_F_VERSION_1` | enviado: [issue #869](https://github.com/au-ts/sddf/issues/869) |
| `sddf-virtio-gpu-build.md` | au-ts/sddf | el driver virtio-gpu no compila desde `ff465ea2` | no se abrió un issue: el [PR #844](https://github.com/au-ts/sddf/pull/844) de upstream, todavía abierto, ya porta el driver al transporte nuevo. Se dejó un [comentario](https://github.com/au-ts/sddf/pull/844#issuecomment-8253349518) con nuestra confirmación y el dato del tamaño de cola en QEMU 11.1 |

Los archivos quedan como se redactaron. Del de virtio-gpu no se envió ni la
oferta de un PR (ya existe uno) ni los dos puntos menores del final.

También salió de la migración, y no es un defecto: libmodbus 3.1.10 acepta
pedidos Modbus/TCP con Protocol Identifier distinto de cero. MercuriOS v0.5 ya
lo había documentado; Shadow Twin lo reproduce en vivo. No se redactó un reporte
para libmodbus: habría que revisar primero si es un comportamiento conocido o
intencional del proyecto.
