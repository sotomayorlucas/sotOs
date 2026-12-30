# Reportes para upstream (borradores, sin enviar)

Hallazgos sobre dependencias que aparecieron durante la migración. Son
borradores listos para pegar como issue; **ninguno se envió**. Antes de
enviarlos conviene repetir la comprobación contra el `main` del día.

| Archivo | Proyecto | Qué |
|---|---|---|
| `sddf-virtio-gpu-build.md` | au-ts/sddf | el driver virtio-gpu no compila desde `ff465ea2` |
| `sddf-virtio-net-version1.md` | au-ts/sddf | el driver virtio-net no negocia `VIRTIO_F_VERSION_1` |

Comprobados por última vez el 2026-12-30 contra `0.7.0` (`650ace5d`) y `main`
(`94cdb7e3`, del 2026-12-09).

También salió de la migración, y no es un defecto: libmodbus 3.1.10 acepta
pedidos Modbus/TCP con Protocol Identifier distinto de cero. MercuriOS v0.5 ya
lo había documentado; Shadow Twin lo reproduce en vivo. No se redactó un reporte
para libmodbus: habría que revisar primero si es un comportamiento conocido o
intencional del proyecto.
