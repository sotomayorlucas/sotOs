# sotHyper · nanoVMs con VMM en espacio de usuario (Nivel 3)

Para cargas que la capa de ABI no alcanza: un kernel invitado entero.

## Qué cambió respecto de sotOs

En sotOs, sotHyper era un módulo VMX/SVM de ring 0 dentro de sotKernel (unas
3.000 líneas) más un VMM con modelo de dispositivos de PC (7.288 líneas). No se
trajo nada de eso. Acá:

- El kernel es seL4 sin modificar, en EL2. Le da a un PD un vCPU y una tabla de
  traducción de etapa 2.
- El VMM (`vmm.c`) es un PD común que usa [libvmm](https://github.com/au-ts/libvmm).
- Cada acceso del invitado a algo no mapeado es una falta que llega a
  `fault()`. Ahí se emula, y ahí se cuelga la introspección.

## Estado en v0.1

```sh
make run-nanovm     # Linux 7.1 de referencia de libvmm, hasta "buildroot login:"
```

Lo prueba `tests/smoke_nanovm.py`. Es un perfil aparte
(`system/profiles/nanovm.system`), no parte del escritorio.

Lo que **no** es todavía:

- No es un slot confinado. El invitado tiene mapeado el UART de la plataforma,
  que es el de depuración de seL4.
- No tiene red. No hay bypass de Mercury porque no hay NIC, pero tampoco hay
  camino a través de Mercury.
- No tiene pantalla.
- `sotsh` no lo controla.

## Contratos para v0.2

Todo lo que sigue es diseño, no código. TODO(clementina).

**Red.** El invitado ve una NIC virtio-net emulada por libvmm
(`src/virtio/net.c`). El backend de esa NIC no se conecta al pipeline de sDDF:
se conecta a un terminador TCP propio del slot y de ahí a `mercury_gate` por
`sot/stream.h`, igual que `net_stack`. El invitado conserva su pila TCP/IP; lo
que cruza la frontera son mensajes. Dónde vive ese terminador y qué hacer con
el tráfico que no es TCP es el problema abierto P-09.

**Consola.** virtio-console de libvmm hacia un `sot/ring.h`, que el VMM dibuja
en su ventana con `libsotui/vt`, como hace LucAs. Se retira el UART.

**Pantalla.** Ver `userland/wayland_bridge/README.md`.

**Control.** `sot/ctl.h`: `STATUS`, `SLOT_START`, `SLOT_STOP`, como un slot
LucAs. El alias `vmm0` ya está reservado en `core/orch/orch.c`.

**Introspección.** En `fault()`, antes de `fault_handle()`: registrar accesos a
MMIO y, con la RAM del invitado mapeada en el VMM, leer estructuras del kernel
invitado. Sin agente adentro, como proponía el ADR 0009 de sotOs.
