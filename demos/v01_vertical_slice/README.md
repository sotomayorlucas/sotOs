# Corte vertical v0.1 · red → Mercury → sotBox

![Escritorio de sotOs](../../docs/img/v01_desktop.png)

## Correrlo

```sh
demos/v01_vertical_slice/run.sh        # construye y abre QEMU con ventana
demos/v01_vertical_slice/client.py     # en otra terminal: manda el tráfico
```

Hace falta `qemu-system-aarch64` (probado con 11.1; con `make ARCH=riscv64 run`, `qemu-system-riscv64`), `gcc`, `make`, `python3`,
`git`, `curl`, `flex` y `bison`. El resto (SDK de Microkit, compilador cruzado,
Rust, sDDF, libvmm, libmodbus) lo baja y verifica `third_party/fetch.sh`.

## Qué se ve

| Ventana | Marco | Qué es |
|---|---|---|
| `sotos-term` | verde azulado, "OPERADOR" | `sotsh`, con teclado real. Probá `help`, `caps`, `pd`, `mercury status`, `shadow log` |
| `slot0` | ámbar (hardening) o violeta (deception), "SOTBOX" | stdout de `modbus_server`: libmodbus 3.1.10 sin modificar, corriendo como proceso Linux en LucAs |
| `mercury-ui` | verde azulado | bitácora en vivo del gate y de Shadow Twin |
| `sot-launcher` | aparece con Super+Space | cambia perfil y atenuación, reinicia el slot |

Teclas del compositor (nunca llegan a un cliente): **Super+Tab** cambia el foco,
**Super+Space** muestra el lanzador, **Super+Esc** devuelve el foco al operador.

El marco y su etiqueta los dibuja el compositor a partir del canal por el que
llegó la ventana; lo que el programa dice de sí mismo aparece aparte, después
de "dice:".

## Qué demuestra y qué no

Demuestra, sobre seL4 sin modificar bajo Microkit, en QEMU:

1. Arranque hasta un escritorio con drivers de sDDF (virtio-gpu, virtio-net) y
   un driver virtio-input propio.
2. Una consola de operador cuya autoridad es exactamente los canales que le da
   el SDF.
3. Un binario Linux sin modificar cuyo único contacto con la red son cápsulas
   que Mercury ya validó; un pedido fuera de contrato no llega a ejecutarse.
4. Auditoría diferencial en vivo: Shadow Twin encuentra que libmodbus acepta
   mensajes que la norma Modbus/TCP no permite (Protocol ID ≠ 0).

No demuestra: verificación formal de nada de esto (ver
[ARCHITECTURE.md](../../docs/ARCHITECTURE.md), sección 6), ni rendimiento, ni
hardware real.

Desde v0.2 la misma imagen trae un segundo slot detrás de la misma frontera:
una nanoVM de sotHyper con un Linux entero, que atiende Modbus por otro puerto
(`client.py 25020`) y abre en el escritorio las ventanas de un cliente Wayland.
Esta demo sigue siendo la del slot 0.

La versión automática de esta demo es `tests/smoke_qemu.py`.
