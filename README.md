# sotOs "Clementina"

**Confinamiento semántico sobre seL4.** sotOs ejecuta código que no se puede
arreglar (legado, sin fuente, hostil) de modo que lo único que puede
intercambiar con el mundo son mensajes de un lenguaje escrito de antemano.

Combina dos cosas:

- **Aislamiento**: seL4 sin modificar, con [Microkit](https://github.com/seL4/microkit).
  Los caminos entre componentes son capacidades y salen de un archivo.
- **Mercury**, la frontera: contratos de protocolo (LangSec), cápsulas
  verificables y un auditor diferencial en vivo (*Shadow Twin*).

Hardening de código legado, deception y auditoría diferencial son perfiles de
esa misma arquitectura.

![Escritorio de sotOs v0.2 en QEMU](docs/img/v02_desktop.png)

En la captura, sobre seL4 en QEMU: la consola del operador (`sotsh`), un
servidor Modbus sobre libmodbus sin modificar corriendo como proceso Linux
dentro de un sotBox, el monitor de la frontera con lo que Mercury aceptó,
rechazó y contestó con señuelos, y abajo a la derecha y flotando, las dos
ventanas de un cliente Wayland que corre como proceso Linux en otro sotBox y
llega al compositor por `wayland_bridge`. El marco `SOTBOX` y el `dice:` los
pone el compositor; el cursor acaba de hacer clic en esa ventana.
([captura de v0.1](docs/img/v01_desktop.png))

## Estado

**v0.1.1.** Es un prototipo de investigación; "Clementina" es el nombre de la
futura 1.0 ([hoja de versiones](docs/ROADMAP.md)). Corre en QEMU `virt` aarch64.

| | |
|---|---|
| Funciona y se prueba en cada corrida | arranque, escritorio con teclado y puntero reales (foco por clic, arrastre, ventanas apiladas), red → Mercury → sotBox Linux, perfiles, atenuación, Shadow Twin, un cliente Wayland de socket dentro de un sotBox; y, en un perfil aparte, red → Mercury → nanoVM Linux (sotHyper) |
| Funciona pero no está integrado al escritorio | sotHyper: el slot nanoVM detrás de Mercury vive en `system/clementina_nanovm.system`, sin pantalla ni Shadow Twin ([límites](execution/sothyper/README.md)) |
| No migrado | daVE (ABI de Windows), sotFS, deception avanzada, gestión de flotas |
| Verificación formal | **ninguna** de este código, y la configuración de seL4 que usa Microkit todavía no hereda la prueba. Ver [ARCHITECTURE.md §6](docs/ARCHITECTURE.md) |

Clementina unifica dos proyectos anteriores: el **sotOs** previo (confinamiento
y deception sobre un kernel propio, que acá se abandona; su árbol completo está
en el tag `archive/pre-clementina` de este repositorio) y **MercuriOS**
(contratos de frontera y Shadow Twin, un proyecto externo a este repositorio). Qué vino de cada uno, qué se descartó y
qué falta: [MIGRATION_REPORT.md](docs/MIGRATION_REPORT.md).

## Probarlo

```sh
third_party/fetch.sh                  # baja y verifica lo pinneado (~2 GB en disco)
make -j"$(nproc)"                     # build/loader.img
make run                              # QEMU con ventana
demos/v01_vertical_slice/client.py    # en otra terminal: tráfico Modbus de prueba
```

Hace falta `qemu-system-aarch64`, `qemu-aarch64`, `gcc`, `make`, `python3`,
`git`, `curl`, `flex` y `bison`. No hace falta root.

Teclas: **Super+Tab** cambia el foco, **Super+Space** abre el lanzador,
**Super+Esc** vuelve al operador. Con el puntero: un clic da el foco y trae la
ventana al frente, y la barra de título la arrastra. En `sotsh`: `help`,
`caps`, `pd`, `mercury status`, `shadow log`, `slot 1 status`.

```sh
make test          # todo: invariantes, host, langsec, nanoVM, y corte vertical y escritorio en QEMU
make test-quick    # sin langsec ni nanoVM
make run-nanovm    # sotHyper detrás de Mercury: sotsh por el serie, Modbus en 127.0.0.1:15020
```

## El sistema

```
 red ── drivers sDDF ── net_stack (lwIP) ──► mercury_gate ──► lucas_slot_0 ── sotbox_0
        (no confiables)                        │   ▲             (ABI Linux)    (el programa)
                                           tap ▼   │ control
                                     mercury_shadow │
                                      └─ gemelo     │
 teclado ─► compositor ◄─ ventanas    sotos_term ◄─► sotsh_orch ◄─ sot_launcher
 puntero ─►   │    ▲                                  mercury_ui (solo lectura)
 pantalla ◄───┘    └─ lucas_slot_1 (wayland_bridge) ── sotbox_1 (cliente Wayland, sin red)
```

21 *protection domains*. Un sotBox no tiene canales: solo puede hacer llamadas
al sistema, que atiende su servidor de ABI, y ese servidor solo habla con la
red a través de `mercury_gate`. [tests/check_sdf.py](tests/check_sdf.py)
comprueba esa propiedad sobre el mismo archivo que Microkit usa para armar el
sistema.

## Por dónde entrar

| Si te interesa | Empezá por |
|---|---|
| La idea y el modelo de amenazas | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| Un problema para un TP o una tesis | [docs/OPEN_PROBLEMS.md](docs/OPEN_PROBLEMS.md) |
| Qué viene y en qué orden | [docs/ROADMAP.md](docs/ROADMAP.md) |
| La topología | [system/clementina.system](system/clementina.system) |
| Contratos de protocolo | [mercury/langsec/](mercury/langsec/) |
| Correr Linux sin Linux | [execution/lucas/](execution/lucas/) |
| Un escritorio sobre Microkit + sDDF | [userland/](userland/README.md), [core/ipc_contracts/include/sot/wl.h](core/ipc_contracts/include/sot/wl.h) |
| Ventanas de un programa Linux confinado | [userland/wayland_bridge/](userland/wayland_bridge/README.md) |
| Cómo se escribe código acá | [docs/CODE_STYLE.md](docs/CODE_STYLE.md) |

Cada PD vive en su directorio y depende de los demás solo por los contratos de
`core/ipc_contracts/`, así que se puede tomar uno sin entender el resto.

## Licencia

MIT, Copyright (c) 2026 BASE4 Security, incluido lo heredado de sotOs y de
MercuriOS. seL4 es GPL-2.0-only y no se distribuye ni se modifica acá. Detalle
por componente y por dependencia en [LICENSE](LICENSE).
