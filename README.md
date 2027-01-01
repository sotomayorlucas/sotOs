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
esa misma arquitectura. Lo que la frontera ve y lo que el auditor encuentra
queda en disco (sotFS, y dentro de él sotDB: un almacén transaccional con
punteros Merkle) y sobrevive a un reinicio. La frontera no está hecha a
medida de un protocolo: gobierna Modbus/TCP, DNP3, RESP (el de Redis) y, desde
v1.3, un subconjunto estricto de HTTP/1.1, a la vez, cada uno con su contrato,
su atenuación, sus señuelos y, si le hace falta, su máquina de sesión. Y lo que
pasa queda en un solo registro, **sotTrace**: numerado, encadenado, guardado en
sotDB y exportable como un paquete firmado que se comprueba fuera del sistema.

![Escritorio de sotOs 1.2 en QEMU](docs/img/v12_desktop.png)

En la captura (v1.2, sobre seL4 en QEMU), el escritorio del operador con cinco
slots detrás de la misma frontera. La ventana negra con borde ámbar es `havoc`,
una terminal de Alpine sin modificar que corre dentro de un Linux entero, en la
nanoVM del slot 1: tiene el teclado (la barra de arriba dice `foco: SOTBOX
slot1`) y acaba de correr `uname -a` y `ls /`. Debajo está `swayimg`, un visor
de imágenes del mismo invitado. Detrás, a la izquierda, la consola del operador
(`sotsh`), desde donde se abrieron los dos. A la derecha, de arriba hacia abajo:
el slot 0, un servidor Modbus sobre libmodbus sin modificar corriendo como
proceso Linux sobre LucAs; el monitor de la frontera, con lo que Mercury aceptó
y rechazó, los señuelos por clase y la atenuación de cada slot; una ventana de
un cliente Wayland del slot 1; y el slot 2, una estación remota DNP3 sobre
opendnp3 sin modificar. Los slots 3 (RESP) y 4 (un programa de Windows) no
tienen ventana. Los marcos `SOTBOX slotN | … | …` y el `dice:` los pone
`z_core`, no el programa: un programa elige su título, no de quién dice ser.
(Capturas anteriores: [v0.4](docs/img/v04_desktop.png), [v0.3](docs/img/v03_desktop.png),
[v0.2](docs/img/v02_desktop.png), [v0.1](docs/img/v01_desktop.png).)

El sistema entero, con diagramas, también está en un PDF:
[docs/architecture/sotos-arquitectura.pdf](docs/architecture/sotos-arquitectura.pdf).

## Estado

**v1.5.0.** Es un prototipo de investigación; "Clementina" es el nombre de la
serie 1 ([hoja de versiones](docs/ROADMAP.md); qué promete no cambiar, en
[COMPATIBILITY.md](docs/COMPATIBILITY.md)). Corre en QEMU `virt`, en
dos arquitecturas desde el mismo árbol: aarch64 y, desde v0.5, RISC-V de 64
bits (`rv64gc`). La de RISC-V es el mismo sistema sin los slots 1 y 4: ahí no hay
sotHyper, porque lo que usa para virtualizar todavía no existe para esa
arquitectura ([dónde está cada diferencia](docs/ARCHITECTURE.md), sección 9).

| | |
|---|---|
| Funciona y se prueba en cada corrida | arranque; escritorio con teclado y puntero reales (foco por clic, arrastre, ventanas apiladas; desde v1.4 tres repartos del mosaico y ventanas que cambian de tamaño, con atajos o arrastrando un borde); siete slots a la vez detrás de `mercury_gate`, cada uno con su puerto, su protocolo, su clave de firma, su atenuación y su cupo de conexiones: red → Mercury → proceso Linux sobre LucAs (Modbus/TCP), red → Mercury → Linux entero en una nanoVM de sotHyper (Modbus/TCP) y red → Mercury → otro proceso sobre LucAs (DNP3, con opendnp3 sin modificar), otro más (RESP, el protocolo de Redis), un ejecutable de consola de Windows ARM64 sobre dAVE y, desde v1.3, un servidor HTTP/1.1 detrás de un contrato estricto (lo que se puede leer de dos maneras no pasa; en solo lectura, de seis métodos pasan dos); desde v1.3 también sotTrace: `trace tail`, `trace slot <n>` y `trace export` en `sotsh`, con el paquete verificado afuera por `tools/verify_forensic_bundle.py`, y en deception lo que manda quien recibe un señuelo queda entero en ese paquete; desde v1.4, un micro-servicio HTTP de Windows (`httpd.exe`, PE32+ ARM64) sobre dAVE, con gemelo de Shadow Twin, y la nanoVM como puesto desechable (`nano`, `htop`, `ss`; `slot 1 reset` la devuelve a su imagen); desde v1.5, **sotWeb**, un panel web del operador servido por un PD aislado (`sot_web`): los slots, la frontera, sotTrace en vivo y el mapa de capacidades sacado del SDF, con cinco acciones de un clic que ejecuta la consola del operador y no el panel, y el paquete forense para bajar; cerrado hasta que el operador pide el token en `sotsh`; perfiles, con señuelos por slot en deception; desde v1.2, dos slots marcados como señuelo que por la red se muestran como otro equipo (TTL, ventana y opciones TCP, demora de las respuestas) mientras los de producción salen tal cual; Shadow Twin sobre los tres slots LucAs, con un gemelo cada uno y watchdog; la bitácora de la frontera y los `.mrepro` de Shadow Twin, de los dos protocolos, persistidos en un disco virtio-blk y leídos después de reiniciar; desde v0.6 los `.mrepro` y los blobs viven en **sotDB** (B-Tree copy-on-write con SHA-256 por página, dentro de `sotfs`), con `fs snapshot` y `fs verify`, y se prueba matando a QEMU a mitad de una escritura, cambiando un bit y volviendo atrás un superbloque; un cliente Wayland dentro de la nanoVM con sus ventanas en el escritorio, y desde v0.9 dos programas de Linux de verdad al mismo tiempo (la terminal `havoc` y el visor `swayimg`, de Alpine, sin modificar); evidencia que sale firmada y numerada (`fs export`) y programas firmados que entran por sotDB (`slot 3 load`) |
| Funciona con límites que conviene leer antes | **DNP3**: un fragmento por trama; sin reensamblado ni respuestas no solicitadas; un `OPERATE` pasa solo después de su `SELECT` confirmado, sin plazo (el gate no tiene reloj), y los objetos son opacos para el contrato. Los CRC-16 no están en el contrato: los comprueba una etapa escrita a mano ([qué es generado y qué no](docs/ARCHITECTURE.md), sección 3.9). **sotFS**: una bitácora de solo agregar con CRC64, no un sistema de archivos; nada está firmado y el orquestador todavía no carga nada desde el disco ([límites](core/sotfs/README.md)). **Deception**: tablas de señuelos sin estado entre pedidos ([qué contesta y qué no](mercury/gate/decoy.h)); la huella de red de un slot señuelo imita lo básico y no resiste una batería completa de sondas ([qué cubre y qué no](docs/ARCHITECTURE.md), secciones 3.16 y 6). Las ventanas de la nanoVM: un cliente Wayland de socket, no GTK ni SDL, y los píxeles cruzan una consola virtio ([límites](userland/wayland_bridge/README.md)). El VMM de sotHyper se asume comprometible por su invitado y queda fuera del TCB; reiniciar la nanoVM con conexiones entrando no es confiable ([detalle](execution/sothyper/README.md)). **sotWeb**: va por HTTP en claro, con un token por arranque que vale lo que valga la clave de `sotfs`; es para una red de administración. Un `sot_web` comprometido puede pedir sus cinco acciones sin token, y nada más ([qué puede y qué no](docs/ARCHITECTURE.md), secciones 3.19, 5 y 6) |
| En RISC-V (`make ARCH=riscv64`) | lo de la primera fila **menos el slot 1 y todo lo que depende de él** (la nanoVM, su cliente Wayland, arrastre y apilado de sus ventanas): arranque, escritorio con teclado y puntero, red, los tres slots LucAs con Modbus/TCP, DNP3 y RESP y sus invitados `riscv64` en las mismas 17 llamadas, Shadow Twin con sus tres gemelos y su watchdog, cupos, y la persistencia entre arranques. Se prueba con la misma batería; lo que falta sale informado como omitido. Solo en QEMU: ningún hardware |
| No migrado | el daVE del sotOs anterior (dAVE, el de v0.9, se escribió de nuevo y es mucho más chico), el grafo de sotFS del sotOs anterior, deception con personas y red sintética, gestión de flotas |
| Verificación acotada (`make verify`) | desde v0.7, con CBMC y Kani: la etapa de enlace de DNP3 para todas las tramas posibles, los anillos entre PDs con el otro extremo hostil, las cápsulas (con la criptografía abstraída) y partes del motor de sotDB. Dice cosas sobre **todas** las entradas dentro de unas cotas, y nada fuera de ellas. Qué, con qué cotas y qué queda afuera: [ARCHITECTURE.md §6](docs/ARCHITECTURE.md) |
| Verificación formal | **ninguna** de este código, y la configuración de seL4 que usa Microkit no hereda la prueba en ninguna de las dos arquitecturas: en RISC-V, donde está más cerca, por cuatro razones que no dependen de este repositorio. Ver [ARCHITECTURE.md §6](docs/ARCHITECTURE.md) |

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
demos/v01_vertical_slice/client.py    # en otra terminal: tráfico Modbus de prueba al slot 0
demos/v01_vertical_slice/client.py 25020   # lo mismo al slot 1 (la nanoVM), unos segundos después
python3 tests/dnp3_test_frames.py     # las tramas DNP3 de las pruebas, en hexadecimal, para mandarle al slot 2
```

`make run` publica el puerto del slot 0 (`:502`) en `127.0.0.1:15020`, el del
slot 1 (`:5020`) en `127.0.0.1:25020` y el del slot 2 (`:20000`, DNP3) en
`127.0.0.1:35020`, el del slot 3 (`:6379`, RESP) en `127.0.0.1:45020`, el del
slot 4 (`:5030`, el programa de Windows) en `127.0.0.1:55020` y el del slot 5
(`:8080`, HTTP) en `127.0.0.1:58080`: `curl http://127.0.0.1:58080/` le habla al
servidor de notas a través de la frontera. El del slot 6 (`:8081`, el mismo
servicio como programa de Windows) queda en `127.0.0.1:58081`. El panel web
del operador (`:9090`) queda en `http://127.0.0.1:59090/`: está cerrado hasta
que se escribe `web token` en `sotsh`, que muestra el token para entrar
([userland/sotweb/](userland/sotweb/README.md)). La nanoVM tarda
unos diez segundos en arrancar su Linux; hasta entonces el slot 1 corta las conexiones. El disco de
sotFS es `build/sotfs.img` (16 MiB, se crea en blanco la primera vez y se
conserva entre corridas; `make clean` lo borra). Un disco escrito por v0.5 o
anterior no se monta ni se toca: v0.6 cambió el formato
([core/sotfs/](core/sotfs/README.md)).

Hace falta `qemu-system-aarch64`, `qemu-aarch64`, `gcc`, `make`, `python3`,
`git`, `curl`, `flex` y `bison`. No hace falta root.

Para RISC-V, lo mismo con `ARCH=riscv64` (hace falta `qemu-system-riscv64` y
`qemu-riscv64`; el compilador lo baja `third_party/fetch.sh`):

```sh
make ARCH=riscv64 -j"$(nproc)"        # build/riscv64/loader.img
make ARCH=riscv64 run                 # QEMU con ventana; los mismos puertos, sin el slot 1
make ARCH=riscv64 test                # la misma batería, sobre QEMU RISC-V
```

Teclas: **Super+Tab** cambia el foco, **Super+Space** abre el lanzador,
**Super+Esc** vuelve al operador, **Super+1..4** cambia de escritorio (con Shift,
manda la ventana), **Super+Enter** autoriza un pegado entre dominios. Con el puntero: un clic da el foco y trae la
ventana al frente, y la barra de título la arrastra. En `sotsh`: `help`,
`caps`, `pd`, `slots`, `mercury status`, `mercury attenuate slot1 ro`,
`mercury attenuate slot2 ro` (en DNP3: solo `READ` y `CONFIRM`),
`slot 1 console`, `shadow status`, `shadow log`, `fs status`, `fs log`,
`fs mrepro`, `fs export`, `slot 3 load <blob>`.

Los dos programas de Linux de verdad se abren desde la consola de la nanoVM,
escribiendo en `sotsh`:

```
slot 1 send root
slot 1 send ventana terminal &
slot 1 send ventana visor &
```

La evidencia sale por el serie, que con `make run` es la terminal, y se
comprueba afuera:

```sh
make run | tee registro.txt          # y en sotsh: fs export
tools/verify_evidence.py --key build/gen/keys/sotfs_pk.h --seen visto.json registro.txt
```

Un programa firmado entra con la máquina apagada, y después `slot 3 load <nombre>`:

```sh
make build/host/sotimg build/host/sotfs_put
build/host/sotimg 3 2 <programa.elf> imagen           # slot 3, versión 2
build/host/sotfs_put build/sotfs.img <nombre> imagen
```

```sh
make test          # todo: invariantes, host, langsec, las dos imágenes en QEMU y la persistencia entre arranques
make test-quick    # sin langsec ni el perfil sin escritorio
make stress        # fuzzing largo de DNP3, persistencia y 12 reinicios de la nanoVM
make run-nanovm    # solo el slot 1, sin pantalla: sotsh por el serie, Modbus en 127.0.0.1:25020

third_party/fetch_verify.sh && make verify    # verificación acotada con CBMC y Kani (unos 900 MiB, unos minutos)
```

## El sistema

```
                                              ┌─ :502 ──► lucas_slot_0 ──── sotbox_0           slot 0  Modbus/TCP  producción
                                              ├─ :5020 ─► sothyper_vmm_0 ── sotbox_nanovm_0    slot 1  Modbus/TCP  producción
 red ── drivers sDDF ── net_stack ──► mercury_gate ─┼─ :20000 ► lucas_slot_2 ──── sotbox_2           slot 2  DNP3        producción
        (no confiables) (lwIP)        │   │   ▲     ├─ :6379 ─► lucas_slot_3 ──── sotbox_3           slot 3  RESP        señuelo: linux
                                      │   │   │     ├─ :5030 ─► dave_slot_4 ───── sotbox_4           slot 4  Windows     señuelo: plc
                                      │   │   │     ├─ :8080 ─► lucas_slot_5 ──── sotbox_5           slot 5  HTTP/1.1    producción
                                      │   │   │     └─ :8081 ─► dave_slot_6 ───── sotbox_6           slot 6  HTTP/1.1    producción (Windows)
                            evidencia │   │   │ veredictos
                                      ▼   ▼ tap
 disco ── virtio_blk_drv ── sotfs (sotDB)  mercury_shadow ◄─ shadow_tick (tick del watchdog)
                              ▲              └─ un gemelo por slot auditado: 0, 2, 3 y 6 (twin_slot_N ── twinbox_N)
                              │ registros
                          sot_trace ◄─ lee, en solo lectura, los eventos de mercury_gate, mercury_shadow, z_core y sotsh_orch

 red ── net_stack ══ :9090, cupo aparte ══► sot_web ── pide una de cinco acciones ──► sotsh_orch   (el panel web; lee estado, no toca nada)

 teclado, puntero ─► z_core ◄─ ventanas ── sotos_term ◄─► sotsh_orch ◄─ sot_launcher     mercury_ui (solo lectura)
 pantalla ◄────────── │  ▲               ── los slots 0 y 2 (sus terminales) y el VMM del slot 1 (las de su invitado)
              eventos ▼  │ escena
                     z_wm (decide dónde va cada ventana; no ve un píxel ni una tecla)     z_tick (tic de su watchdog)
```

44 *protection domains* y una máquina virtual. Ni un sotBox ni la VM tienen
canales: uno solo puede hacer llamadas al sistema, que atiende su servidor de
ABI; la otra solo puede salir a su VMM. Y ni ese servidor ni ese VMM hablan con
la red si no es a través de `mercury_gate`, que tiene para cada slot un par de
anillos, una clave de firma, una atenuación y un protocolo propios. Ningún par
de slots comparte nada, y un gemelo de Shadow Twin solo habla con
`mercury_shadow`. El disco es de `sotfs` y de nadie más: lo único que llega a
él es lo que `mercury_gate` y `sot_trace` le mandan, cada uno por su anillo, y
`sotsh` es quien lo lee. `sot_trace` junta lo que pasó sin que nadie se entere:
lee las páginas de eventos de los demás y no tiene canal hacia ninguno
([ARCHITECTURE.md](docs/ARCHITECTURE.md), sección 3.17). Desde v1.5 la red
llega a un segundo lugar, además de la frontera: `sot_web`, el panel del
operador. No alcanza a ningún slot ni a `mercury_gate`; lo único que puede es
pedirle a `sotsh_orch` una de cinco acciones (sección 3.19).
La pantalla, el teclado y el puntero son de `z_core`; `z_wm`, que decide dónde
va cada ventana, es su hijo y se puede reiniciar con el escritorio en uso
([Z Server](userland/zserver/README.md)).
[tests/check_sdf.py](tests/check_sdf.py) comprueba esas propiedades sobre el
mismo archivo que Microkit usa para armar el sistema (24 invariantes), con 136
defectos plantados que tiene que detectar (107 en RISC-V). Desde v0.5 compara
además cada descripción con el device tree de su máquina (ocho de esos
defectos) y la de RISC-V con la de referencia, PD por PD.

Un slot de producción no hace nada para no ser reconocido; los dos marcados
como señuelo se muestran por la red como otro equipo, cada uno con su dirección
IP desde v1.3 ([ARCHITECTURE.md](docs/ARCHITECTURE.md), sección 3.16). En RISC-V
es el mismo sistema sin los slots 1, 4 y 6: 36 *protection domains* y ninguna
máquina virtual.

## Por dónde entrar

| Si te interesa | Empezá por |
|---|---|
| La idea y el modelo de amenazas | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| Lo mismo en un PDF, con diagramas | [docs/architecture/sotos-arquitectura.pdf](docs/architecture/sotos-arquitectura.pdf); se genera con [tools/arch2tex.py](tools/arch2tex.py) |
| Un problema para un TP o una tesis | [docs/OPEN_PROBLEMS.md](docs/OPEN_PROBLEMS.md) |
| Qué viene y en qué orden | [docs/ROADMAP.md](docs/ROADMAP.md) |
| La topología | [system/clementina.system](system/clementina.system) |
| Qué cambia de una arquitectura a otra, y dónde quedó | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), sección 9; [system/board/](system/README.md) |
| Contratos de protocolo | [mercury/langsec/](mercury/langsec/) |
| Cómo se agrega un protocolo a la frontera | [mercury/README.md](mercury/README.md), [mercury/gate/proto.h](mercury/gate/proto.h) |
| Un legado en C++ corriendo en un slot mínimo | [execution/lucas/guest/dnp3/](execution/lucas/guest/dnp3/README.md) |
| Qué se persiste, con qué formato y con qué garantías | [core/sotfs/](core/sotfs/README.md), [core/sotfs/sotfs.h](core/sotfs/sotfs.h), [core/sotfs/store.h](core/sotfs/store.h) |
| Un almacén transaccional chico, en Rust sin `unsafe`, y cómo se lo enlaza en un PD en C | [core/sotdb/](core/sotdb/README.md), [core/sotdb/ffi/sotdb.h](core/sotdb/ffi/sotdb.h) |
| Correr Linux sin Linux | [execution/lucas/](execution/lucas/) |
| Un Linux entero como slot, detrás de la frontera | [execution/sothyper/](execution/sothyper/README.md) |
| Un escritorio sobre Microkit + sDDF | [userland/](userland/README.md), [core/ipc_contracts/include/sot/wl.h](core/ipc_contracts/include/sot/wl.h) |
| Ventanas de un programa Linux confinado en una nanoVM | [userland/wayland_bridge/](userland/wayland_bridge/README.md) |
| Un servidor gráfico donde el que decide no ve píxeles y se puede reiniciar | [userland/zserver/](userland/zserver/README.md) |
| Un programa de Windows en un slot | [execution/dave/](execution/dave/README.md) |
| Slots que por la red parecen otro equipo, y qué no imitan | [drivers/net_stack/persona.h](drivers/net_stack/persona.h); [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), secciones 3.16 y 6 |
| Cómo se escribe código acá | [docs/CODE_STYLE.md](docs/CODE_STYLE.md) |

Cada PD vive en su directorio y depende de los demás solo por los contratos de
`core/ipc_contracts/`, así que se puede tomar uno sin entender el resto.

## Licencia

MIT, Copyright (c) 2026 BASE4 Security, incluido lo heredado de sotOs y de
MercuriOS. seL4 es GPL-2.0-only y no se distribuye ni se modifica acá. Los
compiladores cruzados son herramientas: nada suyo se enlaza en una imagen. Los dos
códigos legados que se confinan (libmodbus, LGPL-2.1-or-later; opendnp3,
Apache-2.0) se bajan y se compilan sin modificar, cada uno en su programa
invitado. Detalle
por componente y por dependencia en [LICENSE](LICENSE).
