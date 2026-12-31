# tests

```sh
make test                  # todo, sobre aarch64
make test-quick            # sin langsec ni el perfil sin escritorio
make ARCH=riscv64 test     # la misma lista, sobre riscv64 (binarios en build/riscv64/)
```

La lista de pruebas es una sola para las dos arquitecturas. Cuál se prueba
llega por el entorno (`SOTOS_ARCH`, que pone `make`), y ninguna prueba nombra
una arquitectura, un emulador ni un transporte virtio: lo piden a `board.py`,
que lo lee de `system/board/<placa>/board.mk`, el mismo archivo que incluye
el `Makefile`. Lo que una placa no tiene (hoy, sotHyper en RISC-V) lo dice
la propia prueba: sale **omitida**, con el motivo, y `run_all.sh` lista al
final las pruebas omitidas enteras y las partes omitidas dentro de pruebas
que sí corrieron. Ninguna de las dos cosas cuenta como aprobada.

En RISC-V, sobre QEMU 11.1.4: `smoke_qemu.py` hace 61 comprobaciones y omite
tres partes (todo lo del slot 1); `persist_two_boots.py`, las mismas 38;
`smoke_nanovm_mercury.py` se omite entera; `check_lucas_syscalls.py` omite el
control sobre el VMM. Las pruebas de host y las de los invitados bajo la
emulación de usuario (`qemu-riscv64`) corren todas. `check_sdf.py` no depende
de `SOTOS_ARCH`: comprueba siempre los tres SDF.

| Prueba | Qué comprueba | Sobre qué |
|---|---|---|
| `board.py` | no es una prueba: la placa bajo prueba (arquitectura, directorio del build, línea de QEMU, emulador de usuario, herramientas del compilador cruzado), leída de `board.mk`; y `omitted()`, con la que una prueba deja dicho qué parte no corrió y por qué | — |
| `check_sdf.py` | **desde v0.5, además de lo que sigue**: B1 a B3, cada escritorio contra su placa (cada driver virtio tiene el transporte que `board.mk` le pasa a QEMU, con el IRQ y el disparo que le da el device tree; el reloj es el del device tree; toda región de DMA es RAM de la máquina que el kernel del SDK no administra, y ningún registro cae sobre RAM), contra el device tree que sDDF trae para la placa y, si están instalados, contra el que genera el QEMU de este host; 8 defectos plantados más, que valen para las dos placas. Y el escritorio de RISC-V (`clementina_riscv64.system`): los mismos 19 invariantes con el slot 1 comprobado como ausencia, R1 (es el sistema de `clementina.system` PD por PD: mapeos, canales, prioridad, presupuesto; solo puede diferir en el slot 1 y en lo de la placa) y R2 (no hay VMM, ni VM, ni una región del slot 1), con 46 defectos plantados: los 42 de los 58 que no nombran al slot 1, y 4 propios. El escritorio unificado: 19 invariantes (I1 a I14: sin gate no hay camino de la red a ningún slot; ningún par de slots tiene camino directo entre sí; nadie del lado de un slot toca la red, el reloj, el teclado, el puntero ni la pantalla; un solo escritor por región de contrato; la clase de un cliente del compositor sale de su canal; el SDF coincide con la tabla de slots del gate. Y de v0.3, I15 a I18: el disco es de `sotfs` y ningún slot, sotBox, invitado, gemelo, ni la red ni el escritorio tienen camino a `virtio_blk_drv` si no es a través de `sotfs`; `sotfs` solo habla con el driver, el gate y `sotsh_orch`; ninguna región tiene dos escritores salvo las del protocolo de sDDF y la memoria de un invitado, listadas una por una; el reloj del watchdog no ve nada y `timer_driver` sigue siendo solo de la red. Y de v0.4, I19: cada slot auditado tiene su gemelo, y un gemelo no comparte nada con su slot real, con otro gemelo, con la red ni con el escritorio: solo habla con `mercury_shadow`, por los canales que usa `shadow.c`) y coherencia con `layout.h`, `vm_layout.h` y el device tree del invitado, incluido que las regiones con dirección física fija no se superponen; 50 defectos plantados deben detectarse (14 de v0.4: el slot 2 y los gemelos). Lo mismo para el perfil sin escritorio (N1 a N9, 12 defectos plantados; N8: los slots 0 y 2 están en la tabla del gate y este SDF no les da anillos ni canal; N9: no tiene disco ni `sotfs` y el gate lo trata como ausente) | los SDF |
| `check_lucas_syscalls.py` | LucAs atiende exactamente las 17 llamadas de v0.1: lee la tabla `lucas_syscalls` de `lucas_slot.elf`, `twin_slot.elf` y, desde v0.4, `lucas_slot2.elf` y `twin_slot2.elf` (el slot DNP3 y su gemelo); ningún símbolo del puente ni del andamio gráfico enlazado; ni el árbol, ni el Makefile, ni los SDF lo nombran; el puente sí está en el VMM. La comprobación se prueba contra 5 defectos plantados | los binarios y el árbol |
| `check_links.py` | todo enlace interno de los `.md` resuelve dentro del árbol; ninguno sale del repositorio | el árbol |
| `host/ring_test.c` | anillos: cada extremo corre con los permisos de mapeo que le da el SDF (una escritura indebida mata la prueba); orden, registros, productor hostil | host |
| `host/dnp3_link_test.c` | la validación de DNP3 de punta a punta en el host: la etapa de enlace escrita a mano (`mercury/dnp3/dnp3_link.c`) y, detrás, los dos reconocedores generados. 430 tramas de `dnp3_vectors.py` (202 que se aceptan; 64 que rechaza el enlace: cada uno de los 17 CRC de una trama de tamaño máximo, un bit de cada bloque, tamaños que no cierran con `LEN`; 164 que rechaza el contrato: una por cada campo) contra el veredicto, la etapa y el offset que calcula un modelo en Python que no comparte código con el sistema. Además: el CRC contra dos valores publicados, que volver a armar una trama aceptada da los mismos bytes, y los límites de los buffers | host |
| `dnp3_frames.py`, `dnp3_vectors.py`, `dnp3_test_frames.py` | no son pruebas: una tercera implementación de la capa de enlace de DNP3 (CRC-16, bloques, cabeceras), el corpus con su veredicto esperado, y las tramas con nombre que usan `gate_test.c` y las pruebas en QEMU, incluidas las que se espera que arme el gate | host |
| `host/gate_test.c` | `mercury_gate` real contra un doble mínimo de Microkit (`host/stubs/`), con la prueba haciendo de `net_stack`, de los tres slots, de `sotsh`, de `sotfs` y de `mercury_shadow`: ruteo por puerto, una clave y una secuencia por enlace, atenuación por slot, un slot que no puede nombrar la conexión de otro, el tap solo del slot con gemelo, un slot ausente. De v0.3: cupos (saturar un slot y abrir el otro entero, en los dos sentidos, y un `net_stack` que miente con el id); evidencia hacia `sotfs` (un registro por evento; con `sotfs` sin consumir el gate cuenta lo que pierde y el tráfico sigue); `.mrepro` (lo arma el gate con su copia de la entrada; veredictos de muestra desconocida, de longitud falsa o de otra clase se descartan y se cuentan); señuelos (las ocho funciones en sus cantidades extremas pasan el contrato de salida, lecturas repetidas dan lo mismo, cada slot su tabla, métricas por clase, y los campos de v0.2 de la página de estado en su lugar). De v0.4, **DNP3 en el slot 2**: los mismos bytes reciben el veredicto del contrato del slot al que llegan; qué etapa rechaza cada trama, con qué estado y dónde; la delimitación (dos tramas pegadas, una partida); la correlación (secuencia o dirección equivocadas, una no solicitada, un CRC malo y una respuesta de otro protocolo no salen; un pedido sin contestar no inutiliza la conexión; los pedidos sin respuesta no dejan nada pendiente); la atenuación función por función; y cada negativa y cada señuelo comparados byte a byte, CRC incluidos, con la trama que arma `dnp3_test_frames.py`. Y el `.mrepro` de un hallazgo del slot 2, con la identidad del contrato DNP3 | host |
| `host/sotfs_test.c` | el `sotfs.c` del PD contra un archivo: formato en blanco, remontaje, punto de durabilidad, corte de la escritura en cada uno de 24 sectores, un sector persistido fuera de orden, un bit cambiado (al releer y al montar), superbloque dañado (no se reformatea), un dispositivo que informa escrituras que no hizo o que falla, disco lleno, y blobs con SHA-256. Hace además de quien puede escribir el disco y recalcular los CRC64: el SHA-256 frena un blob alterado; un evento alterado así se acepta, y la prueba lo fija como límite | host |
| `host/capsule_intake_test.c` | un slot no se desfasa del gate por una cápsula huérfana, sin lugar o no verificada | host |
| `host/capsule_test.c` | hashes y Ed25519 contra vectores publicados (RFC 8032) y una firma maleada; cápsulas con 19 negativos | host |
| `host/loader_test.c` | carga del ELF invitado real, pila inicial, límites de `guest_ptr`, ELFs rotos | host |
| `host/compositor_test.c` | el compositor sin Microkit: clics, foco, apilado y arrastre (`scene`); protocolo y 18 casos de `create_buffer` sobre anillos reales (`wl_server`); qué píxeles puede alterar un cliente (`decor`) | host |
| `host/bridge_test.c` | `wayland_bridge` y el servidor de protocolo del compositor, reales, unidos por anillos: pools, copia de píxeles, mapa de teclado, cortes, contrapresión | host |
| `guest_on_linux.py` | el programa de los slots es un binario Linux: mismas respuestas bajo la emulación de usuario de QEMU para su arquitectura (`qemu-aarch64` o `qemu-riscv64`; vale para las cuatro filas que la nombran) | host |
| `dnp3_guest_on_linux.py` | el programa del slot DNP3 (opendnp3 2.0.1 sin modificar) es un binario Linux: 14 comprobaciones bajo `qemu-aarch64`. Lee, opera y escribe como una estación remota; con `-strace`, no usa ninguna llamada fuera de las 17 de LucAs; y deja fijado lo que este legado hace con las tramas que el contrato rechaza, que es la línea de base de los diferenciales de Shadow Twin | host |
| `wl_client_on_linux.py` | `wl_demo` es un cliente Wayland de Linux: bajo `qemu-aarch64` contra un servidor Wayland de socket que lee sus píxeles del `memfd` | host |
| `wl_bridge_on_host.py` | el puente alojado en un proceso (`host/bridge_host.c`) con `wl_demo` y con la libwayland-client real del host (ctypes); se omite la segunda parte si falta la biblioteca | host |
| `wl_tunnel_on_host.py` | el túnel Wayland de sotHyper con sockets de Linux reales: `wl_demo` y `wl_proxy` (los binarios del invitado) bajo `qemu-aarch64`, contra `wl_tunnel.c` + `bridge.c` + `wl_server.c` (`host/tunnel_host.c`). Y un proxy hostil: marca o largo inválidos, bloques fuera del pool, identificadores fuera de rango, tramas sin conexión, y un compositor que deja de consumir | host |
| `wl_keymap_check.py` | el mapa de teclado del puente compila en libxkbcommon y traduce teclas; se omite si falta la biblioteca | host |
| `langsec.sh` | pruebas heredadas de MercuriOS para comic (sin CBMC ni mutantes) | host |
| `host/tunnel_filter_test.c` | filtro del túnel de red de sotHyper: 3 tramas que pasan y 21 variantes de una sola diferencia que se descartan | host |
| `smoke_nanovm_mercury.py` | el slot 1 solo, en el perfil sin escritorio, donde `sotsh` habla por el serie y se pueden leer los contadores: 42 comprobaciones (pedido válido hasta el invitado y vuelta; inválido cortado o con señuelo sin llegar al invitado; los slots 0 y 2 ausentes en la tabla del gate; el túnel Wayland sin compositor; sin egreso directo; `sotsh` detiene y reinicia; y, de v0.3, **tres reinicios seguidos** con el invitado corriendo: cada vez arranca de cero, las cápsulas siguen en fase y el cupo del gate queda libre. Mientras el invitado arranca la prueba no le abre conexiones) | QEMU |
| `smoke_qemu.py` | la imagen del escritorio, **en un solo arranque**: 93 comprobaciones. Red → Mercury → slot 0 (LucAs) con perfiles y atenuación; en deception, señuelos de la tabla del slot (eco de una escritura no permitida, valores estables de una lectura) y en hardening la excepción de siempre; red → Mercury → slot 1 (la nanoVM), con atenuación por slot desde `sotsh` y desde el lanzador; Shadow Twin sobre el slot 0 y no sobre el 1; **el segundo protocolo, red → Mercury → slot 2 (LucAs, opendnp3), DNP3 por `:20000`**: una lectura y un control válidos llegan al legado y vuelven; los mismos bytes por el puerto de Modbus se cortan, y al revés; en solo lectura `READ` pasa y `WRITE`, `DIRECT_OPERATE`, `SELECT` y `OPERATE` se cortan, y la escritura cortada no llegó al legado (su bit de reinicio sigue encendido; con rw, se apaga); en deception, la telemetría de la tabla de señuelos, el eco de un control y la negativa a una función fuera de contrato, con sus CRC, y silencio ante un CRC malo; Shadow Twin sobre el slot 2 con su propio gemelo: dos Tipo I (un `READ` sin objetos y una trama con FCB en 1) y un Tipo II (`COLD_RESTART`), y ningún hallazgo con tráfico válido; sus `.mrepro` leídos del disco; **cupos**: con las cuatro conexiones de un puerto tomadas, la quinta se corta y otro puerto sigue abriendo y atendiendo, para los tres puertos; la ventana que `wl_demo` abre desde adentro de la nanoVM, con su marco, el cursor, foco por clic, teclado, arrastre, apilado y Super+Esc; y detener y reiniciar la nanoVM (se van y vuelven sus ventanas y su red) | QEMU |
| `persist_two_boots.py` | **persistencia entre arranques**, con un disco virtio-blk que es un archivo de `build/test/`: 38 comprobaciones en tres arranques de la imagen del escritorio. 1: disco en blanco; un Tipo I de Shadow Twin deja su `.mrepro`; el gemelo se cuelga (gancho de prueba), el watchdog vence no antes del plazo, lo reinicia y vuelve a auditar, y el slot 0 atiende todo el tiempo; y, por el slot 2, **un diferencial DNP3** (un `READ` sin objetos que el contrato rechaza y opendnp3 atiende) deja el suyo. Entre arranques: `sotfs_image.py` lee el archivo y encuentra los tres `.mrepro` (cada uno con la identidad de su contrato, el de Modbus o el de DNP3, y con lo que contestó su gemelo) y los eventos. 2: el mismo disco, sin regenerar; `sotsh` lee los `.mrepro`, los eventos y un blob, intactos, incluido el de DNP3. 3 (control): una copia con un bit cambiado dentro del primer `.mrepro`; el montaje corta ahí y no se entrega | QEMU |
| `sotfs_image.py` | no es una prueba: un lector independiente (Python) del formato de sotFS, que usa `persist_two_boots.py` y sirve para mirar una imagen a mano | host |

`qemu_harness.py` arranca QEMU sin ventana, inyecta teclas por QMP en el
dispositivo virtio-keyboard, mueve y aprieta el puntero por QMP en el
dispositivo virtio-tablet (`input-send-event`) y captura la pantalla.
`smoke_nanovm_mercury.py` trae su propio arnés: ese perfil no tiene teclado ni
pantalla y a `sotsh` se le escribe por el puerto serie. El arnés del
escritorio publica tres puertos del host, uno por slot (`:502`, `:5020` y
`:20000`); el del perfil sin escritorio, dos. El del escritorio conecta
además un disco virtio-blk: uno nuevo, en blanco, por arranque, o el archivo
que se le pase (así se prueba la persistencia).

El serie de depuración lo comparten todos los PDs y cada uno escribe de a un
carácter: una línea puede quedar partida por la de otro. Las esperas de
arranque del arnés lo toleran (`split_ok`); lo que una prueba afirma sobre una
línea, no, con una excepción desde v0.5: `persist_two_boots.py` rearma las
líneas de `sotfs` antes de leerlas (`qemu_harness.lines_of` vuelve a juntar
los dos pedazos de una línea partida, sin inventar texto), porque en RISC-V
el montaje termina justo cuando otro PD escribe.

En el escritorio una prueba no puede leer lo que `sotsh` contesta (va a una
ventana) ni la consola del invitado de la nanoVM: de ese slot se sabe por la
red y por los píxeles. Por eso `smoke_qemu.py` mira colores (el cuadro de
`wl_demo` cambia de color con cada clic que recibe) y el perfil sin escritorio
sigue teniendo su prueba. Para sotFS, que solo existe en el escritorio, la
prueba lee el serie de depuración: `sotfs` repite ahí cada registro que le
entrega a `sotsh`, después de releerlo del disco y verificarlo.

`smoke_qemu.py --keep-screenshots docs/img` regenera la captura del README
(`v04_desktop.png`). Las coordenadas de esa prueba dependen del mosaico de
1280x800: desde v0.4 la columna derecha tiene cuatro ventanas, no tres. En
una placa sin slot 1 vuelven a ser tres; los puntos que la prueba mira en los
dos casos caen en la misma ventana en ambos.

Las pruebas en QEMU dependen del tiempo: QEMU emula sin aceleración y cada
prueba espera segundos, no eventos. En una máquina con mucha carga de otros
procesos pueden fallar comprobaciones que en una máquina libre pasan siempre
(una línea del serie partida por la de otro PD, un invitado que tarda más en
arrancar). Si falla algo de eso, lo primero es volver a correr esa prueba
sola.

Si la máquina está ocupada y no se puede esperar, sirve darle a la corrida
más peso de CPU que al resto de la sesión, sin privilegios, con un *scope* de
systemd del usuario:

```sh
systemd-run --user --scope -p CPUWeight=10000 -- make test
```

Sirvió durante v0.5, con la máquina usando todos sus núcleos en otro trabajo
(carga de 100 en 22 núcleos). Sin eso, en esas condiciones, QEMU recibe una
fracción de un núcleo mientras el tiempo del invitado sigue corriendo, y
fallan por tiempo comprobaciones de todo tipo. Con eso, las fallas que
quedaron resultaron ser defectos de verdad, que la carga hacía visibles y no
causaba: una carrera en LucAs al cerrar conexiones, otra en `sotfs` al
arrancar, y dos lecturas frágiles del serie en la prueba de persistencia. Se
arreglaron los cuatro. No cambia qué se comprueba. Los resultados que se
informan de v0.5 son de `make test` y `make ARCH=riscv64 test` corridos
después, sin esto, con la máquina libre.

Una prueba que no puede correr en este host sale con 77 y `run_all.sh` la
informa como **omitida**, que no es lo mismo que aprobada.

Regla del repositorio: una comprobación que no puede fallar no cuenta. Las de
confinamiento prueban los dos sentidos (lo válido pasa, lo inválido no) o
comparan el mismo estímulo bajo dos configuraciones.

Lo que **no** hay: pruebas de rendimiento, de carga, de una inundación
sostenida sobre un puerto (los cupos se prueban con cinco conexiones, no con
mil), fuzzing del gate o del compositor en el target, ni hardware real.
Tampoco un corte de energía de verdad sobre sotFS (se cierra QEMU), ni un
gemelo que se cuelgue solo (se lo cuelga con un gancho). Ni un maestro DNP3
real contra el slot 2 (las tramas las arma `dnp3_frames.py`), ni una
herramienta de reconocimiento contra sus señuelos, ni una búsqueda automática
de diferenciales: los de DNP3 se encontraron probando a mano.
Tampoco una prueba de host de `userland/compositor/main.c` (la tabla de
clientes y el cableado con Microkit): eso solo lo ejercita `smoke_qemu.py`. Ni
un cliente enlazado con libwayland dentro de la nanoVM, ni GTK o SDL. Ni una
prueba en QEMU de un slot hostil contra el gate (eso se prueba en el host). Ni
de reinicios de la nanoVM con conexiones entrando mientras arranca: así el
reinicio no es confiable y está escrito como límite, no como prueba.
