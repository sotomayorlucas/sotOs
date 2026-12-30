# tests

```sh
make test          # todo
make test-quick    # sin langsec ni el perfil sin escritorio
```

| Prueba | Qué comprueba | Sobre qué |
|---|---|---|
| `check_sdf.py` | el escritorio unificado: 14 invariantes (I1 a I14: sin gate no hay camino de la red a ningún slot; los dos slots no tienen camino directo entre sí; nadie del lado de un slot toca la red, el reloj, el teclado, el puntero ni la pantalla; un solo escritor por región de contrato; la clase de un cliente del compositor sale de su canal; el SDF coincide con la tabla de slots del gate) y coherencia con `layout.h`, `vm_layout.h` y el device tree del invitado; 20 defectos plantados deben detectarse. Lo mismo para el perfil sin escritorio (N1 a N8, 8 defectos plantados) | los SDF |
| `check_lucas_syscalls.py` | LucAs atiende exactamente las 17 llamadas de v0.1: lee la tabla `lucas_syscalls` de `lucas_slot.elf` y de `twin_slot.elf`; ningún símbolo del puente ni del andamio gráfico enlazado; ni el árbol, ni el Makefile, ni los SDF lo nombran; el puente sí está en el VMM. La comprobación se prueba contra 5 defectos plantados | los binarios y el árbol |
| `check_links.py` | todo enlace interno de los `.md` resuelve dentro del árbol; ninguno sale del repositorio | el árbol |
| `host/ring_test.c` | anillos: cada extremo corre con los permisos de mapeo que le da el SDF (una escritura indebida mata la prueba); orden, registros, productor hostil | host |
| `host/gate_test.c` | `mercury_gate` real contra un doble mínimo de Microkit (`host/stubs/`), con la prueba haciendo de `net_stack`, de los dos slots y de `sotsh`: ruteo por puerto, una clave y una secuencia por enlace, atenuación por slot, un slot que nombra la conexión de otro, el tap solo del slot con gemelo, un slot ausente | host |
| `host/capsule_intake_test.c` | un slot no se desfasa del gate por una cápsula huérfana, sin lugar o no verificada | host |
| `host/capsule_test.c` | hashes y Ed25519 contra vectores publicados (RFC 8032) y una firma maleada; cápsulas con 19 negativos | host |
| `host/loader_test.c` | carga del ELF invitado real, pila inicial, límites de `guest_ptr`, ELFs rotos | host |
| `host/compositor_test.c` | el compositor sin Microkit: clics, foco, apilado y arrastre (`scene`); protocolo y 18 casos de `create_buffer` sobre anillos reales (`wl_server`); qué píxeles puede alterar un cliente (`decor`) | host |
| `host/bridge_test.c` | `wayland_bridge` y el servidor de protocolo del compositor, reales, unidos por anillos: pools, copia de píxeles, mapa de teclado, cortes, contrapresión | host |
| `guest_on_linux.py` | el programa de los slots es un binario Linux: mismas respuestas bajo `qemu-aarch64` | host |
| `wl_client_on_linux.py` | `wl_demo` es un cliente Wayland de Linux: bajo `qemu-aarch64` contra un servidor Wayland de socket que lee sus píxeles del `memfd` | host |
| `wl_bridge_on_host.py` | el puente alojado en un proceso (`host/bridge_host.c`) con `wl_demo` y con la libwayland-client real del host (ctypes); se omite la segunda parte si falta la biblioteca | host |
| `wl_tunnel_on_host.py` | el túnel Wayland de sotHyper con sockets de Linux reales: `wl_demo` y `wl_proxy` (los binarios del invitado) bajo `qemu-aarch64`, contra `wl_tunnel.c` + `bridge.c` + `wl_server.c` (`host/tunnel_host.c`). Y un proxy hostil: marca o largo inválidos, bloques fuera del pool, identificadores fuera de rango, tramas sin conexión, y un compositor que deja de consumir | host |
| `wl_keymap_check.py` | el mapa de teclado del puente compila en libxkbcommon y traduce teclas; se omite si falta la biblioteca | host |
| `langsec.sh` | pruebas heredadas de MercuriOS para comic (sin CBMC ni mutantes) | host |
| `host/tunnel_filter_test.c` | filtro del túnel de red de sotHyper: 3 tramas que pasan y 21 variantes de una sola diferencia que se descartan | host |
| `smoke_nanovm_mercury.py` | el slot 1 solo, en el perfil sin escritorio, donde `sotsh` habla por el serie y se pueden leer los contadores: 37 comprobaciones (pedido válido hasta el invitado y vuelta; inválido cortado o con señuelo sin llegar al invitado; el slot 0 ausente en la tabla del gate; el túnel Wayland sin compositor; sin egreso directo; `sotsh` detiene y reinicia) | QEMU |
| `smoke_qemu.py` | la imagen del escritorio, **en un solo arranque**: 49 comprobaciones. Red → Mercury → slot 0 (LucAs) con perfiles y atenuación; red → Mercury → slot 1 (la nanoVM), con atenuación por slot desde `sotsh` y desde el lanzador; Shadow Twin sobre el slot 0 y no sobre el 1; la ventana que `wl_demo` abre desde adentro de la nanoVM, con su marco, el cursor, foco por clic, teclado, arrastre, apilado y Super+Esc; y detener y reiniciar la nanoVM (se van y vuelven sus ventanas y su red) | QEMU |

`qemu_harness.py` arranca QEMU sin ventana, inyecta teclas por QMP en el
dispositivo virtio-keyboard, mueve y aprieta el puntero por QMP en el
dispositivo virtio-tablet (`input-send-event`) y captura la pantalla.
`smoke_nanovm_mercury.py` trae su propio arnés: ese perfil no tiene teclado ni
pantalla y a `sotsh` se le escribe por el puerto serie. Cada arnés publica dos
puertos del host, uno por slot (`:502` y `:5020`).

En el escritorio una prueba no puede leer lo que `sotsh` contesta (va a una
ventana) ni la consola del invitado de la nanoVM: de ese slot se sabe por la
red y por los píxeles. Por eso `smoke_qemu.py` mira colores (el cuadro de
`wl_demo` cambia de color con cada clic que recibe) y el perfil sin escritorio
sigue teniendo su prueba.

`smoke_qemu.py --keep-screenshots docs/img` regenera la captura del README.

Una prueba que no puede correr en este host sale con 77 y `run_all.sh` la
informa como **omitida**, que no es lo mismo que aprobada.

Regla del repositorio: una comprobación que no puede fallar no cuenta. Las de
confinamiento prueban los dos sentidos (lo válido pasa, lo inválido no) o
comparan el mismo estímulo bajo dos configuraciones.

Lo que **no** hay: pruebas de rendimiento, de carga, de concurrencia de varias
conexiones, fuzzing del gate o del compositor en el target, ni hardware real.
Tampoco una prueba de host de `userland/compositor/main.c` (la tabla de
clientes y el cableado con Microkit): eso solo lo ejercita `smoke_qemu.py`. Ni
un cliente enlazado con libwayland dentro de la nanoVM, ni GTK o SDL. Ni una
prueba en QEMU de un slot hostil contra el gate (eso se prueba en el host), ni
de muchos reinicios seguidos de la nanoVM.
