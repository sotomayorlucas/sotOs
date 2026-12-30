# tests

```sh
make test          # todo
make test-quick    # sin langsec ni la nanoVM
```

| Prueba | Qué comprueba | Sobre qué |
|---|---|---|
| `check_sdf.py` | invariantes de confinamiento, un solo escritor por región de contrato, el slot gráfico sin red, y coherencia con `layout.h`; 8 defectos plantados deben detectarse. Lo mismo para el perfil nanoVM (N1 a N7, 7 defectos plantados) | los SDF |
| `check_lucas_split.py` | el servidor LucAs del slot 0 y el del gemelo no contienen el módulo gráfico (socket Wayland, memfd, mmap, puente); el del slot gráfico sí | los binarios |
| `check_links.py` | todo enlace interno de los `.md` resuelve dentro del árbol; ninguno sale del repositorio | el árbol |
| `host/ring_test.c` | anillos: cada extremo corre con los permisos de mapeo que le da el SDF (una escritura indebida mata la prueba); orden, registros, productor hostil | host |
| `host/capsule_intake_test.c` | un slot no se desfasa del gate por una cápsula huérfana, sin lugar o no verificada | host |
| `host/capsule_test.c` | hashes y Ed25519 contra vectores publicados (RFC 8032) y una firma maleada; cápsulas con 19 negativos | host |
| `host/loader_test.c` | carga del ELF invitado real, pila inicial, límites de `guest_ptr`, ELFs rotos | host |
| `host/guest_shm_test.c` | `memfd`/`mmap` de un invitado: arena, referencias, crecer, memoria en cero; entorno en la pila inicial | host |
| `host/compositor_test.c` | el compositor sin Microkit: clics, foco, apilado y arrastre (`scene`); protocolo y 18 casos de `create_buffer` sobre anillos reales (`wl_server`); qué píxeles puede alterar un cliente (`decor`) | host |
| `host/bridge_test.c` | `wayland_bridge` y el servidor de protocolo del compositor, reales, unidos por anillos: pools, copia de píxeles, mapa de teclado, cortes, contrapresión | host |
| `guest_on_linux.py` | el programa del sotBox es un binario Linux: mismas respuestas bajo `qemu-aarch64` | host |
| `wl_client_on_linux.py` | `wl_demo` es un cliente Wayland de Linux: bajo `qemu-aarch64` contra un servidor Wayland de socket que lee sus píxeles del `memfd` | host |
| `wl_bridge_on_host.py` | el puente alojado en un proceso (`host/bridge_host.c`) con `wl_demo` y con la libwayland-client real del host (ctypes); se omite la segunda parte si falta la biblioteca | host |
| `wl_keymap_check.py` | el mapa de teclado del puente compila en libxkbcommon y traduce teclas; se omite si falta la biblioteca | host |
| `langsec.sh` | pruebas heredadas de MercuriOS para comic (sin CBMC ni mutantes) | host |
| `host/tunnel_filter_test.c` | filtro del túnel de sotHyper: 3 tramas que pasan y 21 variantes de una sola diferencia que se descartan | host |
| `smoke_nanovm_mercury.py` | el slot sotHyper detrás de Mercury, de punta a punta: 31 comprobaciones con red y puerto serie reales (pedido válido hasta el invitado y vuelta; inválido cortado o con señuelo sin llegar al invitado; sin egreso directo; `sotsh` detiene y reinicia) | QEMU |
| `smoke_qemu.py` | 32 comprobaciones sobre la imagen real: las 16 del corte vertical (red, teclado, pantalla) y 16 del escritorio interactivo (un cliente Wayland por `wayland_bridge`, cursor, foco por clic, arrastre, apilado, reinicio del slot gráfico) | QEMU |

`qemu_harness.py` arranca QEMU sin ventana, inyecta teclas por QMP en el
dispositivo virtio-keyboard, mueve y aprieta el puntero por QMP en el
dispositivo virtio-tablet (`input-send-event`) y captura la pantalla.
`smoke_nanovm_mercury.py` trae su propio arnés: ese perfil no tiene teclado ni
pantalla y a `sotsh` se le escribe por el puerto serie.

Una prueba que no puede correr en este host sale con 77 y `run_all.sh` la
informa como **omitida**, que no es lo mismo que aprobada.

Regla del repositorio: una comprobación que no puede fallar no cuenta. Las de
confinamiento prueban los dos sentidos (lo válido pasa, lo inválido no) o
comparan el mismo estímulo bajo dos configuraciones.

Lo que **no** hay: pruebas de rendimiento, de carga, de concurrencia de varias
conexiones, fuzzing del gate o del compositor en el target, ni hardware real.
Tampoco una prueba de host de `userland/compositor/main.c` (la tabla de
clientes y el cableado con Microkit): eso solo lo ejercita `smoke_qemu.py`. Ni
un cliente enlazado con libwayland dentro del sotBox, ni GTK o SDL.
