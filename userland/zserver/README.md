# Z Server · el servidor gráfico de sotOs

Desde v1.1 lo gráfico son dos PDs. Hasta v1.0 era uno, "el compositor".

```
                        ┌──────────────── z_core (el mecanismo) ────────────────┐
 clientes ─ anillos ───►│ wl_server.c   protocolo de cada cliente               │
   (sot/wl.h)           │ zsurface.c    copia y valida su descripción del buffer │──► scanout
 píxeles (solo lectura)►│ decor.c       dibuja: bordes de confianza, barra       │    (virtio_gpu_drv)
 sot/zsurface.h ───────►│ zscene.c      valida la escena de z_wm                 │
 teclado y puntero ────►│ scene.c       a qué le pega el puntero                 │◄── virtio_input_drv
   (solo acá)           │ zcapture.c, zclip.c   captura y portapapeles           │
                        └───────┬───────────────────────────▲────────────────────┘
                 eventos (anillo, lo escribe z_core)         │ escena (una página, la escribe z_wm)
                                ▼                            │        + una notificación por sentido
                        ┌──────────────── z_wm (la política) ───────────────────┐
                        │ wm.c   mosaico, flotantes, overlay, foco, arrastre,   │
                        │        escritorios                                    │
                        └───────────────────────────────────────────────────────┘
                          no mapea píxeles, ni la pantalla, ni la entrada
```

| Archivo | Qué es | Dónde corre |
|---|---|---|
| `core_main.c` | el PD z_core: une las piezas y decide lo que es de seguridad | z_core |
| `wl_server.c`, `decor.c`, `gpu_backend.c` | protocolo de un cliente, dibujo, scanout (de v0.x) | z_core |
| `zsurface.[ch]` | de la página de un cliente a un buffer que se puede leer | z_core |
| `zscene.[ch]` | de la escena de z_wm a una vista que se puede usar | z_core |
| `zcapture.[ch]` | la captura de pantalla que recibe quien la pide | z_core |
| `zclip.[ch]` | el portapapeles y su política | z_core |
| `scene.[ch]` | geometría: mosaico, orden, a qué le pega un punto | los dos |
| `wm.[ch]`, `wm_main.c` | la política, y el PD que la aloja | z_wm |

Los contratos están en [sot/zsurface.h](../../core/ipc_contracts/include/sot/zsurface.h)
(cliente y z_core) y [sot/zwm.h](../../core/ipc_contracts/include/sot/zwm.h) (z_core y z_wm).

## Las cinco reglas

1. **z_core nunca espera a z_wm.** Le escribe eventos en un anillo y sigue; lee su
   escena cuando z_wm avisa, con un contador par/impar, y se queda con la última
   válida. No hay ninguna llamada entre los dos (el SDF no les da un canal con
   `pp`). Si z_wm falla o se cuelga, la pantalla se sigue componiendo.
2. **z_wm no ve píxeles.** No mapea ninguna región de píxeles, ni el framebuffer,
   ni las colas de entrada ni de video, ni tiene interrupciones
   (`tests/check_sdf.py`, I21).
3. **El dominio de confianza es de z_core.** Sale de la tabla `clients[]`, por el
   canal del cliente. A z_wm le llega como dato y en la escena no hay un campo
   donde ponerlo: propone un rectángulo, un orden y banderas por cada
   identificador.
4. **Una página por escritor, y se valida la copia.** El cliente describe sus
   superficies en una página que solo él escribe; z_core le contesta en otra. Antes
   de leer un píxel, z_core copia la descripción con una lectura por campo y valida
   la copia (`zsurface.c`).
5. **Lo que es para la ventana con foco no despierta a z_wm.** Teclas, y puntero
   sobre su contenido, van de z_core al cliente. A z_wm le llega lo que es de
   política: un clic fuera del contenido con foco, un arrastre, un atajo.

## Si z_wm falla

z_wm es hijo de z_core en el SDF: sus faltas le llegan a z_core, que lo reinicia
por su punto de entrada (`microkit_pd_restart`). Para un cuelgue hay un watchdog:
cada evento lleva un número, z_wm dice en la escena hasta cuál atendió, y si pasan
dos segundos con eventos sin acusar se lo reinicia igual. El tiempo lo marca
`z_tick`, un PD sin memoria ni dispositivo (el mismo programa que `shadow_tick`),
y z_core le manda un evento vacío por segundo para notar un cuelgue aunque nadie
toque nada.

Al reiniciarlo, z_core le cuenta de nuevo todas las ventanas con el lugar, el
orden y las anotaciones que tenían en la última escena válida, y z_wm las adopta
así. Las ventanas, sus buffers, el foco y la pantalla son de z_core: no se pierde
nada. Cada reinicio cambia de "arranque", y lo de un arranque anterior se ignora
en los dos sentidos.

`Super+Esc` es de z_core: pone al operador a la vista, arriba y con el foco sin
esperar a nadie, y mientras z_wm no lo acuse le corrige cualquier escena.

## Captura y portapapeles

- **Captura** (`capture_req_seq` en la página del cliente). El operador recibiría
  la pantalla. Cualquier otro dominio recibe un cuadro armado para él: fondo, una
  barra sin datos y sus propias ventanas, con su marco y sin el perfil de Mercury.
  No están las ventanas del operador ni las de otros slots. No hay respuesta de
  "permiso denegado", y nada dice que el cuadro es distinto de la pantalla. Lo
  puede pedir quien tenga región de captura en el SDF: hoy, los slots 0 y 2.
- **Portapapeles** (`clip_*`). Uno solo, con el dominio de quien copió. Dentro del
  mismo dominio pasa. Entre dominios no pasa nada y el pedido aparece en la barra;
  `Super+Enter` lo autoriza para ese cliente, una vez; `Super+Backspace` lo niega.
  A quien se le bloquea se le contesta un portapapeles vacío. En `sotos-term`,
  `Ctrl+Shift+C` copia el renglón del cursor y `Ctrl+Shift+V` pega sin apretar
  Enter por el operador.

## Atajos

`Super+Esc` operador · `Super+Tab` siguiente ventana · `Super+Space` lanzador ·
`Super+1..4` escritorio · `Super+Shift+1..4` manda la ventana con foco a ese
escritorio · `Super+Enter` / `Super+Backspace` autoriza o niega un pegado.

Desde v1.4 (Z Server v2), el mosaico y el tamaño. Todos actúan sobre el
escritorio a la vista y, los que tocan una ventana, sobre la que tiene el foco:

| Atajo | Qué hace |
|---|---|
| `Super+L` | el reparto siguiente: principal y pila, columnas iguales, grilla |
| `Super+Left` / `Super+Right` | corre la división entre la principal y la pila (64 píxeles; cada lado conserva 320) |
| `Super+M` | la ventana con foco pasa a ser la principal |
| `Super+T` | la ventana con foco entra al mosaico, o sale de él y queda donde está |
| `Super+Shift+flecha` | le cambia el tamaño por su borde derecho o el de abajo, de a 32 píxeles |
| arrastrar un borde | le cambia el tamaño con el puntero: el izquierdo, el derecho, el de abajo, o dos cerca de una esquina inferior. La barra de título sigue moviendo |

Una ventana no mide menos de 160 × 96 ni más que la pantalla, y nunca queda
sobre la barra superior. Todo eso lo decide `z_wm` con rectángulos
([scene.h](scene.h)): no mapea un píxel, un título ni una tecla, igual que
antes (`tests/check_sdf.py`, I21). `z_core` le pasa la tecla y, cuando una
ventana cambia de medida, le avisa el tamaño nuevo a su programa, como ya
hacía cuando cambiaba el mosaico. Si `z_wm` se reinicia, el reparto, la
división y el orden vuelven con cada ventana: viajan en las marcas que `z_core`
le guarda. Para verlo: `python3 tests/zwm_qemu.py captura.png`.
`Super+F11` y `Super+F12` son un **gancho de prueba**: hacen fallar y colgarse a
z_wm de verdad, para `tests/zserver_qemu.py`; solo los alcanza el teclado.

## Límites, a la vista

- **z_wm decide el foco.** Uno comprometido puede llevar las teclas a otra
  ventana, esconder ventanas o no contestar. No puede leer ni dibujar nada, ni
  cambiar un marco: lo que hace se ve (el borde y la barra dicen quién tiene el
  foco) y `Super+Esc` lo deshace. No se impide.
- **Los drivers no cambiaron de nombre.** El diseño habla de `z-drv-input` y
  `z-drv-video`: son `virtio_input_drv` y `virtio_gpu_drv`, los de sDDF.
- **Los dominios 3 (dAVE) y 4 (deception) existen en el contrato y en las pruebas
  de host, y no tienen ningún cliente**: dAVE no tiene ventana, y no hay un slot
  señuelo con pantalla. El perfil deception de Mercury sigue tiñendo el borde de
  los slots gobernados, y un invitado no lo ve en su captura.
- **La captura la puede pedir un PD, no un programa de adentro**: ni un invitado
  de LucAs (no tiene con qué) ni un programa Wayland de la nanoVM (no hay
  protocolo para eso). En el sistema la alcanza quien comprometa el servidor de
  un slot LucAs, que es contra quien está pensada.
- **El portapapeles lo usan `sotos-term` y quien escriba su página a mano.** Los
  programas Wayland de la nanoVM no llegan a él: `wl_data_device` no está.
- **Sin redimensionar por el operador**, sin popups ni subsuperficies. Los
  escritorios son cuatro, fijos.
- **Un arrastre es tan fluido como z_wm conteste**: cada movimiento va y vuelve.
- Lo verificado con CBMC y sus cotas: [ARCHITECTURE.md](../../docs/ARCHITECTURE.md), sección 6.

## Pruebas

| Prueba | Qué |
|---|---|
| `tests/host/zserver_test.c` | superficies, escena hostil, política, escritorios, reinicio de z_wm, portapapeles y captura: 92 comprobaciones |
| `tests/host/compositor_test.c` | la geometría, el protocolo y el dibujo que ya había |
| `tests/cbmc/zsurface_harness.c`, `zscene_harness.c` | 8 casos y 16 defectos plantados |
| `tests/check_sdf.py` | I21 e I22, con 17 defectos plantados |
| `tests/zserver_qemu.py` | z_wm muerto y colgado con el escritorio en uso: 30 comprobaciones |
| `tests/hostile_slot_qemu.py` | un slot comprometido miente sobre su superficie, pide una captura y usa el portapapeles |
| `tests/smoke_qemu.py`, `tests/desktop_apps_qemu.py` | el escritorio de siempre, sobre Z Server |
