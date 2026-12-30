# userland · el escritorio nativo

Todo acá son PDs nativos de Microkit (Nivel 1), en C, sin asignación dinámica.

| Directorio | PD | Qué es |
|---|---|---|
| `compositor/` | `compositor` | compositor Wayland por software con decoraciones de confianza, puntero y ventanas apiladas |
| `sotos-term/` | `sotos_term` | emulador de terminal |
| `sotsh/` | `sotsh_orch` | shell del operador (enlazada con `core/orch/`) |
| `sot-launcher/` | `sot_launcher` | lanzador de teclado |
| `mercury-ui/` | `mercury_ui` | monitor de la frontera |
| `libsotui/` | (biblioteca) | primitivas de dibujo, fuente, cliente Wayland, emulador ANSI, mapa de teclado |
| `wayland_bridge/` | (biblioteca) | traductor socket Wayland ↔ anillos, para los clientes Wayland de un invitado; lo aloja el VMM de sotHyper |

## El compositor por dentro

`compositor/main.c` es el PD: la tabla de clientes y la política. Lo demás es
lógica pura, sin Microkit, y se prueba en el host (`tests/host/compositor_test.c`):

| Archivo | Qué decide |
|---|---|
| `wl_server.[ch]` | el protocolo de un cliente: objetos, varias ventanas, validación de cada `create_buffer` |
| `scene.[ch]` | dónde está cada ventana, cuál está arriba, a qué le pega un clic, arrastre |
| `decor.[ch]` | cada píxel que se dibuja: marcos, barra, contenido del cliente recortado, cursor |
| `gpu_backend.[ch]` | scanout por el driver virtio-gpu de sDDF |

Uso: un clic le da el foco a una ventana y la trae al frente (ese clic no se le
entrega al cliente); arrastrar la barra de título la mueve; **Super+Tab**
recorre las ventanas, **Super+Space** abre el lanzador y **Super+Esc** devuelve
el foco al operador y trae su ventana al frente. La primera ventana de cada
cliente entra al mosaico; las demás flotan. Nada puede taparse sobre la barra
superior, que dice quién tiene el foco.

## Escribir un cliente gráfico nativo

`mercury-ui/main.c` es el ejemplo más corto. Hace falta: un PD con dos regiones
(`ctrl` de 16 KiB y `shm` de 4 MiB) y un canal al compositor en el SDF, una
entrada en `clients[]` del compositor, y en el código `wlc_init()`,
`wlc_dispatch()` desde `notified()`, dibujar en `window.surf` y `wlc_commit()`.
Las teclas salen de `wlc_next_key()` y los clics de `wlc_next_click()`
(`sot-launcher/main.c` usa los dos).

Un programa Linux con interfaz gráfica no es un cliente nativo: corre dentro
de una nanoVM y llega al compositor por [wayland_bridge](wayland_bridge/README.md).

## sotsh: qué significa "capability-first"

- Todo comando que actúa sobre otro PD nombra un par, y `sotsh` solo lo alcanza
  si el SDF le dio un canal de control. `caps` lista esos canales.
- Los slots se nombran por número, el de la tabla de `mercury_gate`: `slot 0`
  es un proceso sobre LucAs y `slot 1` una nanoVM de sotHyper. `slots` muestra
  el estado de los dos; `slot <n> status|start|stop` vale para cualquiera;
  `mercury attenuate slot<n> rw|ro|none` cambia la atenuación de uno solo; y
  `slot 1 console` / `slot 1 send <texto>` son la consola del invitado.
- `pd` muestra todos los PDs (los lee de un manifiesto generado del SDF), y de
  los que no alcanza dice que no los puede observar.
- No hay ambiente global: ni archivos, ni PATH, ni forma de nombrar otra cosa.
- El texto que devuelven los otros PDs se sanea antes de mostrarse.

No tiene tuberías, redirecciones, variables ni scripts.
