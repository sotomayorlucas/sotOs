# userland · el escritorio nativo

Todo acá son PDs nativos de Microkit (Nivel 1), en C, sin asignación dinámica.

| Directorio | PD | Qué es |
|---|---|---|
| `compositor/` | `compositor` | compositor Wayland por software con decoraciones de confianza |
| `sotos-term/` | `sotos_term` | emulador de terminal |
| `sotsh/` | `sotsh_orch` | shell del operador (enlazada con `core/orch/`) |
| `sot-launcher/` | `sot_launcher` | lanzador de teclado |
| `mercury-ui/` | `mercury_ui` | monitor de la frontera |
| `libsotui/` | (biblioteca) | primitivas de dibujo, fuente, cliente Wayland, emulador ANSI, mapa de teclado |
| `wayland_bridge/` | (sin código) | contrato del puente para clientes Wayland de un invitado |

## Escribir un cliente gráfico nativo

`mercury-ui/main.c` es el ejemplo más corto. Hace falta: un PD con dos regiones
(`ctrl` de 16 KiB y `shm` de 4 MiB) y un canal al compositor en el SDF, una
entrada en `clients[]` del compositor, y en el código `wlc_init()`,
`wlc_dispatch()` desde `notified()`, dibujar en `window.surf` y `wlc_commit()`.

## sotsh: qué significa "capability-first"

- Todo comando que actúa sobre otro PD nombra un par, y `sotsh` solo lo alcanza
  si el SDF le dio un canal de control. `caps` lista esos canales.
- `pd` muestra todos los PDs (los lee de un manifiesto generado del SDF), y de
  los que no alcanza dice que no los puede observar.
- No hay ambiente global: ni archivos, ni PATH, ni forma de nombrar otra cosa.
- El texto que devuelven los otros PDs se sanea antes de mostrarse.

No tiene tuberías, redirecciones, variables ni scripts.
