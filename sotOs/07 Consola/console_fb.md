---
tipo: componente
area: consola
tags: [componente, consola, virtio]
estado: completo
---

# console_fb + virtio · E/S gráfica

**`console_fb.c`** dibuja la consola de texto 8x8 del operador sobre el framebuffer, respaldada por los drivers virtio.

## Los drivers

| Archivo | Qué hace | Funciones |
|---|---|---|
| `virtio_gpu.c` | GPU virtio (scanout / 2D resources) | `gpu_fb`, `gpu_flush` |
| `virtio_input.c` | teclado (evdev → ring ASCII + raw para Doom) | `kbd_translate` |
| `virtio_mouse.c` | tablet/ratón (ABS → pantalla) | `mouse_abs_to_screen` |
| `console_fb.c` | consola de texto escalada | `console_fb_putc/puts` (flush por línea) |

## El porqué del flush por línea

> Un `gpu_flush` por carácter paraba el servicio de red de orch durante un ataque SSH en vivo (rompía el `watch` del operador). El flush **por línea** lo arregló.

## La consola como sink

`sottrace` y los inventarios (`dave list`, `linux-bins`) escriben al framebuffer vía `console_fb_puts` — la consola del operador es el sink de la *verdad*, separado del **firehose** (COM3) de debug.

Ver [[sotshell]], [[03 Nucleo/sottrace|sottrace]], [[orch]].
