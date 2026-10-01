---
tipo: referencia-codigo
area: x86-arranque
fuente: sotkernel/core/arch/x86_64/serial.c
tags: [referencia, codigo, x86-arranque]
estado: completo
---

# core/arch/x86_64/serial.c

**Propósito del archivo:** UART 16550 en COM1 (por sondeo, sin interrupciones) y `console_putc`, el destino de toda la salida de `kprintf`. También acumula lo impreso antes de que el framebuffer esté listo (`console_early`) y alimenta `fbcon_putc` cuando ya lo está. Corre en anillo 0, en el arranque y después, sin cerrojo. Ver [[x86_64-fbcon.c]].

## Estructuras y constantes

- `COM1` = `0x3F8`: puerto base. Registros usados: `+0` (datos / divisor bajo con DLAB), `+1` (interrupciones / divisor alto), `+2` (FIFO), `+3` (línea: DLAB y formato), `+4` (módem), `+5` (estado de línea; bit `0x20` = transmisor vacío).
- `console_early[8192]`: búfer de lo impreso mientras `fbcon_ready == 0`; `console_early_n`: cuántos bytes hay. `fbcon_init` los reproduce. Al llenarse, los caracteres nuevos se descartan en silencio.

## Funciones

### `serial_init`
`void serial_init(void)`  ·  `serial.c:9`

**Qué hace:** programa el UART: `COM1+1 = 0` (sin interrupciones); `COM1+3 = 0x80` (DLAB); divisor `COM1+0 = 1`, `COM1+1 = 0` (115200 baudios); `COM1+3 = 0x03` (8 bits, sin paridad, 1 stop: 8N1); `COM1+2 = 0xC7` (FIFO activa, limpia, umbral de 14 bytes); `COM1+4 = 0x0B` (DTR, RTS, OUT2).
**Estado que toca:** puertos de E/S de COM1.
**Precondiciones:** primera cosa que hace `kmain`.
**Usa:** `outb` · **La usa:** `kmain`.

### `console_putc`
`void console_putc(char c)`  ·  `serial.c:24`

**Qué hace:** emite un carácter. Si `c == '\n'`, primero llama recursivamente a `console_putc('\r')` (CRLF). Espera sondeando `COM1+5` hasta que el bit `0x20` (registro de transmisión vacío) esté en 1, sin tiempo límite, y escribe el byte en `COM1`. Luego: si `fbcon_ready`, llama a `fbcon_putc(c)`; si no, y `console_early_n < sizeof console_early`, lo guarda en `console_early`.
**Parámetros:** `c` — carácter.
**Estado que toca:** puerto COM1, `console_early`, `console_early_n`, el framebuffer (indirecto).
**Precondiciones e invariantes:** sin cerrojo: la salida concurrente de varias CPU se puede mezclar. La espera es un bucle activo sin límite: si el UART no respondiera podría colgarse (en hardware sin UART la lectura del puerto suele devolver `0xFF`, que tiene el bit en 1; no verificado en esta base).
**Usa:** `inb`, `outb`, `fbcon_putc` · **La usan:** `kprintf`/`kvprintf` (`kprintf.c`).
**Notas:** el `'\r'` también se guarda en `console_early` (y luego `fbcon_putc` lo ignora).
