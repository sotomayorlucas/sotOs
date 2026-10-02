---
tipo: referencia-codigo
area: x86-arranque
fuente: sotkernel/core/arch/x86_64/serial.c
tags: [referencia, codigo, x86-arranque]
estado: completo
---

# core/arch/x86_64/serial.c

**Propósito del archivo:** UART 16550 en COM1 (por sondeo, sin interrupciones) y `console_putc`, el destino de toda la salida de `kprintf`. También acumula lo impreso antes de que el framebuffer esté listo (`console_early`) y alimenta `fbcon_putc` cuando ya lo está. Además guarda aparte las líneas «bench:» del propio kernel (`bench_capture`) y las repite al final del arranque (`console_replay_bench`, ver [[x86_64-main.c]]: `kmain` llama `console_bench_freeze()` justo antes de correr la tarea raíz y `console_replay_bench()` después). Corre en anillo 0, en el arranque y después, sin cerrojo. Ver [[x86_64-fbcon.c]].

## Estructuras y constantes

- `COM1` = `0x3F8`: puerto base. Registros usados: `+0` (datos / divisor bajo con DLAB), `+1` (interrupciones / divisor alto), `+2` (FIFO), `+3` (línea: DLAB y formato), `+4` (módem), `+5` (estado de línea; bit `0x20` = transmisor vacío).
- `console_early[8192]`: búfer de lo impreso mientras `fbcon_ready == 0`; `console_early_n`: cuántos bytes hay. `fbcon_init` los reproduce. Al llenarse, los caracteres nuevos se descartan en silencio.
- `bench_saved[2048]` (`serial.c:25`): copia concatenada (con `\n`) de cada línea «bench: ...» vista, para repetirla al final del arranque. `bench_line[160]` (`serial.c:25`): línea en construcción. `bench_n`, `bench_ln`: cuántos bytes hay en cada uno. `bench_replaying` (`serial.c:26`): `console_putc` está reproduciendo `bench_saved`, no capturar de nuevo. `bench_frozen` (`serial.c:26`): ya no hay que seguir capturando (la tarea raíz va a imprimir encima).

## Funciones

### `serial_init`
`void serial_init(void)`  ·  `serial.c:9`

**Qué hace:** programa el UART: `COM1+1 = 0` (sin interrupciones); `COM1+3 = 0x80` (DLAB); divisor `COM1+0 = 1`, `COM1+1 = 0` (115200 baudios); `COM1+3 = 0x03` (8 bits, sin paridad, 1 stop: 8N1); `COM1+2 = 0xC7` (FIFO activa, limpia, umbral de 14 bytes); `COM1+4 = 0x0B` (DTR, RTS, OUT2).
**Estado que toca:** puertos de E/S de COM1.
**Precondiciones:** primera cosa que hace `kmain`.
**Usa:** `outb` · **La usa:** `kmain`.

### `bench_capture`
`static void bench_capture(char c)`  ·  `serial.c:29`

**Qué hace:** acumula, carácter a carácter, las líneas que empiezan con «bench» para poder reimprimirlas al final del arranque. Si `bench_replaying` (está reproduciendo `bench_saved`: no capturar lo que ella misma reimprime) o `bench_frozen` (ya se congeló: la tarea raíz va a escribir a continuación) o `c == '\r'`, no hace nada. Si `c != '\n'`, agrega `c` a `bench_line` (mientras haya lugar: `bench_ln < sizeof bench_line - 1`) y vuelve. Al ver `'\n'`: cierra `bench_line` con un `0`; si la línea tiene más de 7 caracteres y empieza con `b`,`e`,`n`,`c`,`h` y entra en `bench_saved` (`bench_n + bench_ln + 1 < sizeof bench_saved`), copia los `bench_ln` caracteres a `bench_saved` y agrega un `'\n'`; en cualquier caso reinicia `bench_ln = 0`.
**Parámetros:** `c` — el carácter que `console_putc` está a punto de emitir.
**Devuelve:** nada.
**Estado que toca:** `bench_line`, `bench_ln`, `bench_saved`, `bench_n`.
**Precondiciones e invariantes:** una línea que no empiece por «bench» (o que no entre en los búferes) se descarta en silencio, sin afectar lo que de verdad sale por COM1/framebuffer: esta captura es un espejo, nunca filtra la salida real.
**La usa:** `console_putc` (llamada primero, antes de emitir el carácter).

### `console_bench_freeze`
`void console_bench_freeze(void)`  ·  `serial.c:50`

**Qué hace:** fija `bench_frozen = 1`: `bench_capture` deja de acumular líneas nuevas a partir de aquí.
**Devuelve:** nada.
**Estado que toca:** `bench_frozen`.
**Precondiciones e invariantes:** se llama justo antes de que la tarea raíz corra: lo que ella imprima ya queda en pantalla por sí solo, solo las líneas del kernel anteriores a este punto necesitaban guardarse.
**La usa:** `kmain` ([[x86_64-main.c]], antes de `root_run`).

### `console_replay_bench`
`void console_replay_bench(void)`  ·  `serial.c:56`

**Qué hace:** si `bench_n == 0`, no hace nada. Si no, fija `bench_replaying = 1`, imprime un `'\n'`, el encabezado «--- the kernel's own measurements, printed earlier in this boot ---\n» carácter a carácter, luego los `bench_n` bytes de `bench_saved` carácter a carácter (todo vía `console_putc`), y por último baja `bench_replaying` a 0.
**Devuelve:** nada.
**Estado que toca:** `bench_replaying`; emite por `console_putc` (COM1 y framebuffer si está listo).
**Precondiciones e invariantes:** `bench_replaying` evita que `bench_capture` vuelva a guardar lo que esta función ya está reimprimiendo (se perdería en un bucle, o se duplicaría). Pensada para que las líneas «bench:», que en un framebuffer con scroll ya desaparecieron de la pantalla mucho antes de que termine el arranque, queden visibles debajo del resultado de la tarea raíz.
**Usa:** `console_putc` · **La usa:** `kmain` ([[x86_64-main.c]], al final del arranque).

### `console_putc`
`void console_putc(char c)`  ·  `serial.c:70`

**Qué hace:** emite un carácter. Primero llama a `bench_capture(c)` (captura la línea «bench:» en curso, si corresponde). Si `c == '\n'`, llama recursivamente a `console_putc('\r')` (CRLF). Espera sondeando `COM1+5` hasta que el bit `0x20` (registro de transmisión vacío) esté en 1, sin tiempo límite, y escribe el byte en `COM1`. Luego: si `fbcon_ready`, llama a `fbcon_putc(c)`; si no, y `console_early_n < sizeof console_early`, lo guarda en `console_early`.
**Parámetros:** `c` — carácter.
**Estado que toca:** puerto COM1, `console_early`, `console_early_n`, el framebuffer (indirecto), y el estado de captura de `bench_capture` (indirecto).
**Precondiciones e invariantes:** sin cerrojo: la salida concurrente de varias CPU se puede mezclar. La espera es un bucle activo sin límite: si el UART no respondiera podría colgarse (en hardware sin UART la lectura del puerto suele devolver `0xFF`, que tiene el bit en 1; no verificado en esta base).
**Usa:** `bench_capture`, `inb`, `outb`, `fbcon_putc` · **La usan:** `kprintf`/`kvprintf` (`kprintf.c`), `console_replay_bench`.
**Notas:** el `'\r'` también se guarda en `console_early` (y luego `fbcon_putc` lo ignora); `bench_capture` ignora `'\r'` explícitamente, así que no rompe la línea acumulada.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Hardware real]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
