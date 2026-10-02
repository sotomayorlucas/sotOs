---
tipo: referencia-codigo
area: x86-arranque
fuente: sotkernel/core/arch/x86_64/fbcon.c
tags: [referencia, codigo, x86-arranque]
estado: completo
---

# core/arch/x86_64/fbcon.c

**Propósito del archivo:** consola de texto sobre un framebuffer lineal de 32 bits (GRUB/UEFI GOP) para máquinas sin puerto serie. Sin desplazamiento: cuando la pantalla se llena se borra y el texto vuelve a empezar arriba (`\f` lo hace a pedido). Pensada para resultados legibles, no para velocidad: el framebuffer se mapea sin caché, de modo que un glifo cuesta 128 escrituras (x escala^2). Escribe una sola CPU; el kernel corre esta consola con una CPU en línea (`cpus=1`) o bajo el orden propio de la consola (no hay cerrojo). La alimenta `console_putc` ([[x86_64-serial.c]]); se activa en dos tiempos: `fbcon_early` (desde `kmain`, antes de las tablas propias del kernel, si el framebuffer está bajo 4 GiB) y `fbcon_init` (desde `paging_selftest`, justo después de `paging_init`). Fuente de glifos: [[x86_64-font8x16.h]]. Datos de pantalla (`fbinfo`): [[x86_64-memmap.h]].

## Estructuras y constantes

- `fbcon_ready` (`int`, global): 1 cuando la consola está activa (la pone `fbcon_early` o, si esa no pudo, `fbcon_init`); lo lee `console_putc` para decidir entre dibujar y guardar en `console_early`.
- `fb` (`volatile uint8_t *`): dirección del framebuffer: la física directa (mapeo de arranque, write-back) tras `fbcon_early`, o la devuelta por `paging_map_mmio_range` (sin caché) tras `fbcon_init`.
- `scale` (1..4): factor de ampliación de cada píxel del glifo; `cols`, `rows`: tamaño de la grilla de texto en caracteres; `cx`, `cy`: columna y fila del cursor.
- Color: pixel encendido = `0x00E8E8E8` (gris claro), apagado = 0 (negro); 32 bpp.
- `console_early`/`console_early_n` (definidos en `serial.c`): lo impreso antes de que el framebuffer estuviera mapeado.
- Macro de mutante: `MUT_FBCON_OFF`.

## Funciones

### `fb_clear`
`static void fb_clear(void)`  ·  `fbcon.c:21`

**Qué hace:** pone en 0 (negro) los `width` píxeles de cada una de las `height` líneas (la línea `y` empieza en `fb + y * pitch`), y deja `cx = cy = 0`.
**Estado que toca:** el framebuffer, `cx`, `cy`.
**La usan:** `fbcon_putc`, `fbcon_early`, `fbcon_init`.

### `fb_glyph`
`static void fb_glyph(unsigned col, unsigned row, char ch)`  ·  `fbcon.c:33`

**Qué hace:** dibuja el carácter `ch` en la celda (`col`, `row`). Elige `font8x16[ch - 32]` si `ch` está en 32..126; cualquier otro (controles, bytes >= 127) se dibuja como `'?'`. Para cada una de las 16 filas del glifo arma un vector `px` de `8 * scale` píxeles (bit `0x80 >> gx` de la fila: encendido = `0x00E8E8E8`, apagado = 0, cada píxel repetido `scale` veces) y lo escribe `scale` veces seguidas (líneas `row*16*scale + gy*scale + k`), desplazado `col * 8 * scale * 4` bytes.
**Parámetros:** `col`, `row` — celda; deben estar dentro de `cols`/`rows` (no se comprueba).
**Estado que toca:** el framebuffer.
**Notas:** `px` tiene 32 posiciones = `8 * 4`, el máximo para `scale = 4`. Las escrituras son `volatile` de 32 bits.
**La usa:** `fbcon_putc`.

### `fbcon_putc`
`void fbcon_putc(char c)`  ·  `fbcon.c:55`

**Qué hace:** interpreta un carácter. Sin consola activa (`!fbcon_ready`) o si `c == '\r'`: no hace nada. `'\f'`: `fb_clear()`. `'\n'`: `cx = 0`, `cy++` y retorna; `cy` puede quedar igual a `rows` y NO se borra en el acto: la pantalla se borra cuando el carácter siguiente necesita fila, de modo que un salto de línea final deja el texto a la vista. `'\t'`: emite espacios (llama a `fbcon_putc(' ')` en un `do ... while (cx % 8 != 0 && cx != 0)`) hasta alcanzar una columna múltiplo de 8 (desde la columna 0 emite 8). Otro: si `cx >= cols`, ajuste de línea (`cx = 0`, `cy++`); luego, si `cy >= rows`, `fb_clear()` (que deja `cx = cy = 0`); y `fb_glyph(cx++, cy, c)`.
**Parámetros:** `c` — carácter (bytes fuera de 32..126 se ven como `?`).
**Estado que toca:** `cx`, `cy`, el framebuffer.
**Precondiciones:** una sola CPU escribe (no hay cerrojo).
**Usa:** `fb_clear`, `fb_glyph`, ella misma (tabulador) · **La usan:** `console_putc`, `fbcon_early` y `fbcon_init` (reproducción).

### `fb_setup`
`static void fb_setup(volatile uint8_t *base)`  ·  `fbcon.c:88`

**Qué hace:** fija `fb = base` y calcula la grilla a partir de `fbinfo`: `scale = width / 800` (mínimo 1, máximo 4), `cols = width / (8*scale)`, `rows = height / (16*scale)`. No borra la pantalla ni activa la consola.
**Parámetros:** `base` — dirección desde la que se accede al framebuffer (física directa o mapeo MMIO).
**Estado que toca:** `fb`, `scale`, `cols`, `rows`.
**La usan:** `fbcon_early`, `fbcon_init`.

### `fbcon_early`
`void fbcon_early(void)`  ·  `fbcon.c:102`

**Qué hace:** activa la consola ANTES de las tablas propias del kernel, para que los primeros mensajes y un pánico temprano se vean sin puerto serie. Con `MUT_FBCON_OFF` retorna de inmediato (mutante: consola apagada). Retorna sin hacer nada si `!fbinfo.valid` o si `fbinfo.addr + pitch * height > 4 GiB` (el mapeo de arranque solo llega a los primeros 4 GiB: por encima no se puede mostrar nada tan pronto). Si no, `fb_setup((volatile uint8_t *)fbinfo.addr)`, `fb_clear()`, `fbcon_ready = 1` y reproduce con `fbcon_putc` los `console_early_n` caracteres acumulados.
**Estado que toca:** `fb`, `scale`, `cols`, `rows`, `fbcon_ready`, el framebuffer.
**Precondiciones e invariantes:** posterior a `memmap_parse` (`fbinfo`); anterior a `paging_init`. El framebuffer queda mapeado write-back por el mapeo de arranque; si la pantalla no muestra nada hasta `fbcon_init`, la causa probable son los MTRR del firmware (lo dice el comentario del código).
**Usa:** `fb_setup`, `fb_clear`, `fbcon_putc` · **La usa:** `kmain` (tras parsear la información de arranque).

### `fbcon_init`
`void fbcon_init(void)`  ·  `fbcon.c:117`

**Qué hace:** pasa la consola al mapeo propio del kernel. Con `MUT_FBCON_OFF` retorna de inmediato. Si `!fbinfo.valid`, retorna. Si `fbcon_ready` ya es 1 (la activó `fbcon_early`): solo reubica `fb = paging_map_mmio_range(fbinfo.addr, pitch * height)` (mapeo sin caché), sin borrar la pantalla (se conserva lo escrito) e imprime «fbcon: ... early output worked, now through the uncached mapping». Si no (framebuffer sobre 4 GiB o consola aún apagada): `fb_setup(paging_map_mmio_range(...))`, `fb_clear()`, `fbcon_ready = 1`, reproduce con `fbcon_putc` los `console_early_n` caracteres acumulados e imprime «fbcon: ... (no early output: framebuffer above 4 GiB or none before paging)».
**Estado que toca:** tablas de página (MMIO), `fb`, y en la rama sin consola previa `scale`, `cols`, `rows`, `fbcon_ready` y el framebuffer.
**Precondiciones e invariantes:** posterior a `paging_init`: debe llamarse justo después, ANTES del siguiente `kprintf`, porque el mapeo de arranque ya no existe y `fb` apuntaría a memoria sin mapear (`paging_selftest` lo hace). Antes de `boot_handoff` (el mapeo puede reservar tablas). Lo impreso mientras no hay consola solo se acumula hasta 8192 bytes y lo demás se pierde.
**Usa:** `paging_map_mmio_range`, `fb_setup`, `fb_clear`, `fbcon_putc` · **La usa:** `paging_selftest` ([[x86_64-main.c]]).
**Notas:** con 1024x768 la escala es 1 (128x48 caracteres). La reproducción llama a `fbcon_putc` directamente, no a `console_putc`, así que no se duplica en el puerto serie.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Hardware real]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
