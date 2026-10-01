---
tipo: referencia-codigo
area: x86-arranque
fuente: sotkernel/core/arch/x86_64/fbcon.c
tags: [referencia, codigo, x86-arranque]
estado: completo
---

# core/arch/x86_64/fbcon.c

**Propósito del archivo:** consola de texto sobre un framebuffer lineal de 32 bits (GRUB/UEFI GOP) para máquinas sin puerto serie. Sin desplazamiento: cuando la pantalla se llena se borra y el texto vuelve a empezar arriba (`\f` lo hace a pedido). Pensada para resultados legibles, no para velocidad: el framebuffer se mapea sin caché, de modo que un glifo cuesta 128 escrituras (x escala^2). Escribe una sola CPU; el kernel corre esta consola con una CPU en línea (`cpus=1`) o bajo el orden propio de la consola (no hay cerrojo). La alimenta `console_putc` ([[x86_64-serial.c]]); la inicializa `kmain` tras `paging_selftest`. Fuente de glifos: [[x86_64-font8x16.h]]. Datos de pantalla (`fbinfo`): [[x86_64-memmap.h]].

## Estructuras y constantes

- `fbcon_ready` (`int`, global): 1 cuando la consola está activa; lo lee `console_putc` para decidir entre dibujar y guardar en `console_early`.
- `fb` (`volatile uint8_t *`): dirección virtual del framebuffer (devuelta por `paging_map_mmio_range`).
- `scale` (1..4): factor de ampliación de cada píxel del glifo; `cols`, `rows`: tamaño de la grilla de texto en caracteres; `cx`, `cy`: columna y fila del cursor.
- Color: pixel encendido = `0x00E8E8E8` (gris claro), apagado = 0 (negro); 32 bpp.
- `console_early`/`console_early_n` (definidos en `serial.c`): lo impreso antes de que el framebuffer estuviera mapeado.
- Macro de mutante: `MUT_FBCON_OFF`.

## Funciones

### `fb_clear`
`static void fb_clear(void)`  ·  `fbcon.c:20`

**Qué hace:** pone en 0 (negro) los `width` píxeles de cada una de las `height` líneas (la línea `y` empieza en `fb + y * pitch`), y deja `cx = cy = 0`.
**Estado que toca:** el framebuffer, `cx`, `cy`.
**La usan:** `fbcon_putc`, `fbcon_init`.

### `fb_glyph`
`static void fb_glyph(unsigned col, unsigned row, char ch)`  ·  `fbcon.c:32`

**Qué hace:** dibuja el carácter `ch` en la celda (`col`, `row`). Elige `font8x16[ch - 32]` si `ch` está en 32..126; cualquier otro (controles, bytes >= 127) se dibuja como `'?'`. Para cada una de las 16 filas del glifo arma un vector `px` de `8 * scale` píxeles (bit `0x80 >> gx` de la fila: encendido = `0x00E8E8E8`, apagado = 0, cada píxel repetido `scale` veces) y lo escribe `scale` veces seguidas (líneas `row*16*scale + gy*scale + k`), desplazado `col * 8 * scale * 4` bytes.
**Parámetros:** `col`, `row` — celda; deben estar dentro de `cols`/`rows` (no se comprueba).
**Estado que toca:** el framebuffer.
**Notas:** `px` tiene 32 posiciones = `8 * 4`, el máximo para `scale = 4`. Las escrituras son `volatile` de 32 bits.
**La usa:** `fbcon_putc`.

### `fbcon_putc`
`void fbcon_putc(char c)`  ·  `fbcon.c:54`

**Qué hace:** interpreta un carácter. Sin consola activa (`!fbcon_ready`) o si `c == '\r'`: no hace nada. `'\f'`: `fb_clear()`. `'\n'`: `cx = 0`, `++cy`, y si `cy >= rows`, `fb_clear()` (borra inmediatamente al imprimir ese salto de línea, no cuando llega el texto siguiente). `'\t'`: emite espacios (llama a `fbcon_putc(' ')` en un `do ... while (cx % 8 != 0 && cx != 0)`) hasta alcanzar una columna múltiplo de 8 (desde la columna 0 emite 8). Otro: si `cx >= cols`, ajuste de línea (`cx = 0`, `++cy`, y `fb_clear()` si `cy >= rows`), luego `fb_glyph(cx++, cy, c)`.
**Parámetros:** `c` — carácter (bytes fuera de 32..126 se ven como `?`).
**Estado que toca:** `cx`, `cy`, el framebuffer.
**Precondiciones:** una sola CPU escribe (no hay cerrojo).
**Usa:** `fb_clear`, `fb_glyph`, ella misma (tabulador) · **La usan:** `console_putc`, `fbcon_init` (reproducción).

### `fbcon_init`
`void fbcon_init(void)`  ·  `fbcon.c:87`

**Qué hace:** activa la consola. Con `MUT_FBCON_OFF` retorna de inmediato (mutante intencional: la consola queda apagada para comprobar que la prueba que lee la pantalla lo detecta). Si `!fbinfo.valid`, retorna. Mapea `pitch * height` bytes desde `fbinfo.addr` con `paging_map_mmio_range`; `scale = width / 800` (mínimo 1, máximo 4); `cols = width / (8*scale)`, `rows = height / (16*scale)`; `fb_clear()`; `fbcon_ready = 1`; y reproduce con `fbcon_putc` los `console_early_n` caracteres acumulados antes.
**Estado que toca:** tablas de página (MMIO), `fb`, `scale`, `cols`, `rows`, `fbcon_ready`, el framebuffer.
**Precondiciones:** posterior a `paging_init` (las tablas del kernel deben existir) y a la lectura de `fbinfo` (`memmap_parse`); antes de `boot_handoff` (el mapeo puede reservar tablas). No reinicia `console_early_n`; el texto impreso mientras no hay consola solo se acumula hasta 8192 bytes y lo demás se pierde.
**Usa:** `paging_map_mmio_range`, `fb_clear`, `fbcon_putc` · **La usa:** `kmain`.
**Notas:** con 1024x768 la escala es 1 (128x48 caracteres). La reproducción llama a `fbcon_putc` directamente, no a `console_putc`, así que no se duplica en el puerto serie.
