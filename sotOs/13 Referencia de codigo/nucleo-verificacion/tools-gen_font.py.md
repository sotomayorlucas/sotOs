---
tipo: referencia-codigo
area: nucleo-verificacion
fuente: sotkernel/tools/gen_font.py
tags: [referencia, codigo, nucleo-verificacion, herramientas]
estado: completo
---

# tools/gen_font.py

**Propósito del archivo:** regenera `core/arch/x86_64/font8x16.h` (la fuente 8x16 de la consola de framebuffer) a partir de la fuente de consola de Linux Lat15-Fixed16 (PSF1, 256 glifos, 16 filas). Script lineal de unas 13 líneas, sin funciones.

**Argumentos:** opcional, ruta de un `.psf.gz` (por defecto `/usr/share/consolefonts/Lat15-Fixed16.psf.gz`). Debe correrse desde `sotkernel/` porque escribe en la ruta relativa `core/arch/x86_64/font8x16.h`.
**Qué hace/comprueba:** descomprime con `gzip`; `assert` de que el archivo es PSF1 de 16 filas (`d[0]==0x36`, `d[1]==0x04`, `d[3]==16`); toma los 256*16 bytes de glifos y emite `static const unsigned char font8x16[95][16]` con los ASCII 32..126, un byte por fila (MSB = píxel de más a la izquierda), con un comentario por glifo (`backslash`, y `star`/`slash` en lugar de `*`/`/` para no cerrar/abrir comentarios C).
**Qué defecto detecta:** solo que la fuente no sea PSF1 de 16 filas. No es una verificación del kernel: produce un archivo generado ("do not edit").
**Funciones:** ninguna.

---
Dónde encaja esto: [[Gates]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
