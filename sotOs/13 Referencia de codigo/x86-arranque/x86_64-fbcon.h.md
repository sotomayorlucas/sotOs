---
tipo: referencia-codigo
area: x86-arranque
fuente: sotkernel/core/arch/x86_64/fbcon.h
tags: [referencia, codigo, x86-arranque]
estado: completo
---

# core/arch/x86_64/fbcon.h

**Propósito del archivo:** interfaz de la consola de framebuffer ([[x86_64-fbcon.c]]): las máquinas reales suelen no tener puerto serie. Sin funciones definidas; solo declaraciones.

## Estructuras y constantes

- `void fbcon_init(void)`: se llama después de `paging_init`; mapea el framebuffer y reproduce lo impreso antes.
- `void fbcon_putc(char c)`: dibuja un carácter (interpreta `\n`, `\r`, `\t`, `\f`).
- `extern int fbcon_ready`: 1 si la consola está activa.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Hardware real]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
