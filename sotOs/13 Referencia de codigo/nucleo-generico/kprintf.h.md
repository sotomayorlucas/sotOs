---
tipo: referencia-codigo
area: nucleo-generico
fuente: sotkernel/core/kprintf.h
tags: [referencia, codigo, nucleo-generico]
estado: completo
---

# core/kprintf.h

**Propósito del archivo:** interfaz de salida por consola del anillo 0. Sin asignación, sin locale, sin coma flotante. Implementación del formateo en [[kprintf.c]].

## Estructuras y constantes
Ninguna.

## Funciones
Sólo prototipos, sin cuerpo en este archivo:
- `void console_putc(char)`: la provee la capa de arquitectura (`arch/x86_64/serial.c:24` define una; `fbcon.c` y `syscall.c` también la mencionan, no verificado cuál se enlaza en cada configuración).
- `void kvprintf(const char *, va_list)` y `void kprintf(const char *, ...)` (con `__attribute__((format(printf, 1, 2)))`): documentadas en [[kprintf.c]].

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Modelo de capacidades]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
