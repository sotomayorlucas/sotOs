---
tipo: referencia-codigo
area: runtime-raiz
fuente: sotkernel/rt/src/rt.h
tags: [referencia, codigo, runtime-raiz]
estado: completo
---

# rt/src/rt.h

**Propósito del archivo:** cabecera interna de sotrt (guarda `SOTRT_INTERNAL_H`), incluida por [[rt-src-start.c]] y [[rt-src-sys.c]]. Incluye `sot/stack.h` (estructura `sot_auxv`, constantes `SOT_AT_*`). No define funciones.

## Estructuras y constantes
- `SOTRT_STATIC_TLS` (16384 por defecto, redefinible): tamaño en bytes del bloque estático de TLS del primer hilo (`static_tls` en `start.c`). Si el TLS del programa no cabe, `init_static_tls` no lo instala.

## Declaraciones (sin cuerpo aquí)
- `void sotrt_exit(int code) __attribute__((noreturn))`: definida en `start.c`.
- `long sot_vsyscall(long sysnum, ...)`: definida en `sys.c`; es el destino de `__sysinfo`.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[03 Nucleo/root|root]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
