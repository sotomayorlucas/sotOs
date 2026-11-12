---
tipo: referencia-codigo
area: runtime-raiz
fuente: sotkernel/root/root.ld
tags: [referencia, codigo, runtime-raiz]
estado: completo
---

# root/root.ld

**Propósito del archivo:** script de enlace de la tarea raíz y del benchmark (`ld -T root/root.ld -z max-page-size=4096 -nostdlib -static`). Define el layout del ELF64 que el kernel carga como módulo de arranque. Ojo: sí existe otro script, `sotkernel/rt/root.lds`, que usa el root de producción (`src/root`, enlazado con `-Wl,-e_sot_start`, ver `CMakeLists.txt:69`): añade `.tdata`/`.tbss` con los símbolos `_tdata_start/_tdata_end/_tbss_start/_tbss_end` que lee `src/root/start.c` (`INSERT AFTER .rodata`). No existe `rt/src/root.lds`, y `root/root.ld` (este) no define esos símbolos.

## Layout
- `ENTRY(_start)`: símbolo de [[root-start.S]]. La prueba de arranque espera `entry 8000400000`.
- `PHDRS`: tres segmentos `PT_LOAD`: `text` con flags 5 (R+X), `rodata` con flags 4 (R) y `data` con flags 6 (R+W). Ninguno es W+X: es lo que comprueba el kernel (W^X) al cargar el módulo.
- Base `0x0000008000400000` ("dentro de la mitad de usuario, por encima de USER_BASE", dice el comentario).
- `.text` (`*(.text .text.*)`) en el segmento `text`; `. = ALIGN(4096)`; `.rodata` en `rodata`; `. = ALIGN(4096)`; `.data` seguido de `.bss` (`*(.bss .bss.*) *(COMMON)`) en `data`. Cada segmento empieza en página propia. La parte `.bss` se extiende en memoria más allá del tamaño en archivo.
- `/DISCARD/`: `.comment`, `.eh_frame` y `.note.*` se descartan.
- Como `start.o` se enlaza primero, `_start` queda al inicio de `.text`, en la base (dato visto en la prueba, no forzado por el script).

---
Dónde encaja esto: [[sotKernel y libsot]] · [[03 Nucleo/root|root]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
