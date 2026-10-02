---
tipo: referencia-codigo
area: libsot
fuente: sotkernel/include/sot/cpio.h
tags: [referencia, codigo, libsot]
estado: completo
---

# include/sot/cpio.h

**Propósito del archivo:** lector de archivos cpio «newc» (el formato en que la compilación empaqueta los programas). Solo encabezado, sin asignaciones. Con `SOT_HOST_IPC` solo declara `cpio_get_file` (los tests de host lo reemplazan por una fixture).

## Estructuras y constantes

Formato newc usado por el lector: cada entrada = cabecera de 110 bytes ASCII que empieza con la magia `"070701"`; `c_filesize` son 8 dígitos hex en el offset 54 y `c_namesize` 8 dígitos hex en el offset 94; sigue el nombre (con NUL) desde el offset 110, relleno a múltiplo de 4, los datos, y relleno a múltiplo de 4. La entrada de nombre `TRAILER!!!` cierra el archivo.

## Funciones

### `cpio_get_file`
`static inline const void *cpio_get_file(const void *archive, unsigned long len, const char *name, unsigned long *size)`  ·  `cpio.h:14`

**Qué hace:** recorre las entradas mientras queden al menos 110 bytes y la magia sea `070701`. Por entrada: decodifica `filesize` y `namesize` en hex (dígito `<= '9'` → `c-'0'`, si no `(c|32)-'a'+10`; no valida que sean dígitos hex); devuelve NULL si `namesize == 0` o `110 + namesize + filesize` no cabe en lo que queda (primera comprobación, sin relleno); NULL si el nombre no termina en NUL; NULL si el nombre es `TRAILER!!!` (necesita `namesize >= 11`). Calcula `data = (off+110+namesize+3) & ~3` y valida que los datos entren en el archivo, con el relleno del nombre incluido: `data > len || filesize > len - data` → NULL. Luego `next = (data+filesize+3) & ~3`. Compara el nombre byte a byte con `name` (coincidencia exacta; `"./x"` ≠ `"x"`); si coincide, pone `*size = filesize` (si `size != NULL`) y devuelve `archive + data`. Si no, rechaza (NULL) un `next <= off` o `next > len` y sigue en `next`.
**Parámetros:** `archive` — inicio del cpio en memoria · `len` — su tamaño en bytes · `name` — nombre buscado · `size` — salida opcional.
**Devuelve:** puntero a los datos del archivo (dentro de `archive`, sin copia) o `NULL` si no existe o el cpio está mal formado.
**Estado que toca:** ninguno (solo lectura).
**Precondiciones e invariantes:** no lee fuera de `[archive, archive+len)` en la cabecera, en el nombre ni en los datos devueltos: el relleno de 4 bytes tras el nombre cuenta en el diseño, y `data > len || filesize > len - data` devuelve NULL (antes la comprobación usaba `110+namesize+filesize` sin ese relleno y los datos podían terminar hasta 3 bytes más allá de `len`: arreglado). Un último miembro sin el relleno final sigue siendo aceptado si sus datos caben (la comprobación `next > len` solo corre si el nombre no coincide).
**Usa:** nada · **La usan:** `src/root/bootstrap.c:140`, `src/orch/spawn_native.c:62`, `src/orch/program_image.c:104`, `src/orch/execve.c:556` (buscar el ELF a lanzar, p. ej. para `sot_spawn_configure`).

---
Dónde encaja esto: [[sotKernel y libsot]] · [[12 Desarrollo/Referencia de APIs|Referencia de APIs]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
