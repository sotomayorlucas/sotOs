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

**Qué hace:** recorre las entradas mientras queden al menos 110 bytes y la magia sea `070701`. Por entrada: decodifica `filesize` y `namesize` en hex (dígito `<= '9'` → `c-'0'`, si no `(c|32)-'a'+10`; no valida que sean dígitos hex); devuelve NULL si `namesize == 0` o `110 + namesize + filesize` no cabe en lo que queda; NULL si el nombre no termina en NUL; NULL si el nombre es `TRAILER!!!` (necesita `namesize >= 11`). Calcula `data = (off+110+namesize+3) & ~3` y `next = (data+filesize+3) & ~3`. Compara el nombre byte a byte con `name` (coincidencia exacta; `"./x"` ≠ `"x"`); si coincide, pone `*size = filesize` (si `size != NULL`) y devuelve `archive + data`. Si no, rechaza (NULL) un `next <= off` o `next > len` y sigue en `next`.
**Parámetros:** `archive` — inicio del cpio en memoria · `len` — su tamaño en bytes · `name` — nombre buscado · `size` — salida opcional.
**Devuelve:** puntero a los datos del archivo (dentro de `archive`, sin copia) o `NULL` si no existe o el cpio está mal formado.
**Estado que toca:** ninguno (solo lectura).
**Precondiciones e invariantes:** no lee fuera de `[archive, archive+len)` en la cabecera ni en el nombre; los datos devueltos pueden terminar hasta 3 bytes más allá de `len`: la comprobación usa `110+namesize+filesize` sin el redondeo de `data` a múltiplo de 4, y la coincidencia de nombre devuelve antes del chequeo `next > len`. Es alcanzable con un archivo cuyo último miembro no tiene el relleno final (un cpio bien formado no lo dispara).
**Usa:** nada · **La usan:** `src/root/bootstrap.c:140`, `src/orch/spawn_native.c:62`, `src/orch/program_image.c:104`, `src/orch/execve.c:556` (buscar el ELF a lanzar, p. ej. para `sot_spawn_configure`).
