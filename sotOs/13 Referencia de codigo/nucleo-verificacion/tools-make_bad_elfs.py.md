---
tipo: referencia-codigo
area: nucleo-verificacion
fuente: sotkernel/tools/make_bad_elfs.py
tags: [referencia, codigo, nucleo-verificacion, herramientas]
estado: completo
---

# tools/make_bad_elfs.py

**Propósito del archivo:** genera módulos de arranque hostiles para el cargador ELF del kernel: cada archivo es la imagen buena del root task con UNA sola cosa mal. Los consume [[tools-qemu_test.sh]] para comprobar que el kernel rechaza el módulo y sigue arrancando.

**Argumentos:** `make_bad_elfs.py good.elf outdir` (crea `outdir` si no existe; escribe `outdir/<nombre>.elf` e imprime los nombres ordenados en una línea).
**Qué hace:** lee `good.elf`; obtiene `e_phoff` (offset 32, `<Q`), `e_phentsize` y `e_phnum` (offset 54, `<HH`). Los campos de `Elf64_Phdr` que parchea: `p_type` +0, `p_flags` +4, `p_vaddr` +16, `p_filesz` +32.
Variantes escritas (11): `wx_segment` (flags del primer segmento = 7, R+W+X); `entry_outside` (`e_entry = 0x1000`, fuera de todo segmento); `kernel_vaddr` (`p_vaddr = 0x100000`, dentro del kernel mapeado en identidad); `filesz_gt_memsz` (`p_filesz = 1 MiB`); `truncated` (el archivo cortado a un tercio); `phoff_overflow` (`e_phoff = 0xFFFFFFFFFFFFFFF0`: `phoff + n*size` envuelve); `vaddr_overflow` (`p_vaddr = 0xFFFFFFFFFFFFF000`: `vaddr + memsz` envuelve o sale de la mitad de usuario); `overlap` (el segmento 1 con el `p_vaddr` del segmento 0: dos segmentos en una página); `not_elf` (todo ceros, mismo largo); `wrong_machine` (`e_machine = 3`, i386); `no_load` (`p_type` del primer segmento = 6, `PT_PHDR`: no queda ningún `PT_LOAD` de texto).
**Qué defecto detecta:** un cargador ELF que acepte W+X, entrada fuera de segmentos, solape con el kernel, tamaños incoherentes, desbordamientos aritméticos, truncamiento, no-ELF, máquina equivocada o ausencia de segmentos cargables. Espera que el kernel imprima `root: the boot module is not a loadable ELF64 executable: refused` (ver [[tools-qemu_test.sh]]).

## Funciones

### `ph`
`def ph(i)`  ·  `make_bad_elfs.py:10`

**Qué hace:** devuelve el offset en el archivo de la i-ésima cabecera de programa: `phoff + i * phentsize`.
**La usan:** todas las variantes que tocan segmentos.

### `put`
`def put(name, data)`  ·  `make_bad_elfs.py:11`

**Qué hace:** escribe `data` (bytes) en `outdir/<name>.elf`.

### `patch`
`def patch(fmt, off, val)`  ·  `make_bad_elfs.py:12`

**Qué hace:** copia `good` a un `bytearray`, hace `struct.pack_into(fmt, b, off, val)` y devuelve los bytes (no modifica `good`).
**Parámetros:** `fmt` — formato `struct` (`<I`, `<Q`, `<H`); `off` — offset; `val` — valor.
**Notas:** las variantes con `ph(1)` suponen que la imagen tiene al menos dos cabeceras de programa (no verificado qué pasa si no).

---
Dónde encaja esto: [[Gates]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
