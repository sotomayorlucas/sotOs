---
tipo: referencia-codigo
area: libsot
fuente: sotkernel/include/sot/elf.h
tags: [referencia, codigo, libsot]
estado: completo
---

# include/sot/elf.h

**Propósito del archivo:** frente de carga ELF64 (solo el análisis). `sot_elf_parse` convierte una imagen no confiable en un plan de carga o la rechaza: nunca lee fuera de `[buf, buf+len)` y nunca devuelve un plan que el cargador no pueda cumplir (segmentos disjuntos por página, ninguno escribible Y ejecutable salvo bandera, entrada dentro de código). Lo consumen [[include-sot-load.h]], [[include-sot-spawn.h]] y [[include-sot-guest.h]].

## Estructuras y constantes

- `SOT_ELF_MAXSEG` = 16 — segmentos `PT_LOAD` máximos del plan.
- `SOT_ELF_USER_TOP` = `0x0000800000000000` — fin del espacio de usuario (2^47).
- `SOT_ELF_MAX_MEM` = 1 GiB — tope de `memsz` por segmento.
- `SOT_ELF_PAGE` = 4096.
- `SOT_ELF_ALLOW_WX` = 1 — bandera de `sot_elf_parse_flags`: acepta segmentos escribibles y ejecutables a la vez.
- `struct sot_elf_seg`: `va` (inicio del mapeo, alineado a página), `pages` (páginas a mapear; cubre `memsz` más el desplazamiento dentro de página), `off`/`filesz` (bytes a copiar desde la imagen), `dst` (dirección virtual destino = `va` + desplazamiento en página; el resto de las páginas queda en cero), `rights` (`SOT_R|SOT_W|SOT_X` como 1|2|4).
- `struct sot_elf_plan`: `entry`, `nseg`, `seg[SOT_ELF_MAXSEG]`.

## Funciones

### `sot_elf_u16`
`static inline uint16_t sot_elf_u16(const uint8_t *p)`  ·  `elf.h:29`

**Qué hace:** lee 2 bytes little-endian: `p[0] | p[1] << 8`.
**Parámetros:** `p` — al menos 2 bytes legibles.
**Devuelve:** el valor.
**Estado que toca:** ninguno.
**La usan:** `sot_elf_parse_flags`, `sot_spawn_launch`.

### `sot_elf_u32`
`static inline uint32_t sot_elf_u32(const uint8_t *p)`  ·  `elf.h:30`

**Qué hace:** lee 4 bytes little-endian.
**Parámetros:** `p` — 4 bytes legibles.
**Devuelve:** el valor.
**Estado que toca:** ninguno.
**La usan:** `sot_elf_u64`, `sot_elf_parse_flags`, `sot_spawn_launch`.

### `sot_elf_u64`
`static inline uint64_t sot_elf_u64(const uint8_t *p)`  ·  `elf.h:31`

**Qué hace:** lee 8 bytes little-endian como dos `sot_elf_u32` (bajo y alto).
**Parámetros:** `p` — 8 bytes legibles.
**Devuelve:** el valor.
**Estado que toca:** ninguno.
**Usa:** `sot_elf_u32` · **La usan:** `sot_elf_parse_flags`, `sot_spawn_launch`.

### `sot_elf_parse_flags`
`static inline int sot_elf_parse_flags(const uint8_t *buf, size_t len, struct sot_elf_plan *plan, unsigned flags_)`  ·  `elf.h:37`

**Qué hace:** pone `plan->nseg = 0` y valida, en orden (cualquier violación devuelve -1): `len >= 64` y magia `\x7fELF`; `EI_CLASS = 2` (64 bits), `EI_DATA = 1` (little endian), `EI_VERSION = 1`; `e_type == 2` (ET_EXEC: solo imágenes dependientes de posición, sin relocaciones); `e_machine == 62` (x86-64); lee `e_entry` (+24) y `e_phoff` (+32); `e_phentsize == 56`; `e_phnum` (+56) entre 1 y 64 y que la tabla quepa (`phoff <= len` y `phnum*56 <= len - phoff`). Para cada program header: salta los que no son `PT_LOAD` (tipo 1); exige `memsz != 0`, `filesz <= memsz`, `memsz <= SOT_ELF_MAX_MEM`, `off <= len` y `filesz <= len - off`, `va < SOT_ELF_USER_TOP` y `memsz <= USER_TOP - va`; rechaza `PF_W|PF_X` (flags 2 y 1) salvo que `flags_ & SOT_ELF_ALLOW_WX`; rechaza más de `SOT_ELF_MAXSEG` segmentos; calcula `lo = va` redondeado hacia abajo y `hi = va+memsz` hacia arriba a página; rechaza si comparte página con un segmento anterior (`lo < b && a < hi`). Guarda el segmento (`va = lo`, `pages = (hi-lo)/4096`, `off`, `filesz`, `dst = va` original, `rights` convertidos de PF_R(4)/PF_W(2)/PF_X(1) a 1/2/4). Marca `entry_ok` si el segmento es ejecutable y `entry` cae en `[va, va+memsz)`. Al final exige `nseg > 0` y `entry_ok`, y fija `plan->entry`.
**Parámetros:** `buf`/`len` — imagen no confiable · `plan` — salida · `flags_` — `SOT_ELF_ALLOW_WX` o 0.
**Devuelve:** 0 y `*plan` completo; -1 ante cualquier defecto. En fallo `plan->nseg` puede quedar con un valor parcial y `plan->entry` sin escribir: el plan no es utilizable.
**Estado que toca:** solo `*plan`.
**Precondiciones e invariantes:** garantiza que los accesos `img[off + ...]` posteriores de `sot_elf_load` están dentro de `len`. No valida alineación de `off` respecto de `va`.
**Usa:** `sot_elf_u16/u32/u64` · **La usan:** `sot_elf_parse`, `sot_spawn_configure`, `src/lucas/gm.h:246`.
**Notas:** el dedupe de «misma página» es lo que permite al cargador mapear cada página con los derechos de un único segmento.

### `sot_elf_parse`
`static inline int sot_elf_parse(const uint8_t *buf, size_t len, struct sot_elf_plan *plan)`  ·  `elf.h:107`

**Qué hace:** `sot_elf_parse_flags(buf, len, plan, 0)` (rechaza W+X).
**Devuelve:** 0 o -1.
**Usa:** `sot_elf_parse_flags` · **La usan:** `root/root_main.c:985` y las pruebas de host `tests/host/libsot/{elf,load,guest}_test.c`; el código de producción (`src/lucas/gm.h:246`) llama directamente a `sot_elf_parse_flags` con `SOT_ELF_ALLOW_WX`.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[12 Desarrollo/Referencia de APIs|Referencia de APIs]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
