---
tipo: referencia-codigo
area: x86-cpu-smp
fuente: sotkernel/core/arch/x86_64/acpi.c
tags: [referencia, codigo, x86-cpu-smp]
estado: completo
---

# core/arch/x86_64/acpi.c

**Propósito del archivo:** recorre RSDP → XSDT/RSDT → MADT para obtener los APIC ID de los procesadores habilitados y la dirección del primer I/O APIC. El firmware no es de confianza: cada tabla se valida por checksum y cada longitud/offset se compara con la tabla que lo contiene. Corre en anillo 0 durante el arranque, con el mapa de identidad de arranque todavía vivo (las tablas ACPI no están en las tablas del kernel). Lo llama `smp_prepare` ([[x86_64-smp.c]]); sus globales los lee [[x86_64-irq.c]]. Interfaz en [[x86_64-acpi.h]].

## Estructuras y constantes
- `struct sdt_header` (`acpi.c:11`, packed): cabecera común de toda tabla ACPI. `sig[4]` firma ASCII; `length` bytes de la tabla entera (cabecera incluida); `revision`; `checksum` (la suma de todos los bytes de la tabla debe dar 0 mod 256); `oem[6]`, `oem_table[8]`, `oem_rev`, `creator`, `creator_rev` (informativos, no se usan).
- `acpi_ioapic_addr` / `acpi_ioapic_gsi_base` (`acpi.c:20`): globales que escribe `acpi_find_cpus` con la dirección física MMIO y la GSI base del primer I/O APIC de la MADT. 0 en `acpi_ioapic_addr` = ninguno encontrado.

## Funciones

### `sum_ok`
`static int sum_ok(const void *p, uint32_t n)`  ·  `acpi.c:22`

**Qué hace:** suma los `n` bytes desde `p` en un `uint8_t` (módulo 256) y devuelve si el resultado es 0.
**Parámetros:** `p` — inicio del bloque (no se valida) · `n` — cantidad de bytes.
**Devuelve:** 1 si el checksum cierra, 0 si no. Con `n == 0` devuelve 1.
**Estado que toca:** ninguno (solo lee memoria).
**Precondiciones e invariantes:** `[p, p+n)` debe ser legible (el llamador lo garantiza con `length` ya acotado).
**Usa:** nada · **La usan:** `scan_rsdp`, `find_table`.

### `scan_rsdp`
`static const uint8_t *scan_rsdp(uint64_t lo, uint64_t hi)`  ·  `acpi.c:33`

**Qué hace:** barre direcciones físicas desde `lo` en pasos de 16 bytes mientras `a + 20 <= hi`, buscando la firma `"RSD PTR "` (8 bytes) y que los primeros 20 bytes sumen 0 (checksum del RSDP v1).
**Parámetros:** `lo`, `hi` — rango físico a barrer (se accede por identidad).
**Devuelve:** puntero al RSDP o `NULL`.
**Estado que toca:** ninguno.
**Precondiciones e invariantes:** el rango debe estar mapeado (mapa de arranque). No valida el checksum extendido de RSDP v2 (los 36 bytes).
**Usa:** `sum_ok` · **La usan:** `acpi_find_cpus`.
**Notas:** el requisito `a + 20 <= hi` es la razón del comentario en `acpi_find_cpus`: con una ventana de 16 bytes el bucle nunca corría.

### `find_table`
`static const struct sdt_header *find_table(const struct sdt_header *root, int wide, const char *sig)`  ·  `acpi.c:46`

**Qué hace:** valida la tabla raíz (`length >= sizeof(*root)` y checksum) y recorre sus entradas (`(length - 36) / esz`, con `esz` 8 si `wide` — XSDT — o 4 — RSDT). Para cada entrada toma la dirección física, la trata como `sdt_header` y devuelve la primera cuya firma coincide con `sig` (4 bytes), con `length >= sizeof` y checksum correcto.
**Parámetros:** `root` — XSDT o RSDT · `wide` — 1 si las entradas son de 64 bits · `sig` — firma de 4 caracteres (p. ej. `"APIC"`).
**Devuelve:** la tabla, o `NULL` si la raíz es inválida o no hay ninguna que cumpla.
**Estado que toca:** ninguno.
**Precondiciones e invariantes:** lee `t->sig` y `t->length` de cada entrada sin verificar que la dirección sea legible (confía en el mapa de identidad de arranque, que cubre solo 0..4 GiB: una dirección de tabla por encima de 4 GiB, posible en una XSDT, provocaría un #PF; y como `smp_prepare` corre antes de `cpu_tables_init` (`main.c:181` frente a `main.c:184`) todavía no hay IDT del kernel que lo atienda).
**Usa:** `sum_ok` · **La usan:** `acpi_find_cpus`.

### `acpi_find_cpus`
`unsigned acpi_find_cpus(uint64_t rsdp_hint, uint32_t *apic_ids, unsigned max)`  ·  `acpi.c:66`

**Qué hace:** (1) si `rsdp_hint != 0`, busca el RSDP en `[hint&~15, +32)` (con `scan_rsdp` y su condición `a + 20 <= hi` eso prueba una sola dirección, `hint&~15`); si no aparece, barre el área BIOS `0xE0000..0x100000`. Sin RSDP devuelve 0. (2) Elige XSDT si `rsdp[15] >= 2` (revisión) y el campo de 64 bits en offset 24 no es 0; si no, RSDT (offset 16, 32 bits). (3) Busca la tabla `"APIC"` (MADT); sin ella devuelve 0. (4) Recorre las entradas de la MADT desde `madt + 36 + 8` hasta `madt->length`, mientras `e+2 <= end`, `e[1] >= 2` (longitud mínima, evita bucle infinito), `e+e[1] <= end` y `n < max`:
 - tipo 1 (I/O APIC, `len >= 12`): si `acpi_ioapic_addr == 0` guarda la dirección (`e+4`) y la GSI base (`e+8`); los I/O APIC siguientes se ignoran.
 - tipo 0 (local APIC, `len >= 8`): si `e[4] & 1` (enabled) guarda `e[3]` (APIC ID de 8 bits).
 - tipo 9 (local x2APIC, `len >= 16`): si `flags` (`e+8`) bit 0, guarda el ID de 32 bits de `e+4`.
 - otros tipos se saltan por su longitud.
**Parámetros:** `rsdp_hint` — dirección física dada por el cargador (0 = ninguna) · `apic_ids` — arreglo de salida, dueño del llamador · `max` — capacidad de `apic_ids`.
**Devuelve:** cantidad de CPU habilitadas escritas (0 = no hay RSDP/MADT).
**Estado que toca:** escribe `acpi_ioapic_addr`, `acpi_ioapic_gsi_base` (solo si estaban en 0) y `apic_ids[0..n)`.
**Precondiciones e invariantes:** mapa de identidad de arranque vivo. Si el llamador la invoca dos veces, el I/O APIC no se reescribe (guarda `== 0`).
**Usa:** `scan_rsdp`, `find_table` · **La usan:** `smp_prepare` ([[x86_64-smp.c]]).
**Notas:** el orden de `apic_ids` es el de la MADT; no garantiza que la BSP esté en el índice 0 (lo arregla `smp_prepare`/`smp_start`). Entradas locales-APIC con ID 0xFF (reservado) no se filtran (no verificado que importe).

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Hardware real]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
