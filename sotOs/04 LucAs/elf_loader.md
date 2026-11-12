---
tipo: componente
area: lucas
tags: [componente, lucas, elf]
estado: completo
---

# elf_loader · carga de ELF

Dos archivos cargan un binario Linux en el vspace del sotBox.

## `elf_loader.c` — validación e introspección

- Valida ELF64 x86_64: magic (`\x7fELF`), clase, endianness, `e_type` EXEC/DYN, machine, tabla PHDR.
- Decide si el binario es **estático** o **dinámico** y extrae entry point e intérprete (`PT_INTERP`).
- No mapea nada: solo clasifica y reporta.

```c
int  lucas_elf_validate(const void *bytes, size_t n);
uint64_t lucas_elf_entry(const void *bytes, size_t n);
int  lucas_elf_is_dynamic(const void *bytes, size_t n);
int  lucas_elf_get_interp(const void *bytes, size_t n, char *out, size_t cap);
```

## `elf_segments.c` — mapeo de segmentos

- Mapea los `PT_LOAD` al vspace del cliente vía libsot (`sot_elf_parse` + `sot_guest_elf_load`).
- Reserva páginas/frames, copia datos, y registra el *span real* de la imagen (`img_lo`/`img_hi`) y el **triple PHDR** (para glibc-static).

```c
int lucas_elf_load_into_client(lucas_state_t *st, const void *bytes, size_t n);
```

Registra `bin_phnum`/`bin_phdr_vaddr` (los tres PHDR que glibc-static espera) y `img_lo`/`img_hi`.

## `lucas_l1.c` — el arranque completo

```c
int create_client_vspace(lucas_state_t *st);
int lucas_elf_load_program(lucas_state_t *st, const void *bytes, size_t n);
int lucas_run_l1(lucas_state_t *st, ...);
```

Orquesta: `create_client_vspace` → cargar ELF (estático o dinámico) → `stack_setup` (auxv + stack) → TCB/fault EP → `fault_loop`.

## El porqué de la separación

> `elf_loader.c` decide **qué es**; `elf_segments.c` **lo pone** en el vspace. Separar la validación del mapeo es lo que hace que la clasificación sea host-testable sin arrancar una máquina.

Ver [[LucAs]], [[03 Nucleo/orch|spawn]], [[03 Nucleo/orch|execve]].
