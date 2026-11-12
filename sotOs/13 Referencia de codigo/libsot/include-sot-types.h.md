---
tipo: referencia-codigo
area: libsot
fuente: sotkernel/include/sot/types.h
tags: [referencia, codigo, libsot]
estado: completo
---

# include/sot/types.h

**Propósito del archivo:** tipos y constantes básicos que usan los programas de espacio de usuario (anillo 3) de sotOs. Es una capa fina de nombres sobre `sotk/abi.h` ([[include-sotk-abi.h]]): aliases de enteros, derechos de capacidad, atributos de página, el contexto de registros de un hilo detenido y el layout del marco de falta que recibe un handler. Con `SOT_HOST_IPC` además incluye `<sotapi/sotapi.h>` (stub de la API de mensajes heredada de los tests de host). No hace llamadas al kernel.

## Estructuras y constantes

- `sot_word_t`, `sot_cap_t` — `uint64_t`; una palabra de mensaje y un slot de capacidad. `sot_err_t` — `int`. `sot_Uint8/16/32/64` — alias de `uintN_t`.
- `sot_CapNull` (0) — capacidad nula (slot 0, nunca válido como resultado de `sot_cs_give`).
- `sot_MsgMaxLength` = `SOT_MSG_MAX` (120) — palabras máximas de un mensaje.
- `sot_PageBits` = 12, `sot_LargePageBits` = 21, `sot_WordBits` = 64.
- `sot_CapRights_t` (`uint32_t`) y sus constantes: `sot_NoRights` = 0, `sot_CanRead` = `SOT_R` (1), `sot_ReadWrite` = `SOT_R|SOT_W` (3), `sot_AllRights` = `SOT_R|SOT_W|SOT_X` (7). Los bits son los de `SOT_R/W/X` de [[include-sotk-abi.h]].
- `sot_X86_VMAttributes` (`uint32_t`): `sot_X86_Default_VMAttributes` = 0, `sot_X86_ExecuteNever` = 4 (atributos de página; en este archivo son solo constantes, no se consumen aquí).
- `sot_NoError` = 0.
- `sot_UserContext` — registros de un hilo detenido, en este orden: `rip, rsp, rflags, rax, rbx, rcx, rdx, rsi, rdi, rbp, r8..r15, fs_base, gs_base` (20 `sot_word_t`). Ojo: el comentario dice «en el orden de `struct sot_regs`», pero `struct sot_regs` de abi.h guarda `rax..r15, rip, rsp, rflags, fs_base, gs_base`; el orden de `rip/rsp/rflags` es distinto. Quien convierta entre ambas no puede copiar en bloque: `src/lucas/gt.h` (`gt__from_kernel` / `gt__to_kernel`) lo hace campo por campo.
- `sot_TCBFlag` (enum de flags de hilo, `SOT_OBJ_TCB_FLAGS`): `sot_TCBFlag_NoFlag` = 0; `sot_TCBFlag_linuxABI` = 0x2 (cada syscall del hilo se vuelve una falta para su handler: un guest Linux; coincide con «2 = Linux ABI» de `SOT_OBJ_TCB_FLAGS`); `sot_TCBFlag_compat32` = 0x4 (el hilo corre en modo compatibilidad de 32 bits; el scheduler tiene un campo `compat32`).
- Enum anónimo `sot_UnknownSyscall_*` — índices de las palabras del marco de falta que el kernel escribe para una syscall de guest: `RAX`=0, `RBX`=1, `RCX`=2, `RDX`=3, `RSI`=4, `RDI`=5, `RBP`=6, `R8`=7, `R9`=8, `R10`=9, `R11`=10, `R12`=11, `R13`=12, `R14`=13, `R15`=14, `FaultIP`=15, `SP`=16, `FLAGS`=17, `Syscall`=18 (número de syscall), `Length`=19 (cantidad de palabras; igual a `SOT_FAULTFRAME_WORDS`).

## Funciones

### `sot_CapRights_new`
`static inline sot_CapRights_t sot_CapRights_new(int grant_reply, int grant, int can_read, int can_write)`  ·  `types.h:36`

**Qué hace:** arma una máscara de derechos: `SOT_R` si `can_read` es no nulo, `SOT_W` si `can_write` es no nulo. `grant_reply` y `grant` se descartan (`(void)`): existen por compatibilidad de firma con la API heredada; nunca se pone `SOT_X` ni `SOT_GRANT`.
**Parámetros:** `grant_reply`, `grant` — ignorados · `can_read`, `can_write` — booleanos (cualquier no-cero cuenta como verdadero).
**Devuelve:** 0, 1, 2 o 3 (`sot_CapRights_t`).
**Estado que toca:** ninguno (pura).
**Precondiciones e invariantes:** ninguna.
**Usa:** nada · **La usan:** código de usuario que migró de la API heredada.
**Notas:** quien necesite `SOT_GRANT` o `SOT_X` debe armar la máscara a mano.

### `sot_CapRights_get_capAllowRead`
`static inline int sot_CapRights_get_capAllowRead(sot_CapRights_t r)`  ·  `types.h:42`

**Qué hace:** devuelve `(r & SOT_R) != 0`.
**Parámetros:** `r` — máscara de derechos.
**Devuelve:** 1 si el bit de lectura está puesto, 0 si no.
**Estado que toca:** ninguno.
**Precondiciones e invariantes:** ninguna.
**Usa:** nada · **La usan:** código de usuario heredado.

### `sot_CapRights_get_capAllowWrite`
`static inline int sot_CapRights_get_capAllowWrite(sot_CapRights_t r)`  ·  `types.h:43`

**Qué hace:** devuelve `(r & SOT_W) != 0`.
**Parámetros:** `r` — máscara de derechos.
**Devuelve:** 1 si el bit de escritura está puesto, 0 si no.
**Estado que toca:** ninguno.
**Precondiciones e invariantes:** ninguna.
**Usa:** nada · **La usan:** código de usuario heredado.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[12 Desarrollo/Referencia de APIs|Referencia de APIs]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
