---
tipo: componente
area: dave
tags: [componente, dave, syscall]
estado: completo
---

# proc · procesos

**`dave/nt/proc.c`** implementa `NtTerminateProcess`, `NtOpenProcess`, `NtCreateUserProcess`.

## NULL = «yo mismo»

Un `ProcessHandle` nulo significa el proceso actual — es el 99% de los usos (`ExitProcess`). Tratarlo como handle inválido dejaría al binario sin poder terminar, con el sintoma «la caja no sale».

## `dave_nt_process_self`

```c
int dave_nt_process_self(dave_io_ctx_t *c, uint64_t h);
/* 1 = yo · 2 = hijo · 0 = ajeno · -1 = inválido */
```

- `h == DAVE_CURRENT_PROCESS` → 1.
- `h == 0` → -1 (inválido, no «yo»).
- Un handle de proceso → si `obj_id == self_process_id` → 1; si `== child_process_id` → 2; si no → 0 (ajeno).

> El **hijo** (2) comparte el store de objetos pero es un objeto de proceso distinto: devuelve 2 para que los caminos de memoria lo atiendan aparte, y `NtTerminateProcess` lo distinga y no mate al padre.

## `NtCreateUserProcess` — el hijo es un relaunch

La suite de Wine se relanza a sí misma con un token de más («sleep»/«debuggee») y el hijo se queda quieto. `NtCreateUserProcess`:

1. `child_pid = self_process_id + DAVE_NT_ID_STRIDE`, `child_tid = tid + DAVE_NT_ID_STRIDE`.
2. `child_process_id = child_pid`.
3. **Resetea el vspace del hijo** (`dave_io_child_reset`) — un segundo hijo no hereda las vistas del primero.
4. Crea los handles de proceso e hilo.
5. Escribe `PS_CREATE_INFO`: `State` en `+8` (`PsCreateSuccess = 6`) y el pid del hijo en `+48` (`SuccessState`).

## El vspace del hijo (lo que se cerró esta sesión)

Antes: el hijo **compartía** el vspace del padre (divergencia anotada). Ahora tiene **VAD + buffer propios** (`child_vm` + `child_mem`):

- `dave_nt_vm_of(c, who)` / `dave_nt_mem_of(c, who)` seleccionan el VAD/memoria según `who`.
- El respaldo del hijo es un **buffer**, no el espacio del kernel — el hijo nunca corre, solo se mapea y se lee.

> El oráculo lo mide con `get_zero_bits(ptr)` sobre la dirección que devuelve `NtMapViewOfSection` para el HIJO (`virtual.c:1538`): una dirección alta (la del bump del padre) hace que el `zero_bits` salga mal y la respuesta se vaya a `MAPPED_ALIGNMENT` en vez de `INVALID_PARAMETER_4`.

## `NtTerminateProcess` — matar sin tocar el TCB

No se mata en el handler (dejaría la llamada a medio contestar y la reply cap colgada): `exit_requested` marca la terminación y la consume el **fault loop**, que es el único que sabe desmontar una caja.

## API

| Firma | Contrato |
|---|---|
| `int dave_nt_process_self(c, h)` | 1 yo · 2 hijo · 0 ajeno · -1 inválido |
| `static uint32_t nt_create_user_process(ctx, args, out)` | crea el hijo (relaunch) + resetea su vspace (`dave_io_child_reset`) |
| `static uint32_t nt_terminate_process(ctx, args, out)` | marca `exit_requested` (no mata en el handler) |
| `struct dave_vm *dave_nt_vm_of(c, who)` | el VAD que le toca a `who` (hijo → `child_vm`) |
| `const dave_nt_mem_t *dave_nt_mem_of(c, who)` | la memoria que le toca a `who` (hijo → `child_mem`) |

## Formal

Ver [[11 Formal/VAD|VAD]] para el invariante `I_vad` que el vspace del hijo también preserva.

Ver [[vm-vad]], [[thread]], [[mapper]], [[nt-dispatch]].
