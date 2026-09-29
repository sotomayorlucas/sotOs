---
tipo: componente
area: dave
tags: [componente, dave, syscall]
estado: completo
---

# reg · registro

**`dave/nt/reg.c`** implementa el registro NT sobre **`dave/reg/store.c`**.

## Qué implementa

`NtCreateKey`, `NtOpenKey`, `NtQueryKey`, `NtQueryValueKey`, `NtSetValueKey`, `NtEnumerateKey`, `NtEnumerateValueKey`, `NtDeleteKey`, `NtDeleteValueKey`, `NtFlushKey`, `NtLoadKey` (stub).

## El store (`dave/reg/store.c`)

Un registro en memoria con **claves** y **valores**, accesible por `obj_id`. El prefijo `\REGISTRY\` es la forma en que los programas abren `HKLM`/`HKCU`.

## El porqué

> El registro es lo que un recon lee para decidir qué máquina es: `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` (el `ProductName`), la arquitectura, la versión. Una respuesta coherente hace que la caja se parezca a un Windows real; un `NOT_IMPLEMENTED` la delata.

## API

| Firma | Contrato |
|---|---|
| `static uint32_t nt_create_key(ctx, args, out)` / `nt_open_key` | `\REGISTRY\` → clave del store |
| `static uint32_t nt_query_value_key(ctx, args, out)` / `nt_set_value_key` | leer/escribir valores |

## Formal

La categoría `DAVE_HOOK_REGISTRY` (ver [[nt-dispatch]]) es lo que una política miente sobre el registro.

Ver [[daVE]], [[nt-dispatch]], [[deception-policy]].
