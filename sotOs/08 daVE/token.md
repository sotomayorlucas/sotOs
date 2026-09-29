---
tipo: componente
area: dave
tags: [componente, dave, syscall]
estado: completo
---

# token · tokens

**`dave/nt/token.c`** implementa el objeto **TOKEN** mínimo.

## Qué implementa

| Syscall | Nota |
|---|---|
| `NtOpenProcessToken` | `TOKEN_QUERY`/`TOKEN_ADJUST_PRIVILEGES` |
| `NtOpenThreadToken` | |
| `NtDuplicateToken` | |
| `NtQueryInformationToken` | `TokenOwner` (SID), `TokenElevation`, `TokenIntegrityLevel` |
| `NtAdjustPrivilegesToken` | `SeDebugPrivilege`, … |
| `NtSetInformationToken` | stub |

## El porqué

> El token es lo que un binario consulta para decidir su **nivel de privilegio** (`SeDebugPrivilege`, `SeImpersonatePrivilege`). Un token mínimo que responde coherente es lo que hace que `whoami`/`OpenProcessToken`/`GetTokenInformation` no se delaten.

## Conceptos

- **SID del owner** — `TokenOwner` devuelve el SID del proceso (p.ej. `S-1-5-18` para SYSTEM).
- **`TokenElevation`** — si el token está elevado (UAC).
- **`TokenIntegrityLevel`** — el nivel de integridad (Medium/High).

## API

| Firma | Contrato |
|---|---|
| `static uint32_t nt_open_process_token(ctx, args, out)` | `TOKEN_QUERY`/`TOKEN_ADJUST_PRIVILEGES` |
| `static uint32_t nt_query_information_token(ctx, args, out)` | `TokenOwner` (SID), `TokenElevation`, `TokenIntegrityLevel` |
| `static uint32_t nt_adjust_privileges_token(ctx, args, out)` | `SeDebugPrivilege`, … |

Ver [[daVE]], [[nt-dispatch]], [[deception-policy]].
