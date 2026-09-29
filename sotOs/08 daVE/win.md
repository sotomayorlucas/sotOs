---
tipo: componente
area: dave
tags: [componente, dave, win32k]
estado: completo
---

# win · WIN32K (Hito 6)

**`dave/nt/win.c`** implementa la **segunda tabla de NT**: las `NtUser*`/`NtGdi*` de **WIN32K**, que en Windows viven en `win32u.dll` (no en ntdll).

## Qué implementa

`NtUserCreateWindowEx` (15 argumentos), `NtUserRegisterClass`, `NtUserShowWindow`, `NtUserUpdateWindow`, `NtUserGetMessage`, `NtUserDispatchMessage`, `NtUserDestroyWindow`, `NtGdiBeginPaint`, `NtUserFindWindowEx`, …

## La distinción clave (`ret_value`)

> Las de WIN32K devuelven un **VALOR** (un `HWND`, un `BOOL`, un `HDC`), no un `NTSTATUS`. Es la marca `EW` en la tabla (`ret_value = 1`). Poner siempre el NTSTATUS hace que `NtUserCreateWindowEx` conteste 0 en el éxito — el valor de «fallo» para el que llama — y el programa se va por su rama de error DESPUÉS de que la ventana se creó bien.

## `DAVE_NT_MAX_ARGS = 16`

El límite de argumentos estaba dimensionado para ntdll (la más larga es `NtCreateFile` con 11); `NtUserCreateWindowEx` toma **quince**. Quedarse corto no daba un error legible: el decodificador rechazaba el marco y la llamada devolvía `ACCESS_VIOLATION`.

## El ciclo de ventana (Hito 6)

Registrar la clase → crear → mostrar → bombear mensajes → pintar → cerrar, por `syscall` crudo de WIN32K con números sacados de `win32u.dll` (ninguno inventado). El gate lo verifica: `daVE/gui: ventana creada, pintada y cerrada`.

## La evasión que va con ella

`NtUserFindWindowEx` buscando la ventana de un depurador por su clase (OLLYDBG) — daVE contesta la **verdad** (no hay ninguna) y lo cuenta.

## API

| Firma | Contrato |
|---|---|
| `static uint32_t nt_user_create_window_ex(ctx, args, out)` | 15 args; devuelve un VALOR (HWND), no NTSTATUS (`ret_value = 1`) |
| `static uint32_t nt_user_get_message(ctx, args, out)` / `nt_user_dispatch_message` | el bombeo de mensajes |
| `static uint32_t nt_user_find_window_ex(ctx, args, out)` | contesta la verdad (no hay OLLYDBG) |

Ver [[daVE]], [[nt-dispatch]], [[01 Introduccion/Milestones (Hitos)|Hito 6]].
