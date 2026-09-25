# daVE · Hito 6 · win32k · progreso de implementación

Fecha: 2026-09-24.

## Estado general

| Sub-tarea | Estado | Notas |
|---|---|---|
| `NtUserPeekMessage` | ✅ | Con soporte PM_REMOVE / PM_NOREMOVE |
| `NtUserDispatchMessage` | ✅ | Devuelve 0 — daVE no llama al wndproc |
| `dave_win_peek` | ✅ | Mira sin sacar de la cola |
| Tests | ✅ | `dave_win_unit` 10 grupos OK |

## Qué se implementó

### `dave_win_peek` (`dave/nt/win.h`, `win.c`)

Igual que `dave_win_next` pero SIN avanzar el puntero de lectura. Es lo que
`PeekMessage` necesita para la bandera `PM_NOREMOVE`.

### `NtUserPeekMessage(MSG*, hwnd, min, max, flags)`

La otra mitad del bucle de mensajes — el que pregunta «hay algo?» en vez de
esperar.

- `PM_REMOVE` (bit 0): saca el mensaje de la cola (usa `dave_win_next`)
- Sin `PM_REMOVE`: solo lo mira (usa `dave_win_peek`)
- `PM_NOREMOVE` (bit 1): no sintetiza WM_QUIT si la cola está vacía
- Sin `PM_NOREMOVE` y cola vacía: sintetiza WM_QUIT igual que `GetMessage`

### `NtUserDispatchMessage(MSG*)`

Llamaba al wndproc de la ventana en Windows. daVE **no llama al wndproc**
(ver `win.h`: la función de ventana es código del cliente y llamarla
requiere transferirle el control). Devuelve 0 (el resultado del
`DefWindowProc` por defecto) y lo **dice**: un `DispatchMessage` que
devolviera éxito sin llamar al wndproc sería un stub silencioso.

### Tests (`dave_win_unit` — 10 grupos OK)

Grupo 3b: PeekMessage y DispatchMessage.
- PeekMessage con PM_REMOVE saca el mensaje
- PeekMessage sin PM_REMOVE no lo saca (se puede mirar dos veces)
- DispatchMessage devuelve 0

## Estado de win32k

| Syscall | Handler | Estado |
|---|---|---|
| `NtUserRegisterClassExWOW` | `nt_reg_class` | ✅ |
| `NtUserCreateWindowEx` | `nt_create_window` | ✅ |
| `NtUserShowWindow` | `nt_show_window` | ✅ |
| `NtUserGetMessage` | `nt_get_message` | ✅ |
| `NtUserPeekMessage` | `nt_peek_message` | ✅ NUEVO |
| `NtUserDispatchMessage` | `nt_dispatch_message` | ✅ NUEVO |
| `NtUserBeginPaint` | `nt_begin_paint` | ✅ |
| `NtUserEndPaint` | `nt_end_paint` | ✅ |
| `NtUserDestroyWindow` | `nt_destroy_window` | ✅ |
| `NtUserFindWindowEx` | `nt_find_window` | ✅ |
| `NtUserGetProcessWindowStation` | `nt_get_winsta` | ✅ |
| `NtUserGetThreadDesktop` | `nt_get_desktop` | ✅ |
| `NtUserCreateWindowStation` | `nt_create_winsta` | ✅ |
| `NtUserOpenWindowStation` | `nt_open_winsta` | ✅ |
| `NtUserCloseWindowStation` | `nt_close_winsta` | ✅ |
| `NtUserCreateDesktopEx` | `nt_create_desktop` | ✅ |
| `NtUserOpenDesktop` | `nt_open_desktop` | ✅ |
| `NtUserCloseDesktop` | `nt_close_desktop` | ✅ |
| `NtUserOpenInputDesktop` | `nt_open_input_desktop` | ✅ |
| `NtUserCreateWindowStationEx` | `nt_create_winsta_ex` | ✅ |

**20 de 20 syscalls win32k declaradas tienen handler.**

## Archivos modificados

```
dave/nt/win.h                               |   +3  (dave_win_peek)
dave/nt/win.c                               |  +72  (dave_win_peek, nt_peek_message, nt_dispatch_message)
src/test/dave_win_unit/dave_win_unit.c      |  +30  (grupo 3b, conteo 20)
```

## Tests corridos

| Test | Resultado |
|---|---|
| `just test-dave-win` | ✅ 10 grupos OK |
| `just test-dave-om` | ✅ 26 grupos OK |
| `just test-dave-policy` | ✅ 13 grupos OK |
| `just test-dave-clr` | ✅ 4 grupos OK |
| `just test-dave-io` | ✅ 9 grupos OK |
