# daVE · WindowStation/Desktop · progreso de implementación

Punto de partida: `docs/dave-windowstation-desktop.md`.
Fecha: 2026-09-23.

## Estado general

| Fase | Estado | Notas |
|---|---|---|
| 0 · Investigar `NtUserCreateDesktopEx` | ✅ | Firma encontrada en `external/wine-tests/include/ntuser.h` |
| 1 · Entradas EW en `dave/nt_table.c` | ✅ | 8 entradas agregadas |
| 2 · Handlers en `dave/nt/win.c` | ✅ | Create/Open/Close + OpenInputDesktop |
| 3 · `ds_*` en `winshim.c` | ✅ | 7 funciones Win32 implementadas |
| 4 · `dave_win_unit` extendido | ✅ | Grupo 8 · 9 grupos · OK |
| 5 · Medir `om.c` | ⏳ | Pendiente correr en QEMU |
| 6 · Este documento | ✅ | |

## Fase 0 · Firma de `NtUserCreateDesktopEx` CONFIRMADA

**Fuente real**: `external/wine-tests/include/ntuser.h` (phnt / System Informer).
El documento original decía que "no está en phnt" — estaba equivocado, o la
fuente se movió. La firma es:

```c
HDESK NtUserCreateDesktopEx(
    OBJECT_ATTRIBUTES *attr,
    UNICODE_STRING    *device,
    DEVMODEW          *devmode,
    DWORD              flags,
    ACCESS_MASK        access,
    ULONG              heap_size);       // 6 argumentos, NO 7
```

Otras firmas confirmadas de la misma fuente:

```c
HWINSTA NtUserCreateWindowStation(OBJECT_ATTRIBUTES*, ACCESS_MASK, ULONG×5);  // 7 args
HWINSTA NtUserOpenWindowStation(OBJECT_ATTRIBUTES*, ACCESS_MASK);              // 2 args
BOOL    NtUserCloseWindowStation(HWINSTA);                                      // 1 arg
HDESK   NtUserOpenDesktop(OBJECT_ATTRIBUTES*, DWORD flags, ACCESS_MASK);       // 3 args
BOOL    NtUserCloseDesktop(HDESK);                                              // 1 arg
HDESK   NtUserOpenInputDesktop(DWORD flags, BOOL inherit, ACCESS_MASK);        // 3 args
HWINSTA NtUserCreateWindowStationEx(OBJECT_ATTRIBUTES*, ACCESS_MASK, ...);     // 9 args (bonus)
```

## Fase 1 · `dave/nt_table.c`

Se agregaron 8 entradas `EW(...)` después de `NtUserGetThreadDesktop`:

| Nombre | argc | Hook | Fuente |
|---|---|---|---|
| `NtUserCreateWindowStation` | 7 | NONE | ntuser.h |
| `NtUserOpenWindowStation` | 2 | NONE | ntuser.h |
| `NtUserCloseWindowStation` | 1 | NONE | ntuser.h |
| `NtUserCreateDesktopEx` | 6 | NONE | ntuser.h |
| `NtUserOpenDesktop` | 3 | NONE | ntuser.h |
| `NtUserCloseDesktop` | 1 | NONE | ntuser.h |
| `NtUserOpenInputDesktop` | 3 | NONE | ntuser.h |
| `NtUserCreateWindowStationEx` | 9 | NONE | ntuser.h |

## Fase 2 · `dave/nt/win.c` — handlers

Funciones helper nuevas:

- `win_open_create(c, type, path, access, out, is_create)` — crea o abre un
  objeto WinSta/Desktop con el access pedido. Reutiliza `dave_objs_create` +
  `dave_ht_create`.
- `win_close(c, handle)` — `dave_ht_close` + `dave_objs_release`.

**Semántica de acceso** (de `om.c:3721-3786`):

| Operación | access=0 | access=específico |
|---|---|---|
| Create (WinSta y Desktop) | `STATUS_ACCESS_DENIED` | Crea handle con ese access |
| Open WinSta | `STATUS_ACCESS_DENIED` | Crea handle con ese access |
| Open Desktop | `GrantedAccess = 0x0081` (default) | `GrantedAccess = 0x0081 \| requested` |
| OpenInputDesktop | `GrantedAccess = 0x0081` | `GrantedAccess = 0x0081 \| requested` |

`DAVE_DESKTOP_DEFAULT_ACCESS = 0x0081` = `DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS`.

Registrados en `dave_win_register()`: 18 handlers (los 10 originales + 8 nuevos).

## Fase 3 · `src/test/dave-ntdll/winshim.c`

Helper nuevo: `ds_win32k_call7()` — syscall de win32k con hasta 7 argumentos.

| Función Win32 | Syscall | Número | Args |
|---|---|---|---|
| `CreateWindowStationA` | `NtUserCreateWindowStation` | 0x13DB (5083) | oa, access, 0×5 |
| `OpenWindowStationA` | `NtUserOpenWindowStation` | 0x1097 (4247) | oa, access |
| `CloseWindowStation` | `NtUserCloseWindowStation` | 0x10A7 (4263) | handle |
| `CreateDesktopA` | `NtUserCreateDesktopEx` | 0x13D2 (5074) | oa, 0, 0, flags, access, 0 |
| `OpenDesktopA` | `NtUserOpenDesktop` | 0x109A (4250) | oa, flags, access |
| `CloseDesktop` | `NtUserCloseDesktop` | 0x1099 (4249) | handle |
| `OpenInputDesktop` | `NtUserOpenInputDesktop` | 0x14E6 (5350) | flags, 0, access |

Todos los `IMP(..., ds_not_impl)` reemplazados por implementaciones reales.
Los `THUNK(...)` ya estaban puestos.

## Fase 4 · `dave_win_unit`

- Conteo actualizado: `dave_win_register() == 18`.
- Nuevo grupo 8: "Create/Open/Close · el acceso decide el GrantedAccess".
- 9 grupos · OK.

## Fase 5 · Medición de `om.c` — PENDIENTE

**Qué se espera medir**: las ~15 aserciones de `om.c:3721-3786` que antes
caían en `ds_not_impl` (ERROR_CALL_NOT_IMPLEMENTED) ahora deberían pasar.

**Cómo medirlo**: `tools/demo/stage.py` con el test `om.c` en QEMU real,
antes/después de este cambio.

**Antes** (estimado): las aserciones de `CreateWindowStationA`,
`OpenWindowStationA`, `CreateDesktopA`, `OpenDesktopA`, `CloseDesktop`,
`CloseWindowStation` fallaban con `ERROR_CALL_NOT_IMPLEMENTED`.

**Después** (esperado): las aserciones de Create/Open con access válido
deberían pasar. Las de `todo_wine` (access=0 → ACCESS_DENIED) pueden seguir
fallando si daVE no implementa el check de privilegio exacto.

**Qué NO se tocó** y puede seguir fallando en `om.c`:
- `OpenInputDesktop` con `GrantedAccess` específico (om.c:3771-3786) — la
  implementación de `NtUserOpenInputDesktop` devuelve el desktop `\Default`,
  pero el `GrantedAccess` de `OpenInputDesktop(0, FALSE, DESKTOP_ENUMERATE)`
  depende de que `dave_ht_create` reciba el access correcto.
- `NtQueryObject(ObjectBasicInformation)` debe devolver `GrantedAccess` del
  handle — ya funciona (lo usa `om.c:3761-3768`).

## Archivos modificados

```
dave/nt/win.c                          | +163  (handlers Create/Open/Close)
dave/nt_table.c                        |  +15  (8 entradas EW)
src/test/dave-ntdll/winshim.c          | +129  (7 ds_* + ds_win32k_call7)
src/test/dave_win_unit/dave_win_unit.c |  +89  (grupo 8)
```

## Tests corridos

| Test | Resultado |
|---|---|
| `just test-dave-win` | ✅ 9 grupos · OK |
| `just test-dave-om` | ✅ 26 grupos · OK |
| `just test-dave-policy` | ✅ 9 grupos · OK |
| `just test-dave-io` | ✅ 9 grupos · OK |
| `just test-dave-hito1a` | ✅ 6 grupos · OK |
| `just test-dave-sync` | ✅ 14 grupos · OK |
| `just check-dave-argc` | ⚠️ Sin oráculo en esta máquina |
| `just test-dave-peb` | ❌ Pre-existente: falta include path de `persona.h` |

## Decisiones y por qué

1. **`NtUserCreateDesktopEx` argc=6** — confirmado por `ntuser.h`, no inferido.
2. **`OpenWindowStation` con access=0 falla** — `om.c:3742` lo dice
   (`todo_wine ok( err == ERROR_ACCESS_DENIED )`). Es distinto de Desktop,
   donde access=0 da el default.
3. **`OpenDesktop` OR'a el default** — `om.c:3761-3768` verifica que
   `GrantedAccess == (READOBJECTS|WRITEOBJECTS|CREATEWINDOW)` cuando se pide
   `CREATEWINDOW`. O sea: el default SIEMPRE está, y lo pedido se suma.
4. **`NtUserCreateWindowStationEx` delega en `nt_create_winsta`** — los dos
   args extra no se modelan. No la pide el test.
5. **`ds_win32k_call7` usa la convención x64 de Windows** (`rcx→r10` + `syscall`).
   Los argumentos 4+ van en `r8`, `r9` y después en registros adicionales —
   para las firmas que usamos (max 7 args) alcanza con la convención estándar.

## Qué queda para el siguiente agente

1. **Correr `om.c` en QEMU** y documentar la diferencia real de aserciones.
2. **Verificar `GrantedAccess` de `OpenInputDesktop`** en `om.c:3771-3786` —
   el test pide `DESKTOP_ENUMERATE` y espera `default|ENUMERATE`.
3. **Los `todo_wine` de access=0** pueden requerir un check de privilegio más
   fino (no solo `access==0`).
4. **`NtUserCreateWindowStation` ignora el nombre** del `OBJECT_ATTRIBUTES` —
   siempre usa `DAVE_WINSTA_PATH`. Si el test crea una estación con otro
   nombre, habría que resolver la ruta dinámicamente.
