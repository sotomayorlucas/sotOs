# daVE · WindowStation/Desktop · lo que hace falta para arrancar

Punto de partida para retomar el hito de `om.c` (~15 fallas, líneas
3721-3766 del fuente real de Wine, `external/wine-tests/dlls/ntdll/tests/om.c`)
sin repetir la investigación. Ninguna de las dos pasadas que llegaron hasta
acá tocó código — las dos se frenaron a propósito al llegar a syscalls de
win32k sin documentar, en vez de inventar semántica. Esto junta lo que
hacía falta para no volver a frenarse en el mismo punto.

## Qué ejercita el test

Seis funciones **Win32** (no `Nt*` directas), sobre los nombres fijos
`"WinSta0"` y `"default"`:

```
CreateWindowStationA / OpenWindowStationA / CloseWindowStation
CreateDesktopA       / OpenDesktopA       / CloseDesktop
```

Ya están enganchadas en el arnés (`src/test/dave-ntdll/winshim.c:2513-2578,
3077-3095`) como `IMP(..., ds_not_impl)` — el arnés las reconoce, están sin
implementar del lado de daVE.

## Los seis syscalls reales detrás, YA catalogados por número

`dave/nt_syscalls_win32k.c` (extraído de `win32u.dll` real, no inventado)
ya tiene los seis números — lo que falta es todo lo demás: `argc`, tipos de
parámetro, y la implementación.

| Syscall | # (dave/nt_syscalls_win32k.c) |
|---|---|
| `NtUserOpenWindowStation` | 4247 |
| `NtUserCloseDesktop` | 4249 |
| `NtUserOpenDesktop` | 4250 |
| `NtUserCloseWindowStation` | 4263 |
| `NtUserCreateDesktopEx` | 5074 |
| `NtUserCreateWindowStation` | 5083 |
| `NtUserCreateWindowStationEx` (bonus, no la pide el test) | 5084 |

## Firmas reales (fuente citada, no inventadas)

Las cinco primeras salen de **phnt** (`winsiderss/systeminformer`,
`phnt/include/ntuser.h` — el header que mantiene la comunidad de Process
Hacker/System Informer sobre la ABI nativa no documentada; es la misma
clase de fuente que ya usa este repo para otras `Nt*` sin documentar
públicamente):

```c
_Kernel_entry_ NTSYSCALLAPI NTSTATUS NTAPI
NtUserCreateWindowStation(
    _In_ POBJECT_ATTRIBUTES ObjectAttributes,
    _In_ ACCESS_MASK DesiredAccess,
    _In_opt_ HANDLE KeyboardLayoutHandle,
    _In_opt_ PVOID KeyboardLayoutOffset,
    _In_opt_ PVOID NlsTableOffset,
    _In_opt_ PVOID KeyboardDescriptor,
    _In_opt_ PCUNICODE_STRING LanguageIdString,
    _In_opt_ ULONG KeyboardLocale
    );

_Kernel_entry_ NTSYSCALLAPI HWINSTA NTAPI
NtUserOpenWindowStation(
    _In_ POBJECT_ATTRIBUTES ObjectAttributes,
    _In_ ACCESS_MASK DesiredAccess
    );

_Kernel_entry_ NTSYSCALLAPI BOOL NTAPI
NtUserCloseWindowStation(
    _In_ HWINSTA WindowStationHandle
    );

_Kernel_entry_ NTSYSCALLAPI HANDLE NTAPI
NtUserOpenDesktop(
    _In_ PCOBJECT_ATTRIBUTES ObjectAttributes,
    _In_ ULONG Flags,
    _In_ ACCESS_MASK DesiredAccess
    );

_Kernel_entry_ NTSYSCALLAPI BOOL NTAPI
NtUserCloseDesktop(
    _In_ HDESK DesktopHandle
    );
```

**`NtUserCreateDesktopEx` no está en phnt** (no lo mantienen documentado
ahí). No es lo mismo que `NtUserCreateDesktop`, que si tiene fuente real
--- **ReactOS**, `win32ss/user/ntuser/desktop.c` (reimplementación real,
open source, no una reconstrucción a ojo):

```c
HDESK APIENTRY
NtUserCreateDesktop(
    POBJECT_ATTRIBUTES ObjectAttributes,
    PUNICODE_STRING lpszDesktopDevice,
    LPDEVMODEW lpdmw,
    DWORD dwFlags,
    ACCESS_MASK dwDesiredAccess)
```

La diferencia `CreateDesktop` vs `CreateDesktopEx` (5 parámetros vs lo que
sea que agregue la variante "Ex" en Windows moderno) es la brecha real que
queda: **no está cerrada**. El Win32 público `CreateDesktopExW` (documentado
por Microsoft, `winuser.h`) sugiere qué agrega -- `ulHeapSize` (tamaño del
heap del escritorio) y un `pvoid` reservado -- pero eso es la API de
`user32.dll`, no necesariamente el layout exacto del syscall `Nt*` de abajo.
Antes de escribir `argc` para `NtUserCreateDesktopEx` en
`dave/nt_table.c`, confirmar el layout real (otra fuente además de la
Win32 pública, o inferirlo con cuidado del ensamblador de `win32u.dll` si
hay una copia real a mano, como se hizo para los otros ~170 `Nt*` de daVE).

## La pieza reusable que YA existe

`dave/nt/win.c:319-364` ya resuelve estos dos nombres en el Object Manager
para otra cosa (`NtUserGetProcessWindowStation`/`NtUserGetThreadDesktop`):

```c
static const char DAVE_WINSTA_PATH[] =
    "\\sessions\\0\\windows\\windowstations\\winsta0";
static const char DAVE_DESKTOP_PATH[] = "\\Default";

static uint32_t win_get_obj(dave_io_ctx_t *c, dave_obj_type_t type,
                             const char *path, /* ... */ out);
```

Es exactamente la pieza que un `Create`/`Open` por nombre necesitaría
reusar -- las rutas ya son correctas, falta la mitad "crear si no existe,
con las flags de acceso pedidas" en vez de solo "resolver lo que ya está".

## Siguiente paso concreto

1. Confirmar el layout real de `NtUserCreateDesktopEx` (la única firma sin
   fuente sólida de las seis).
2. Agregar `argc` + implementación mínima en `dave/nt_table.c` +
   `dave/nt/win.c` para las seis, reusando `win_get_obj` para
   `Open`/`Close` y extendiéndolo con una rama de creación para
   `Create*`.
3. `ds_*` en `src/test/dave-ntdll/winshim.c` (ya tiene los `IMP(...,
   ds_not_impl)` puestos, solo hace falta reemplazarlos).
4. Medir `om.c` en QEMU real antes/después, con la metodología de siempre
   (`Stage` de `tools/demo/stage.py`).

No inventar valores para lo que una aserción pida y no tenga fuente --
mismo criterio que el resto de daVE.
