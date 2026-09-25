# daVE · Hito 5 · Deception · progreso de implementación

Fecha: 2026-09-24.

## Estado general

| Sub-tarea | Estado | Notas |
|---|---|---|
| H5.1 PEB deception | ✅ | `dave_policy_peb_values` + integración en `dave_box.c` |
| H5.2 Registry VM artifacts | ✅ | `f_hide_vm_registry` — 10 prefijos de VM |
| H5.3 Filesystem VM artifacts | ✅ | `f_hide_vm_files` — 14 sufijos de VM |
| H5.4 Timing coherence | ✅ | `f_timing_coherent` + `nt_qpc` conectado a la cadena |
| H5.5 Tests | ✅ | `dave_policy_unit` 13 grupos OK |
| H5.6 Integración en `dave_box.c` | ✅ | `dave_policy_peb_values` conectado al PEB |

**HITO 5 CERRADO.**

## Qué se implementó

### PEB deception (H5.1)

`BeingDebugged` y `NtGlobalFlag` se leen DIRECTAMENTE de la memoria del PEB
(`gs:[0x60]` → offset 2 y 0xBC), no por syscall. Por eso la política no los
puede transformar como un resultado de Nt*: tiene que decidirlos ANTES de que
el PEB se escriba.

**`dave_policy_peb_values(p, &being_debugged, &nt_global_flag)`** en
`dave/deception/policy.c`:
- `sandbox-limpio`: `BeingDebugged=0`, `NtGlobalFlag=0`
- `honey-environment`: `BeingDebugged=1`, `NtGlobalFlag=0x70`
  (`FLG_HEAP_ENABLE_TAIL_CHECK|FREE_CHECK|VALIDATE_PARAMETERS`)
- Sin política: `0, 0` (proceso normal)

**Integración** en `src/orch/dave_box.c`: se llama justo antes de
`dave_peb_write`, después de que la política esté instalada.

### Registry VM artifacts (H5.2)

**`f_hide_vm_registry`** — functor `DAVE_HOOK_REGISTRY` que lee el nombre del
`OBJECT_ATTRIBUTES` del cliente y contesta `STATUS_OBJECT_NAME_NOT_FOUND` para
claves de VM.

Prefijos ocultos:
```
\registry\machine\software\vmware
\registry\machine\software\oracle
\registry\machine\software\xen
\registry\machine\software\microsoft\virtual machine
\registry\machine\software\microsoft\hyper-v
\registry\machine\software\qemu
\registry\machine\system\currentcontrolset\services\vmmouse
\registry\machine\system\currentcontrolset\services\vmhgfs
\registry\machine\system\currentcontrolset\services\vboxguest
\registry\machine\system\currentcontrolset\services\vboxmouse
```

La política **honey** NO los oculta — un analista real los tiene.

### Filesystem VM artifacts (H5.3)

**`f_hide_vm_files`** — functor `DAVE_HOOK_FILESYS` que lee el nombre del
`OBJECT_ATTRIBUTES` y contesta `STATUS_OBJECT_NAME_NOT_FOUND` para archivos
de VM.

Sufijos ocultos:
```
\vmmouse.sys  \vmhgfs.sys  \vboxguest.sys  \vboxmouse.sys
\vboxsf.sys   \vboxvideo.sys
\vmtoolsd.exe \vmwaretray.exe \vmwareuser.exe
\vboxservice.exe \vboxtray.exe
\xenagent.exe \xenservice.exe
\vm3dservice.exe \vmcompute.exe
```

### Timing coherence (H5.4)

**`f_timing_coherent`** — functor `DAVE_HOOK_TIMING` que sincroniza `qpc` y
`uptime_100ns` en el `dave_io_ctx_t`. No toca `*out` (eso lo hace
`f_timing_jitter`, que va antes en la cadena).

La relación es:
```
qpc = uptime_100ns * qpc_freq / 10^7
```
porque 1 segundo = 10^7 unidades de 100ns, y `qpc_freq` es ticks/segundo.

Cuando se consulta `KUSER_SHARED_DATA` (name empieza con 'K'), se recalcula
`qpc` desde `uptime_100ns`. Cuando se consulta `NtQueryPerformanceCounter`
(name empieza con "Nt"), se recalcula `uptime_100ns` desde `qpc`.

**`nt_qpc` conectado a la cadena** — antes no pasaba por `dave_nt_apply_hook`,
lo que significaba que el QPC avanzaba por su cuenta sin que ninguna política
pudiera sincronizarlo. Ahora pasa por el hook antes de escribir el buffer.

### Layout de OBJECT_ATTRIBUTES (x64)

Corregido durante la implementación — el `ObjectName` es un PUNTERO a
`UNICODE_STRING`, no inline:

```
OBJECT_ATTRIBUTES:                UNICODE_STRING:
  +0x00 Length(4)                   +0x00 Length(2)
  +0x04 pad(4)                      +0x02 MaximumLength(2)
  +0x08 RootDirectory(8)            +0x04 pad(4)
  +0x10 ObjectName(8)  →────────→   +0x08 Buffer(8) → texto
  +0x18 Attributes(4)
```

### Tests (`dave_policy_unit` — 13 grupos OK)

| Grupo | Qué ataca |
|---|---|
| 10 | Registry: política limpia oculta VMware, honey la muestra |
| 11 | Filesystem: política limpia oculta `vmmouse.sys` |
| 12 | PEB: `BeingDebugged`/`NtGlobalFlag` según la política |
| 13 | Timing coherence: `qpc` y `uptime_100ns` no se separan |

## Superficies de deception cubiertas

| Superficie | Estado | Cómo |
|---|---|---|
| Debugger detection | ✅ | `f_no_debugger` / `f_yes_debugger` (PROCINFO) |
| PEB (`BeingDebugged`, `NtGlobalFlag`) | ✅ | `dave_policy_peb_values` |
| Registry VM artifacts | ✅ | `f_hide_vm_registry` (REGISTRY) |
| Filesystem VM artifacts | ✅ | `f_hide_vm_files` (FILESYS) |
| Machine fingerprint (CPU cores) | ✅ | `f_normal_machine` / `f_analyst_machine` (SYSINFO) |
| Timing jitter | ✅ | `f_timing_jitter` (TIMING) |
| Timing coherence | ✅ | `f_timing_coherent` (TIMING) |
| KUSER_SHARED_DATA | ✅ | `dave_kuser_write` + hook de TIMING |

## Archivos modificados

### Hito 5 (esta sesión)
```
dave/deception/policy.c                      | +191  (5 funtores nuevos + dave_policy_peb_values)
dave/deception/policy.h                      |  +12  (dave_policy_peb_values)
dave/nt/info.c                               |  +13  (nt_qpc conectado a la cadena)
src/orch/dave_box.c                          |   +8  (dave_policy_peb_values al PEB)
src/test/dave_policy_unit/dave_policy_unit.c | +105  (grupos 10-13)
```

### WindowStation/Desktop (sesión anterior)
```
dave/nt/win.c                                | +163
dave/nt_table.c                              |  +15
src/test/dave-ntdll/winshim.c                | +129
src/test/dave_win_unit/dave_win_unit.c       |  +89
```

## Tests corridos

| Test | Resultado |
|---|---|
| `just test-dave-policy` | ✅ 13 grupos OK |
| `just test-dave-win` | ✅ 9 grupos OK |
| `just test-dave-om` | ✅ 26 grupos OK |
| `just test-dave-io` | ✅ 9 grupos OK |
| `just test-dave-sync` | ✅ 14 grupos OK |
| `just test-dave-hito1a` | ✅ 6 grupos OK |
