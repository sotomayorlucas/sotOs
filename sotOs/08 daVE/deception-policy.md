---
tipo: componente
area: dave
tags: [componente, dave, engaño]
estado: completo
---

# deception-policy · políticas de engaño

**`dave/deception/policy.c`** implementa las políticas de engaño de daVE: **mentiras coherentes** que se aplican a las respuestas `Nt*` a través del hook `F_n`.

## Las políticas

| Política | Qué miente |
|---|---|
| `dave_policy_limpio` (sandbox-limpio) | oculta los tells de sandbox: depurador, nº de cores, marca del CPU, timing |
| `dave_policy_honey` (honey-environment) | expone un entorno canary — marca la caja como honeypot |

## El mecanismo (la cadena `F_n`)

```c
typedef uint32_t (*dave_nt_hook_t)(void *policy, void *call_ctx,
                                   dave_hook_cat_t cat,
                                   uint16_t id, uint32_t status,
                                   const uint64_t *args, uint64_t *out);
```

- **Categorías** (`DAVE_HOOK_*`) — TIMING, SYSINFO, PROCINFO, HANDLES, REGISTRY, FILESYS. Una política dice «mentir sobre timing» y afecta a todas las `Nt*` de esa categoría.
- **`dave_nt_apply_hook`** — aplica el hook y **traza** la reescritura (una política que miente es un hecho tan auditable como una respuesta).
- **`dave_nt_unmodeled`** — cuenta lo que no se modela (nunca se ignora en silencio).

## Lo que miente cada categoría (ejemplos)

- **TIMING** — `NtQueryPerformanceCounter`, `NtGetTickCount`, `NtQuerySystemTime` (el reloj de una VM corre distinto).
- **SYSINFO** — `NtQuerySystemInformation(SystemBasicInformation)` (nº de cores), `NtGetCurrentProcessorNumber`.
- **PROCINFO** — `NtQueryInformationProcess(ProcessDebugPort/DebugFlags)`, el PEB (`BeingDebugged`).
- **FILESYS** — la presencia y atributos de archivos (un sandbox no tiene `C:\Windows\System32\...` de un host real).
- **REGISTRY** — dos cosas distintas. Las **claves** de VM desaparecen (`Software\VMware` y compañía: `NtOpenKey` contesta `OBJECT_NAME_NOT_FOUND`). Y los **valores**, que es lo que faltaba: `HARDWARE\DESCRIPTION\System` existe en toda máquina Windows, y si `SystemBiosVersion` dice «QEMU» la política mentiría con las claves y diría la verdad con los valores. `scrub_vm_value` los reescribe **en sitio y sin cambiar `DataLength`** (el llamador ya dimensionó su buffer con el largo verdadero: cambiarlo rompe el protocolo de dos llamadas; si lo que va a escribir no cabe, no toca nada — por eso las semillas traen relleno de ceros). Hoy cubre el firmware (`SystemBiosVersion`, `Identifier`), el **disco** (`HARDWARE\DEVICEMAP\Scsi`) y el **adaptador de red** (`DriverDesc`, `Description`, `ProviderName`, `ComponentId`, `NetworkAddress`). El filtro es el **dato**, no solo el nombre del valor: `Description` es un nombre comunísimo, así que solo se transforma si el dato nombra una VM — en letras (`qemu`, `virtio`, `red hat`, …) o en números (`ven_1af4`, el fabricante PCI de virtio; `525400`, el OUI de QEMU en la MAC). Y el `when` desempata cuando dos claves usan el mismo nombre de valor: `Identifier` es el de la máquina y el del disco, y se distinguen por el dato.

## `KUSER_SHARED_DATA` y el PEB (la contradicción)

> Hay superficie que el programa lee SIN llamar a nadie — `KUSER_SHARED_DATA` es el caso grande, el PEB el otro. Una política que miente por la tabla `Nt*` y deja esa memoria con la verdad se **CONTRADICE** a sí misma — basta comparar `NtQuerySystemTime` con la página. `dave_nt_apply_hook` con `id = 0` cubre ese caso (no es ninguna `Nt*`).

## El registro de features (nuevo)

`features.c`/`features.h` desarman la deception en **piezas enumerables**:

```c
typedef struct {
    const char      *key;    /* estable · para scripts y auditoría */
    const char      *title;  /* lo que ve el operador */
    const char      *desc;   /* una línea · qué MIENTE esta pieza */
    dave_hook_cat_t  cat;    /* la categoría de Nt* que afecta */
    int8_t           group;  /* >=0: excluyente con las de su mismo grupo */
    uint8_t          reveal; /* 0 = oculta (limpio) · 1 = expone (honey) */
} dave_feature_meta_t;
```

> «Ocultar depurador» y «mostrar depurador» tocan la MISMA categoría con intenciones opuestas — encadenar las dos es incoherente. `group >= 0` las hace excluyentes.

## El porqué

> `antivm.exe` (Hito 5) detecta sandbox mirando el PEB, el número de procesadores, la marca del CPU. La política limpia le miente **coherentemente**; la honey lo invita a quedarse. El arte es que la mentira no se contradiga.

## API

| Firma | Contrato |
|---|---|
| `void dave_policy_limpio(dave_policy_t *p)` | política «sandbox-limpio» (oculta tells) |
| `void dave_policy_honey(dave_policy_t *p)` | política «honey» (expone entorno canary) |
| `void dave_policy_peb_values(p, &being_debugged, &nt_global_flag)` | lo que el PEB contesta |
| `int dave_feature_count(void)` / `const dave_feature_meta_t *dave_feature_at(int i)` | el registro enumerable de features |
| `void dave_nt_set_hook(hook, policy)` | instala el funtor `F_n` |

## Formal

El hook `F_n` transforma la respuesta **por categoría** (no por función); `call_ctx` es el mismo ctx de la `Nt*` para que el funtor pueda reescribir el buffer del cliente. Ver [[nt-dispatch]].

Ver [[telemetry]], [[nt-dispatch]], [[01 Introduccion/Milestones (Hitos)|Hito 5]], [[daVE]].
