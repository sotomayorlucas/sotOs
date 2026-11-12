---
tipo: componente
area: dave
tags: [componente, dave, windows]
estado: completo
---

# daVE · el emulador NT

**daVE** (`dave/`) ejecuta binarios **Windows (.exe)** — la otra mitad del engaño, junto a LucAs. No es Wine: es un emulador del **lado NT** (syscalls) sobre la misma ranura de sotBox que usa LucAs.

## La idea

Un sotBox puede ser Linux (LucAs) o Windows (daVE). daVE **sintetiza un `ntdll.dll`** con la superficie `Nt*`, y ejecuta el PE con un despacho a la tabla de syscalls — un `.exe` que importa de ntdll corre, uno que importa `kernel32`/`advapi32` (que no existen) se detiene *honestamente*, diciendo qué pidió.

## Estructura completa

```
dave/
├── nt/             # la superficie Nt* (syscalls)
│   ├── module.c    # sintetiza ntdll.dll (tabla de exportaciones)
│   ├── native/     # el "blob" de código nativo (Rtl*, NtGetTickCount, …)
│   ├── vmem.c · section.c · object.c · om.c · sync.c · thread.c · proc.c
│   ├── info.c · file.c · reg.c · except.c · token.c · win.c
│   ├── io.c · kuser.c · peb.c · frame.c
├── vm/             # memoria: vad.c (VAD), mapper_sot.c (respaldo del kernel), map_plan.c
├── pe/             # loader PE + clr.c (.NET)
├── mach/           # reconocimiento Mach-O
├── fs/             # store de archivos
├── handle/         # tabla de handles
├── reg/            # registro
├── telemetry/      # prov.c (procedencia) + detect.c
├── deception/      # policy.c (políticas) + features + console
├── nt_table.c/h    # la tabla Nt* (nombre → id) + despacho
└── nt_syscalls*.c  # números de syscall por build de Windows
```

## Los hitos

| Hito | Capacidad |
|---|---|
| 1a | un `.exe` imprime y termina |
| 2 | objetos sync (mutex/event) |
| 3 | APCs / waits alertables |
| 4 | superficie NT completa |
| 5 | anti-VM → políticas de engaño |
| 6 | una ventana (WIN32K) |
| 7 | WoW64 / PE32 |
| 8 | .NET / CLR |
| 9 | Mach-O se reconoce |

## La superficie

daVE tiene una distinción fundamental que recorre todo el código:

> **Sintético vs. real.** Lo que se presenta al binario (un `ntdll` con `Nt*` coherentes) nunca filtra el mecanismo real (frames del kernel, el VAD, el store). Es la misma disciplina que LucAs.

## El oráculo

La suite `ntdll` de Wine corre sobre daVE y mide la cobertura. Ver [[oracle]].

## Relación con LucAs

daVE y LucAs comparten la maquinaria de sotBox (arena, vspace, TCB, fault EP). La rama es por ABI: `ms_abi` sin argv/envp/auxv + despacho a la tabla `Nt*` (daVE) vs. SysV + `lucas_dispatch` (LucAs).

Ver [[nt-dispatch]], [[vm-vad]], [[pe-loader]], [[deception-policy]], [[04 LucAs/LucAs|LucAs]].
