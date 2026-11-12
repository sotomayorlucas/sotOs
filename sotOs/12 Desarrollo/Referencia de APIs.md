---
tipo: referencia
area: desarrollo
tags: [desarrollo, api, indice]
estado: completo
---

# Referencia de APIs (índice)

> [!note] El detalle vive en cada nota
> Cada nota de componente tiene su propia sección **`## API`** con firma + contrato, y (donde aplica) un link a su spec formal. Este índice solo te dice **dónde** está cada API — no la duplica.

| Para la API de… | Andá a |
|---|---|
| memoria virtual (daVE) | [[08 daVE/vm-vad\|vm-vad]] · [[08 daVE/vmem\|vmem]] |
| despacho Nt* | [[08 daVE/nt-dispatch\|nt-dispatch]] |
| secciones y vistas | [[08 daVE/section\|section]] |
| sync / wait | [[08 daVE/sync\|sync]] · [[08 daVE/object + om\|object + om]] |
| hilos | [[08 daVE/thread\|thread]] |
| procesos | [[08 daVE/proc\|proc]] |
| info del sistema | [[08 daVE/info\|info]] |
| archivos | [[08 daVE/file\|file]] |
| registro | [[08 daVE/reg\|reg]] |
| tokens | [[08 daVE/token\|token]] |
| WIN32K | [[08 daVE/win\|win]] |
| excepciones / APC | [[08 daVE/exception\|exception]] |
| módulo / exportaciones | [[08 daVE/pe-loader\|pe-loader]] |
| Mach-O | [[08 daVE/mach\|mach]] |
| telemetría | [[08 daVE/telemetry\|telemetry]] |
| deception | [[08 daVE/deception-policy\|deception-policy]] |
| mapper (respaldo del kernel) | [[08 daVE/mapper\|mapper]] |
| despacho Linux | [[04 LucAs/dispatch\|dispatch]] |
| loader ELF | [[04 LucAs/elf_loader\|elf_loader]] |
| VFS | [[04 LucAs/VFS y backends\|VFS y backends]] |
| syscalls fs/mem/net/proc | [[04 LucAs/handlers_fs\|fs]] · [[04 LucAs/handlers_mem\|mem]] · [[04 LucAs/handlers_net\|net]] · [[04 LucAs/handlers_proc\|proc]] |
| persona / funtor | [[04 LucAs/persona_session + functor\|persona + functor]] |
| COW overlay | [[04 LucAs/cow_overlay\|cow_overlay]] |
| anomaly / antidos | [[04 LucAs/anomaly + antidos\|anomaly + antidos]] |
| pledge | [[04 LucAs/pledge\|pledge]] |
| grafo / WAL / storage (sotfs) | [[05 sotfs/graph\|graph]] · [[05 sotfs/wal\|wal]] · [[05 sotfs/storage\|storage]] |
| sotnet / TCP / net-synth | [[06 Red/sotnet\|sotnet]] · [[06 Red/tcp\|tcp]] · [[06 Red/net-synth\|net-synth]] |

## Las specs formales

| Algoritmo | Spec |
|---|---|
| VAD (alloc/free/placeholder) | [[11 Formal/VAD\|VAD]] |
| Wait (atomicidad) | [[11 Formal/Wait\|Wait]] |
| Mapper (reservas/páginas) | [[11 Formal/Mapper\|Mapper]] |
| Exportaciones PE (búsqueda binaria) | [[11 Formal/Exportaciones PE\|Exportaciones PE]] |
| WAL (integridad) | [[11 Formal/WAL\|WAL]] |

Ver [[12 Desarrollo/Guia para desarrolladores|Guía para desarrolladores]] para cómo extender estas APIs.

**La API nativa, función por función:** [[include-sot-ipc.h]] (mensajes), [[include-sot-mem.h]] (memoria), [[include-sot-proc.h]] y [[include-sot-spawn.h]] (procesos), [[include-sot-io.h]] (E/S), [[include-sotk-abi.h]] (el ABI) · [[Referencia de codigo|referencia de código]].
