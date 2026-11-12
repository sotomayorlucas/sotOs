---
tipo: componente
area: lucas
tags: [componente, lucas, backend]
estado: completo
---

# backends_proc · /proc sintético

**`backends_proc.c`** sintetiza las entradas per-pid bajo `/proc`, para que el invitado vea un `/proc/self` **coherente y creíble** — sin filtrar frames del kernel.

## Qué sirve

`self/cmdline`, `self/exe`, `self/status`, `self/stat`, `self/maps`, `self/comm`, `self/cgroup`, `net/tcp`, `meminfo`, `cpuinfo`, `stat`, `loadavg`, `uptime`, …

## El principio

- El **caller real** es el abridor (no un global) — `proc_caller_st`.
- `proc_render_net_tcp` — la misma tabla `lucas_net_socks[]` que responde a `ss` por netlink (así `ss` y `netstat` no se contradicen).
- Pid **sintético** / *display pid* estables, independientes de ASLR.

> `/proc/self/maps` se sintetiza: nunca expone los frames reales del kernel. Es la *cara atacante* del truth-core.

## El porqué de la coherencia

> Un recon lee `/proc/self/status`, `/proc/meminfo`, `ps`. Si `ps` (que lee procd) dice una RAM y `/proc/meminfo` dice otra, la incoherencia se delata. El *truth-core* (`truth_core.c`) es la fuente única que alimenta a ambos renderers.

Ver [[VFS y backends]], [[06 Red/sotnet|net_socks]], [[03 Nucleo/procd|procd]], [[infra]] (truth_core).
