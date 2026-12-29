---
tipo: componente
area: nucleo
tags: [componente, nucleo, sottrace]
estado: completo
---

# sottrace · trazado y auditoría

**sottrace** (`src/sottrace/`) es la instrumentación de auditoría *live* de orch. Es puro (sin dependencias del kernel), con sinks configurables.

## Archivos clave

| Archivo | Qué hace |
|---|---|
| `trace.c` | anillos de traza (por slot + sistema), `sottrace_emit` no bloqueante, `sottrace_set_fb_sink/text_sink` |
| `capture.c` | captura direccional (in/out) de bytes por `conn_id` (slots LRU): `sottrace_capture_append/get/release` |

## Los sinks

- **framebuffer** — la consola del operador (el monitor `watch`).
- **COM2** — serial de auditoría live.
- **Compromiso** (`commit.c`) — SHA-256 encadenado de esas mismas líneas, que sale por la UART de `procd`: lo ya contado no se puede contar distinto.

## El porqué

> El operador ve el rastro de syscalls y el tráfico de red; el atacante no. `sottrace` es el registro que hace visible lo invisible. El certificado de invisibilidad está en `docs/sottrace-invisibility-cert.md`.

Ver [[orch]] (donde vive), [[07 Consola/console_fb|console_fb]], [[06 Red/sotnet|sotnet]].
