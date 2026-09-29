---
tipo: componente
area: dave
tags: [componente, dave, telemetria]
estado: completo
---

# telemetry · procedencia y detección

**`dave/telemetry/`** da a daVE la **procedencia** (quién hizo qué) y la **detección** de inyección.

## `prov.c` — procedencia

Eventos `(sujeto, predicado, objeto, cap)` por cada operación `Nt*`:

```c
dave_prov_event_t ev;
ev.subj_pid = c->pid; ev.subj_tid = c->tid;
ev.nt_id    = id_of(name);
ev.pred     = pred;            /* DAVE_PRED_OPEN | MAP | READ | WRITE | DELETE … */
ev.objkind  = DAVE_OBJK_ADDRESS | DAVE_OBJK_FILE | …;
ev.object   = obj_id;
ev.status   = status;
ev.timestamp = c->prov->next_seq;
dave_prov_emit(c->prov, &ev);
```

> El despachador ya emite entrada/salida por cada `Nt*` (el flujo de control); esto describe la **RELACIÓN** (este sujeto escribió en este objeto con esta cap). El puente genérico adivina el objeto; los sitios explícitos emiten el objeto exacto.

## `detect.c` — detección (los contadores que importan)

| Contador | Qué detecta |
|---|---|
| `n_thread_outside_module` | hilos que arrancan **fuera de todo módulo** → `CreateRemoteThread`/mapeo de secciones |
| `n_cross_process` | operaciones sobre procesos ajenos |
| `n_sec_multiview` | dos vistas de la misma sección (inyección por mapeo compartido) |
| `n_wx_transition` | una región escribible pasó a ejecutable (unpacker) |
| `n_rwx_alloc` | RWX de entrada |
| `n_guard` | páginas de guarda (stack trampa) |
| `n_poll_miss` | sondeo en bucle (evasión por temporización) |
| `n_abandoned` | mutants abandonados |

## El porqué

> La telemetría es lo que convierte a daVE de «ejecuta Windows» en «observa Windows». El analista ve el rastro de procedencia y los contadores de detección; el binario no ve nada. Esa asimetría — la misma del sistema entero — es el punto.

## API

| Firma | Contrato |
|---|---|
| `void dave_prov_emit(dave_prov_t *prov, const dave_prov_event_t *ev)` | emite un evento de procedencia (sujeto, predicado, objeto, cap) |
| `void dave_nt_unmodeled(c, name, val)` | cuenta lo que no se modela (nunca en silencio) |

## Formal

Los contadores de detección (`n_thread_outside_module`, `n_cross_process`, `n_sec_multiview`, `n_wx_transition`) son los que [[11 Formal/VAD|I_vad]] y la telemetría observan — la asimetría operador/atacante.

Ver [[deception-policy]], [[daVE]], [[oracle]].
