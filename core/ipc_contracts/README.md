# ipc_contracts · lo único que dos PDs comparten

Cabeceras sin estado y sin dependencias de Microkit (salvo donde se indica).
Si dos PDs se hablan, el formato está acá y en ningún otro lado.

| Cabecera | Entre quiénes | Qué define |
|---|---|---|
| `sot/ring.h` | todos | anillo SPSC de bytes y de registros; par bidireccional |
| `sot/stream.h` | net_stack ↔ gate ↔ slot | conexiones: abrir, datos, cerrar |
| `sot/ctl.h` | sotsh_orch ↔ gate, shadow, slots | pedidos y respuestas de control |
| `sot/wl.h` | clientes ↔ compositor | Wayland sobre anillos |
| `sot/input.h` | driver de entrada → compositor | eventos evdev |
| `sot/mercury_status.h` | gate → compositor, mercury-ui | página de estado (seqlock) |
| `sot/mercury_events.h` | gate, shadow → mercury-ui | bitácora de eventos |
| `sot/shadow_tap.h` | gate → shadow | muestras del tap |

Reglas que valen para todos: quien lee valida longitudes e índices contra el
tamaño de **su** mapeo, nunca contra un campo que escribió el otro; un anillo
lleno descarta y cuenta, no bloquea.
