# ipc_contracts · lo único que dos PDs comparten

Cabeceras sin estado y sin dependencias de Microkit (salvo donde se indica).
Si dos PDs se hablan, el formato está acá y en ningún otro lado.

| Cabecera | Entre quiénes | Qué define |
|---|---|---|
| `sot/ring.h` | todos | anillo SPSC de bytes y de registros, en dos regiones con un escritor cada una; par bidireccional |
| `sot/stream.h` | net_stack ↔ gate ↔ slot, shadow ↔ gemelo | conexiones: abrir, datos, cerrar, y la época que distingue a las que pasaron por un mismo lugar |
| `sot/ctl.h` | sotsh_orch ↔ gate, shadow, slots | pedidos y respuestas de control |
| `sot/wl.h` | clientes ↔ compositor | Wayland sobre anillos |
| `sot/input.h` | driver de entrada → compositor | eventos evdev |
| `sot/mercury_status.h` | gate → compositor, mercury-ui | página de estado (seqlock) |
| `sot/mercury_events.h` | gate, shadow → mercury-ui | bitácora de eventos |
| `sot/shadow_tap.h` | gate → shadow | muestras del tap |
| `sot/verdict.h` (v0.3) | shadow → gate | veredictos de Shadow Twin, para armar el `.mrepro` |
| `sot/evidence.h` (v0.3) | gate → sotfs | evidencia para persistir: eventos y `.mrepro` |
| `sot/fs_ctl.h` (v0.3) | sotsh_orch → sotfs | operaciones de control propias de sotfs |
| `sot/shadow_ctl.h` (v0.3) | sotsh_orch → shadow | el gancho de prueba del watchdog del gemelo |

Reglas que valen para todos:

- **Un solo escritor por región.** Ninguna región de estos contratos está
  mapeada con escritura en dos PDs. Un anillo son dos regiones (datos del
  productor, índice del consumidor); `tests/check_sdf.py` lo comprueba en el SDF
  y `tests/host/ring_test.c` contra la MMU del host. Que el código de
  `sot/ring.h` aguante cualquier cosa que haga el otro extremo se comprueba
  además con CBMC, para anillos chicos (`tests/cbmc/ring_harness.c`).
- Quien lee valida longitudes e índices contra el tamaño de **su** mapeo, nunca
  contra un campo que escribió el otro, y copia antes de validar.
- Un anillo lleno descarta y cuenta, no bloquea.

**Estos contratos están congelados desde v0.1.1.** Cambiar un formato o un
tamaño es un cambio coordinado entre todos los PDs que lo usan. Lo que se
agrega va en cabeceras nuevas o al final de una estructura, sin mover lo que
había. En v0.3: las cuatro cabeceras de arriba; `sot/mercury_status.h` ganó al
final los señuelos por clase y por slot (con un `_Static_assert` sobre el
tamaño de v0.2); `sot/mercury_events.h` ganó tres clases de evento
(`SOT_MEV_DECOY_READ`, `SOT_MEV_DECOY_WRITE`, `SOT_MEV_SHADOW_TIMEOUT`); y
`sot/stream.h`, una nota sobre el rango de ids entre `net_stack` y el gate.
`sot/ring.h` no se tocó. En v0.7, el encabezado de `sot/stream.h` ganó al final
la época de la conexión (de 8 a 12 bytes): es el único cambio de un formato
que ya se usaba, y se hizo a la vez en los cinco PDs que lo hablan. Cierra una
carrera que sin ese dato no tenía solución
([MIGRATION_REPORT.md](../../docs/MIGRATION_REPORT.md), secciones 7.8 y 7.10).
