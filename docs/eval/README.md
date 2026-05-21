# sotOs · evaluation

Esta carpeta documenta cómo reproducir las mediciones del paper §9.3.

## Benchmarks disponibles

| Binary | Mide | Output |
|---|---|---|
| `sotOs-bench_baseline` | IPC roundtrip puro (opcode inválido) | latency p50/p99 |
| `sotOs-bench_sto_ops` | latency de cada op STO + cap_ext | p50/p99 por op |
| `sotOs-bench_throughput` | cycles/tx steady-state, conflict rate | cycles_per_tx |
| `sotOs-bench_sweep_cost` | rollback cost vs N caps wrapped | latency por N |

Todos los binarios están en el CPIO archive embebido en `sotOs-root-image-x86_64-pc99`. Para correr uno como cliente activo, hay que spawnearlo desde el root task (ver `scripts/bench.sh`).

## Reproducir

```bash
just bootstrap                 # solo la primera vez
just configure
just build
./scripts/bench.sh             # corre todos secuencialmente (TODO: ver caveats)
```

El script intenta capturar el output JSON entre los markers `===BENCH-JSON-BEGIN===` y `===BENCH-JSON-END===` y lo guarda en `docs/eval/results/<timestamp>/`.

## Caveats honestos

- **QEMU TSC no es absolute timing.** Las mediciones son reproducibles y útiles para **ratios entre configuraciones** ("invoke vs read", "sweep N=1 vs N=16"), no para reportar "X microsegundos por op" a un público de systems sin caveat explícito.
- **TSC en VMs jitter.** Reportar p50 y p99, no solo mean. El stddev calculado vía Newton's method (no libm) es approximate.
- **Para absolute timing real, hay que correr en bare metal.** Pendiente post-paper.
- **Single-CPU.** `KernelMaxNumNodes=1` para evitar variance por scheduling cross-core.

## Limitaciones de versión actual

- **Multi-client throughput pendiente.** El spawner del root task mintea UN solo cap por child; multi-client requiere refactorizar `sotos_spawn_child` para soportar N caps con badges distintos. El single-client throughput sigue siendo útil para baseline.
- **Driver script (`scripts/bench.sh`) tiene TODOs.** Ahora soporta spawn de UN benchmark a la vez, recompilando el root para que apunte al binario elegido. Esto es manual y lento; un harness automatizado en el rootserver es trabajo futuro.

## Plantilla para registrar resultados

Ver `results-template.md`.
