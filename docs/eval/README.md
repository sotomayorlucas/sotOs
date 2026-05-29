# sotOs · evaluation

Esta carpeta documenta cómo reproducir las mediciones del paper §9.3.

## Benchmarks disponibles

| Binary | Mide | Output | Estado |
|---|---|---|---|
| `sotOs-bench_baseline` | IPC roundtrip puro (`STO_OP_BENCH_PING`) | latency p50/p99 | ✓ **boot-driven** (v0.40.0) |
| `sotOs-bench_sto_ops` | latency de cada op STO + cap_ext | p50/p99 por op | … pendiente (necesita sesión STO) |
| `sotOs-bench_throughput` | cycles/tx steady-state, conflict rate | cycles_per_tx | … pendiente (necesita sesión STO) |
| `sotOs-bench_sweep_cost` | rollback cost vs N caps wrapped | latency por N | … pendiente (necesita sesión STO) |

`sotOs-bench_baseline` está embebido en el CPIO de orch y se spawnea boot-driven: el demo de sotShell emite `bench baseline` temprano, que llega a orch (`ORCH_OP_SPAWN_BENCH`) → `orch_spawn_bench` copia el STO endpoint de orch al child como su `argv[1]`. El bench hace `seL4_Call(STO_OP_BENCH_PING)` (el server responde inmediato y **silencioso**) y cronometra el roundtrip puro.

Los otros tres harnesses necesitan una **sesión** STO real (begin/commit con badge por-cliente), no solo un endpoint que responda; cablearlos requiere que orch mintee una sesión STO fresca por bench (trabajo futuro).

## Reproducir

```bash
just bootstrap                 # solo la primera vez
just configure
rm -f build/images/sotfs.img && just build   # imagen fresca
./scripts/bench.sh             # bootea, extrae el bloque JSON a docs/eval/results/<ts>/
```

`scripts/bench.sh` no edita fuentes: bootea QEMU, captura el serial, y extrae los objetos JSON entre los markers `===BENCH-JSON-BEGIN===` y `===BENCH-JSON-END===` a `docs/eval/results/<timestamp>/benchmarks.json`. También se puede correr `bench [name]` interactivamente desde la consola de sotShell.

## Caveats honestos

- **QEMU TSC no es absolute timing.** Las mediciones son reproducibles y útiles para **ratios entre configuraciones** ("invoke vs read", "sweep N=1 vs N=16"), no para reportar "X microsegundos por op" a un público de systems sin caveat explícito.
- **TSC en VMs jitter.** Reportar p50 y p99, no solo mean. El stddev calculado vía Newton's method (no libm) es approximate.
- **Para absolute timing real, hay que correr en bare metal.** Pendiente post-paper.
- **Single-CPU.** `KernelMaxNumNodes=1` para evitar variance por scheduling cross-core.
- **Concurrencia con el demo (tail).** `micro_baseline` corre como proceso a MaxPrio EN PARALELO con el demo de boot. El `min`/`median` son la estimación de IPC roundtrip puro; el `p99`/`max`/`stddev` están inflados por el scheduling jitter de correr junto al demo (el bench se desprograma mientras el shell corre otros comandos). Reportar **min/median** como la latencia IPC; el tail refleja contención, no el costo de IPC. Un modo "bench aislado" (sin demo concurrente) es trabajo futuro para limpiar el tail.

## Limitaciones de versión actual

- **Solo `micro_baseline` está cableado** (v0.40.0-benchmarks). Los tres harnesses de sesión STO (`sto_ops`, `throughput`, `sweep_cost`) están construidos pero necesitan que orch mintee una sesión STO real por bench; pendiente.
- **`scripts/bench.sh` ya no edita fuentes.** Bootea + extrae el JSON boot-driven. El dispatch dinámico por nombre existe como comando `bench <name>` en sotShell.

## Plantilla para registrar resultados

Ver `results-template.md`.
