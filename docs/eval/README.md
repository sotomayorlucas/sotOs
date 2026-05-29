# sotOs · evaluation

Esta carpeta documenta cómo reproducir las mediciones del paper §9.3.

## Benchmarks disponibles

| Binary | Mide | Output | Estado |
|---|---|---|---|
| `sotOs-bench_baseline` | IPC roundtrip puro (`STO_OP_BENCH_PING`) | latency p50/p99 | ✓ **boot-driven** (v0.40.0) |
| `sotOs-bench_sto_ops` | latency de cada op STO + cap_ext | p50/p99 por op | ✓ **boot-driven** (v0.44.0 · badge 0xB001) |
| `sotOs-bench_throughput` | cycles/tx steady-state, conflict rate | cycles_per_tx | ✓ operator-runnable (`bench throughput` · 0xB002) · completa 10000/10000 aislado (v0.45.0) |
| `sotOs-bench_sweep_cost` | rollback cost vs N caps wrapped | latency por N | ✓ operator-runnable (`bench sweep_cost` · 0xB003) · curva sana aislado (v0.45.0) |

Los cuatro harnesses están en el CPIO de orch y se spawnean vía `ORCH_OP_SPAWN_BENCH` → `orch_spawn_bench`. **`baseline`** copia el STO EP badgeado de orch (0xA003) y hace `seL4_Call(STO_OP_BENCH_PING)` (el server responde inmediato y silencioso) cronometrando el roundtrip puro. Los **tres harnesses de sesión** (`sto_ops`/`throughput`/`sweep_cost`) reciben un **badge propio** (0xB001/2/3) minteado del EP listen **sin badge** del STO server (seL4 prohíbe re-badgear el 0xA003) → cada uno tiene su propio namespace de tx.

`baseline` y `sto_ops` corren boot-driven (gates `BENCH·*`). `sto_ops` recicla su tx cada 16 ops para mantenerse bajo `STO_MAX_TX=32`.

**`throughput` / `sweep_cost`** (operator-runnable, no auto-demo): NO reciclan su tx. El registry GC (v0.45.0-sto-gc) ya reclama el slot `active[]` al commit, limpia el `commit_log` al quedar idle, y libera los slots del wrapped-pool al revocar, así que **corren limpios cuando se corren SOLOS** (verificado: `throughput` 10000/10000 completed · `sweep_cost` curva plana ~700 ciclos sin inversión). NO se auto-corren en el demo porque correr todos los benches concurrentes mantiene siempre un tx activo → el clear idle del commit_log no dispara y los números se contaminan por scheduling. Para figuras limpias, correlos desde la consola operador ociosa (uno a la vez). El auto-isolation queda como refinamiento separado.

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
