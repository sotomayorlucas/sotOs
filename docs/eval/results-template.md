# Results · <date> · <commit-hash>

## Environment

- Host: <CPU model, RAM>
- QEMU: <version>
- Kernel: seL4 <commit/version>
- Build: debug
- KVM accel: <yes|no>

## micro_baseline

| metric | cycles |
|---|---|
| p50 | TODO |
| p99 | TODO |
| mean | TODO |
| stddev | TODO |

## micro_sto_ops

| op | p50 | p99 | mean | stddev |
|---|---|---|---|---|
| begin | TODO | TODO | TODO | TODO |
| read | TODO | TODO | TODO | TODO |
| stage | TODO | TODO | TODO | TODO |
| commit | TODO | TODO | TODO | TODO |
| rollback | TODO | TODO | TODO | TODO |
| wrap | TODO | TODO | TODO | TODO |
| invoke | TODO | TODO | TODO | TODO |

## throughput

- cycles_per_tx: TODO
- conflict_rate observed: TODO

## sweep_cost

| N | p50 | p99 |
|---|---|---|
| 1 | TODO | TODO |
| 2 | TODO | TODO |
| 4 | TODO | TODO |
| 8 | TODO | TODO |
| 16 | TODO | TODO |

## Discussion

<TODO escribir tras correr>

- ¿La hipótesis de "sweep lineal en wrapped_count" se confirma?
- ¿La latencia de wrap vs read es similar (esperado: similar) o significativamente distinta?
- ¿El conflict rate observado en throughput es razonable para el workload simulado?
