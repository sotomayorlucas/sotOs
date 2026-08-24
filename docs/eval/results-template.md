# sotOs benchmark results — <benchmark> @ <commit>

<!--
scripts/bench.sh has told operators to "fill in a copy of
docs/eval/results-template.md" since v0.40.0-benchmarks, and the file did not
exist.  This is it.  Copy it to docs/eval/results/<timestamp>/results.md next to
the benchmarks.json the script captured, and fill in every field — a blank one
is a claim you cannot support later, which is the whole reason for a template
rather than a free-form note.
-->

## What was run

| field | value |
|---|---|
| commit | `<git rev-parse --short HEAD>` |
| date | `<YYYY-MM-DD>` |
| harness | `<micro_baseline / sto_ops / throughput / sweep_cost>` |
| driver | `scripts/bench.sh <timestamp>` |
| raw JSON | `benchmarks.json` (same directory) |

Only `micro_baseline` is boot-driven today. `sto_ops`, `throughput` and
`sweep_cost` build but are not wired to a real STO session, so if you are
reporting one of those, say how you drove it — otherwise the reader will assume
`bench.sh` did, and it did not.

## Machine

| field | value |
|---|---|
| host CPU | `<model>` |
| host TSC rate | `<GHz>` — from the boot log's `[orch] clock: TSC <x.xxx> GHz via <source>` |
| accelerator | `<KVM / TCG>` |
| guest memory | `<MB>` (`bench.sh` uses `-m 2048`) |
| QEMU version | `<qemu-system-x86_64 --version>` |

**Record the TSC rate, always.** The harness reports raw cycle counts
(`bench_rdtsc`), so every conversion to nanoseconds needs a divisor, and until
2026-08-24 the only number available was a hardcoded 2.5 GHz that was 16% wrong
on the machine it ran on. Orch now prints the measured rate at every boot and
names where it came from. Copy that line; do not assume a rate.

## Numbers

Straight from `benchmarks.json`. Units are **TSC cycles**, not nanoseconds.

| run | n | min | median | p99 | max | mean | stddev |
|---|---|---|---|---|---|---|---|
| `<name>` | | | | | | | |

Converted, using the recorded rate — state the divisor in the line above the
table so a reader can check the arithmetic:

| run | median (µs) | p99 (µs) |
|---|---|---|
| `<name>` | | |

## Reading them honestly

Three caveats that apply to every row, and belong in the report rather than in
a reader's assumptions:

- **min/median are the pure-path estimate; p99/max are not.** The harness runs
  concurrently with the boot demo, so the tail carries scheduling jitter from
  work that has nothing to do with what is being measured. Quote the tail as
  "under a boot-time load", or do not quote it.
- **Cycles are comparable, absolute time is a conversion.** Under TCG the TSC
  does not track wall-clock at all. Under KVM with a calibrated rate it does,
  which is why the rate belongs in the table above.
- **`n` is `BENCH_MEASURE_ITERATIONS` after `BENCH_WARMUP_ITERATIONS`** (1000
  after 100, unless the harness overrode them). If you changed either, say so —
  a median over a different sample count is a different measurement.

## What changed since the last run

Compare against the previous `docs/eval/results/*/results.md`. State the delta
as a percentage of the median and say whether it is inside the run-to-run
spread you measured, not whether it "looks" significant. If there is no previous
run, say that instead of leaving this section empty.

## Conclusion

One paragraph. What question did this run answer, and what does it not support?
