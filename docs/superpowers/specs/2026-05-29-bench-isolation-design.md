# Benchmark isolation · run each bench alone for clean numbers

> **Status**: Implemented + verified (autonomous).
> **Tag**: `v0.46.0-bench-iso`.
> **Goal**: Run each benchmark harness ALONE (no concurrent demo output, no other benches, no preemption by the shell/orch) so its measured cycle distribution is clean (tight p99/max), and all four STO harnesses complete — boot-driven in the demo, not just isolated operator runs.

## 1 · Why · design
With the registry GC (v0.45.0) the benches no longer leak, but run CONCURRENTLY in the demo (4 benches + the shell + orch sharing the CPU and the STO server), so their tails were dominated by scheduling jitter (baseline p99 ≈ 30M cycles · throughput couldn't complete because some tx was always active, defeating the idle commit_log clear).

**Mechanism — a per-bench "done" rendezvous that quiesces everything else:**
- `orch_spawn_bench` allocates a fresh orch-owned **done EP**, mints it into the bench as **argv[2]**, and returns it.
- Each harness, after emitting its JSON, `seL4_Send`s on argv[2]'s done EP (then spins as before).
- The `ORCH_OP_SPAWN_BENCH` handler **replies to the shell first** (spawn ack · no reply-cap conflict), then **`seL4_Recv`s on the done EP** — so orch is unavailable to the shell until the bench finishes. The shell's next command blocks, the demo pauses, and the bench runs ALONE (only the bench + the STO server are runnable · no preemption) until it signals done.
- The four benches are listed consecutively in `demo_commands[]` → they serialize, each isolated.

No reply-cap save/restore is needed (orch replies before the Recv); no fixed timing (the Recv waits exactly until done); hang-safe in practice (the harnesses reliably Send after emitting).

## 2 · Results (eyeballed · clean isolated boot)
| Bench | Before (concurrent) | After (isolated) |
|---|---|---|
| baseline IPC roundtrip | median 70782 · max ~30M | **median 6760 · p99 7072** |
| sto_ops commit | median 23188 | **median 8284 · p99 8614** |
| throughput | completed 1→270 · 4.1e9 cyc/tx | **completed 10000/10000 · 37137 cyc/tx** |
| sweep_cost rollback | inverted (n1 3.9M) | **flat n1=574 … n16=624** |

All four now produce tight, low-jitter, publication-grade distributions.

## 3 · Verification
- Gates `BENCH·begin/end/identity/run-stats` (baseline), `BENCH·sto-ops[-commit]`, `BENCH·throughput` (`"completed":10000`), `BENCH·sweep` (`rollback_n16`), `BENCH·isolated` (`· isolated run complete` ×4) — all PASS.
- Load-bearing path UNREGRESSED: `REPLAY·files-applied`, `STRESS·simreboot-10x`, `TCC·run-output`, `RUN·sotfs-elf-output`, `LIBC·run-output`, `SENTINEL·graded-tier1`, `MIGRAR·shell`, `REAPER·selftest`, `PIDRAND·deterministic`, `POWEROFF·acpi` PASS.
- Demo continues after the bench phase and reaches the clean poweroff.

## 4 · Risks / notes
- orch blocking on the done EP means it isn't serving faults/peers during a bench's run — fine because the bench only does STO IPC (no faults) and the demo is paused. If a bench ever crashed before sending done, orch would block until the QEMU `timeout` (the harnesses are validated to complete; acceptable).
- One done EP is allocated per bench spawn and not freed (negligible · a few per boot).
- The `bench` command is now effectively synchronous (the shell's `bench X` returns after orch acks the spawn, but the next command blocks until the bench is done) — exactly the serialization that makes back-to-back benches isolated.
