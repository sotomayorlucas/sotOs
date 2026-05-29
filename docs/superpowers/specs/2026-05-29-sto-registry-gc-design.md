# STO registry GC · bounded-resource reclamation (unblocks throughput/sweep_cost)

> **Status**: Implemented + verified (autonomous · grounded in the bench-sto exploration).
> **Tag**: `v0.45.0-sto-gc`.
> **Goal**: Reclaim the STO server's bounded tables (active txs, commit_log, wrapped-cap pool) so non-recycling clients (the `throughput` + `sweep_cost` benches, and orch's own sotfs commits) don't exhaust them — without weakening the OCC invariants of the load-bearing STO server.

## 1 · The three leaks
The STO server (`src/sto/registry.c`) had explicit "v1 leaks the slot" TODOs:
1. **`active[]` (STO_MAX_TX=64)** — `sto_registry_commit` left committed txs in `STO_PHASE_COMMITTED` *forever* (to keep COMMIT_ONLY wrapped caps invocable). Non-recycling clients exhaust the 64 slots → `begin` returns 0 (throughput `completed=1`).
2. **`commit_log[]` (STO_MAX_COMMIT_LOG=128)** — grows one entry per commit, never reclaimed → `commit` returns `STO_QUOTA` after 128 commits.
3. **`wrapped_pool[]` (STO_MAX_WRAPPED_CAPS=256)** — `sweep_wrapped*` set `revoked=true` but kept the slot occupied (`id != 0`) → wrapping clients exhaust the pool (sweep_cost inverted/degenerate).

## 2 · The fix (preserves OCC invariants I1–I5)
- **active[] reclamation**: on commit, after sweeping ACTIVE_OK caps, free the tx's slot (`STO_PHASE_FREE`) **unless** a live COMMIT_ONLY wrapped cap still depends on its COMMITTED phase (I5 CommitOnlyVisibility). Safe because the conflict record lives in the **separate** `commit_log`, so NoLostUpdate (I2) is preserved. The common begin/read/stage/commit tx (no wrapped caps · throughput · orch's sotfs commits) is reclaimed immediately.
- **commit_log GC** (`sto_registry_gc`): recompute `active_count` to the non-FREE high-water, and **when no tx is ACTIVE, clear the whole commit_log** — its only consumer is `can_commit` for ACTIVE txs (I2), so with none active no pending validation needs it. Bounds the log for sequential single-client workloads. Called from commit and abort.
- **wrapped_pool reclamation**: `sweep_wrapped` / `sweep_wrapped_by_mode` now free the slot (`id = 0`) when revoking. Externally identical to leaving it revoked (`wrapped_find` → NULL, `invocable` → false · I4 NoEffectsFromAborted holds), but the slot is reusable. Monotonic `next_wrapped_id` means a freed slot is reused only with a fresh id, so a stale id never collides.

## 3 · Verification
- **Load-bearing path NOT regressed** (the critical check · orch's sotfs writes go through `sto_local` → STO commit): `REPLAY·files-applied`/`procd`/`sentinel`/`sotnet`, `STRESS·simreboot-10x`/`survives`, `TCC·run-output`/`trusted-msyscall`/`emit-elf`, `RUN·sotfs-elf-output`, `LIBC·*`, `SENTINEL·graded-*`, `MIGRAR·*` all PASS.
- **Benches unblocked when run ALONE** (eyeballed isolated boots):
  - `throughput`: `completed=10000/10000`, `conflicts=0` (was 1 · then 270 under 4-way concurrency · 10000 isolated).
  - `sweep_cost`: flat ~700-cycle rollback medians (n1=820 … n16=684), no inversion, no pool exhaustion (was n1=3.9M / inverted).
  - `sto_ops` (auto-run · recycles tx every 16): commit median ≈ 23k cycles, 0 STO errors.
- 0 STO errors across all bench runs; no NUL-garbage in the serial (the degenerate-output symptom is gone).

## 4 · Notes
- `baseline` + `sto_ops` run boot-driven (gated). `throughput` + `sweep_cost` are operator-runnable (`bench throughput` / `bench sweep_cost`): the GC lets them complete cleanly **when run alone** in the idle console; running all benches concurrently keeps a tx always active so the idle commit_log clear can't fire and their numbers get scheduling-polluted. Full clean auto-numbers need the bench-isolation refinement (separate · scheduling/priority).
- This is also a latent win for orch: its per-sotfs-commit slot + commit_log no longer leak over the boot's lifetime.
