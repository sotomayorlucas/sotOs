# Performance benchmarks · wire the bench harnesses to run + emit + gate

> **Status**: Approved design (autonomous · decisions documented).
> **Tag candidate**: `v0.40.0-benchmarks`.
> **Goal**: Make the existing (built-but-orphaned) `src/bench` harnesses actually run at boot, emit their JSON to serial, and be gate-asserted — closing the HORIZON "Performance benchmarks" item.

## 1 · Why · Scope · Non-goals

### 1.1 Why
`src/bench/` has four complete, compiling seL4 ELF harnesses (`sotOs-bench_baseline`, `_sto_ops`, `_throughput`, `_sweep_cost`) + `sotOs-bench-common` (rdtsc/rdtscp + stats + `===BENCH-JSON-BEGIN/END===` JSON emit). They are **orphaned**: not in any CPIO/binstore, never spawned, and each needs `argv[1]` = a live STO-server session endpoint CPtr (else it prints `no session cap · halting` and spins). `scripts/bench.sh` is documentation-only and references a stale `sotos_spawn_child`/`sto_hello` flow. The STO server is now spawned by **orch** (`orch/main.c:546-608`), which holds its badged endpoint via `orch_set_sto_ep` / `orch_get_sto_ep` (badge `0xA003`).

### 1.2 Scope
1. **Bake `sotOs-bench_baseline` into orch's CPIO** (`ORCH_CHILD_BINS` + `MakeCPIO DEPENDS`) so `spawn_load_elf("sotOs-bench_baseline")` resolves it.
2. **`orch_spawn_bench(binname, elf_bytes, elf_size, sto_ep)`** (`src/orch/spawn_native.c`) — mirrors `orch_spawn_native`'s proven byte-load path but mints the **STO endpoint** (`orch_get_sto_ep()`) into the child and passes its slot as **`argv[1]`** (the bench's `session_ep` contract). No callback EP needed.
3. **`bench [name]` sotShell command** (`src/sotshell/main.c` + `ORCH_OP_SPAWN_BENCH = 29`): orch resolves + `orch_spawn_bench`es the named harness. Default `micro_baseline`.
4. **Run it deterministically**: a dedicated `scripts/smoke-bench.sh` (boots fresh, drives `bench micro_baseline` early so the allocman pool is fresh) is the canonical run; also a boot demo step where the pool allows.
5. **Gates** (presence/structure, never absolute cycles): `BENCH·begin` (`===BENCH-JSON-BEGIN===`), `BENCH·end`, `BENCH·baseline-identity` (`"bench":"micro_baseline"` + `"name":"ipc_roundtrip_invalid"`), `BENCH·nonzero` (`"median":[1-9]`), negative `BENCH·has-session` (assert `no session cap` absent).
6. **Docs**: update `scripts/bench.sh` + `docs/eval/README.md` to the real flow; create `docs/eval/results/.gitkeep`.

### 1.3 Non-goals (→ follow-up)
- **The 3 STO-session harnesses** (`sto_ops`, `throughput`, `sweep_cost`) need a real STO **session** (begin/commit with a session badge), not just a replying endpoint. `micro_baseline` only sends an invalid op (`0xFFFF`) and times the immediate reply, so it needs only a replying endpoint — ship it first; wire the session harnesses in a follow-up once `orch_spawn_bench` proves the path. Note this honestly in docs.
- **Absolute wall-clock numbers** — `bench_common.h` warns QEMU TSC is reproducible-ratio-only, not 1:1 time. Gates assert presence/structure; the report states the caveat.
- **No change to `bench_common` or the harness mains** — they are complete.

## 2 · Architecture
```
sotos> bench micro_baseline
  cmd_bench → ORCH_OP_SPAWN_BENCH(name)
  orch: spawn_load_elf("sotOs-bench_<name>") → bytes (CPIO)
        orch_spawn_bench(name, bytes, size, orch_get_sto_ep())
          · configure_process_custom (no-ELF) + manual elf_load (A1 pattern)
          · mint STO EP into child → slot S  → argv = [binname, "S"]
          · spawn_process_v(resume)
  bench: session_ep = strtoul(argv[1]); warmup; rdtscp loop over seL4_Call(0xFFFF);
         emit ===BENCH-JSON-BEGIN=== {"bench":"micro_baseline",...,"runs":[{...}]} ===BENCH-JSON-END===
```
`orch_spawn_bench` is a focused sibling of `orch_spawn_native` (reuses the same no-ELF-config + `elf_newFile` + `sel4utils_elf_load` + auxv bookkeeping), differing only in: argv[1] = a minted copy of the STO EP (not a fresh orch callback EP), and no IO/sotinit/sotcron caps. The bench seL4_Calls the STO server directly.

## 3 · Components
| Unit | File | Responsibility |
|---|---|---|
| Bake bench into CPIO | `src/orch/CMakeLists.txt` | `sotOs-bench_baseline` target → CPIO |
| Bench spawn | `src/orch/spawn_native.c` (`orch_spawn_bench`) + decl | byte-load + mint STO EP as argv[1] |
| Op + command | `include/orch/proto.h` (`ORCH_OP_SPAWN_BENCH 29`), `src/sotshell/main.c` (`cmd_bench`) + orch handler | operator-driven spawn |
| Canonical run | `scripts/smoke-bench.sh` (new) + gates in it | fresh boot · bench early · assert JSON |
| Docs | `scripts/bench.sh`, `docs/eval/README.md`, `docs/eval/results/.gitkeep` | real flow + caveats |

## 4 · Testing
- `smoke-bench.sh`: boot fresh, drive `bench micro_baseline` (early), assert the 5 gates above.
- Eyeball (per [[feedback_eyeball_observability_output]]): boot to a known log, read the actual `===BENCH-JSON-...===` block; confirm `n=1000`, median/p99 non-zero, well-formed JSON.
- Regression-delta on the main smoke: adding the CPIO entry + op + command must not regress existing gates (the bench is operator-driven; it doesn't run in the default smoke unless added to the demo).

## 5 · Phasing (→ plan)
~4 PRs: (1) `orch_spawn_bench` + op + `cmd_bench` + CPIO bake; (2) `smoke-bench.sh` + gates + eyeball; (3) docs (bench.sh/README/results); (4) closure + tag `v0.40.0-benchmarks`.

## 6 · Risks
1. **Allocman pool** — the bench is a heavy sel4utils spawn; orch already spawns sto+shell. Spawn it early / in isolation (smoke-bench boots a fresh image and drives bench before the heavy demo). If the pool can't take it after the full demo, the dedicated smoke is the canonical gate. *Empirically place; judge by regression-delta.*
2. **Badge semantics** — micro_baseline only needs a replying endpoint; the STO badge (0xA003) is irrelevant for an invalid-op roundtrip. The session harnesses (deferred) DO need distinct session badges.
3. **CPIO size** — +~112 KB to orch.elf (headroom exists post sto/shell→binstore). 
4. **TSC not wall-clock** — presence/structure gates only.
