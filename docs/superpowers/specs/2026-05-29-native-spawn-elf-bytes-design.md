# A1 · Native-spawn ELF-from-bytes loader + migrate sto/shell to binstore

> **Status**: Approved design (brainstorming complete).
> **Tag candidate**: `v0.35.0-native-spawn` (confirm at closure).
> **Arc**: First of two (A1 here; **A2** = on-disk writable binary store + updatable TCC, reuses this loader). Completes the deferred SP2-migración tail (sto/shell), which was blocked because `orch_spawn_native` loads the ELF from the CPIO by name and ignored its `elf_bytes` argument.

## 1 · Goals · Scope · Non-goals

### 1.1 Why

SP2-migración migrated python + busybox into the binstore region but **deferred `sotOs-sto` and `sotOs-shell`**: they are spawned via `orch_spawn_native`, which builds a `sel4utils` process config (`process_config_default_simple` → `is_elf=true, do_elf_load=true, image_name=binname`) and lets `sel4utils_configure_process_custom` auto-load the ELF **from the CPIO by name** (`src/orch/spawn_native.c:94-104`, `external/seL4_libs/libsel4utils/src/process.c:542` `cpio_get_file`). The `elf_bytes`/`elf_size` parameters in `orch_spawn_native`'s signature are **ignored**. So routing the spawn through `spawn_load_elf` (binstore→CPIO) did nothing — the native spawn re-fetched from the CPIO regardless, and removing the CPIO copy broke the spawn (`configure_process_custom err=-1`, orch untyped exhaustion).

This arc makes `orch_spawn_native` **actually use** `elf_bytes`, then migrates sto + shell to binstore. The loader is also the enabler for A2 (spawning binaries from a writable store).

### 1.2 Scope

1. **Byte-aware `orch_spawn_native`**: when `elf_bytes != NULL`, configure the seL4 process **without** auto-ELF-load and load the ELF from the byte buffer manually (`elf_newFile` + `sel4utils_elf_load` into the child vspace, set `child.entry_point`); when `elf_bytes == NULL`, keep the current CPIO-by-name path (backward-compatible).
2. **Migrate `sotOs-sto`**: route its spawn (`src/orch/main.c:~536`) through `spawn_load_elf` (binstore→CPIO) and pass the bytes to `orch_spawn_native`. Bake `sotOs-sto` into binstore, remove from `ORCH_CHILD_BINS`.
3. **Migrate `sotOs-shell`**: same, at the `ORCH_OP_SPAWN_NATIVE` handler (`src/orch/main.c:~839`).
4. **Gates**: prove sto + shell load-from-bytes (binstore) and keep working (sto serves sotfs IPC; shell comes up).

### 1.3 Non-goals (→ A2 / later)

- **Writable on-disk binary store + updatable TCC** → A2 (this arc only enables spawning binaries supplied as bytes; the *source* is still the read-only binstore).
- **No `sel4utils` library modification**: the byte-load is built from the existing public `sel4utils` API (`process_config_noelf` / a no-ELF config + `sel4utils_elf_load`), not by patching the vendored lib.
- **No change to the EP/badge/CSpace wiring** of sto/shell — only *how the ELF bytes reach the process vspace* changes.
- **No image/WAL/graph changes** — sto (116 KB) + shell (190 KB) fit the existing 2 MiB `g_spawn_elf_buf` and the binstore region.

---

## 2 · Architecture

```
BUILD: bake sotOs-sto + sotOs-shell into binstore [28,60 MiB) (join tcc/python/busybox · 5 entries)
       remove both from ORCH_CHILD_BINS + MakeCPIO DEPENDS  → orch.elf −~306 KB

RUNTIME (orch, post-bootstrap · binstore ready):
  spawn sto:   spawn_load_elf("sotOs-sto")  → binstore bytes ─┐
  spawn shell: spawn_load_elf("sotOs-shell") → binstore bytes ─┤
                                                               ▼
  orch_spawn_native(name, elf_bytes!=NULL, size, ...):
     config = no-ELF (is_elf=false)               ← skips process.c CPIO block
     sel4utils_configure_process_custom(...)       ← CNode + fault EP + vspace + IPC buffer
     elf_newFile(elf_bytes, size, &elf)            ← SAME parse as the CPIO path
     child.entry_point = sel4utils_elf_load(&child.vspace, vs, vka, vka, &elf)   ← SAME load
     sel4utils_spawn_process_v(&child, ..., argv)  ← uses child.entry_point
```

The byte path uses the **same** `elf_newFile` + `sel4utils_elf_load` the CPIO path uses (`process.c:548-551`) — fed identical bytes (the same sto/shell ELF, just stored in binstore instead of the CPIO). The only new code is: build a no-ELF config, then call the parse+load manually and set `child.entry_point` before `sel4utils_spawn_process_v`. Functionally identical to the CPIO path; this is the same pattern `lucas_elf_load_into_client` (`src/lucas/elf_segments.c`) already uses for LUCAS sotboxes.

### 2.1 The no-ELF config

`process_config_default_simple` sets `is_elf=true, do_elf_load=true`. For the byte path, build the same config but with `is_elf=false` (use `process_config_noelf(config, 0, 0)` or clear the flag after `process_config_default_simple`), so `configure_process_custom` skips its ELF block entirely (`process.c:539` `if (config.is_elf)`), leaving CNode/fault-EP/vspace/IPC-buffer setup intact. The caller then loads the ELF manually and sets `child.entry_point`.

### 2.2 Boot-order

`orch_spawn_native` for sto runs at `main.c:~530` (post-`orch_bootstrap_init`), and `binstore_selftest` runs at bootstrap before that — so binstore is readable when sto/shell spawn. Confirmed in the SP2-migración landscape. (The truly-early servers — sentinel/phantom/procd/sotinit/sotcron + orch itself — stay in the CPIO; they spawn before binstore exists.)

---

## 3 · Components and ownership

| Unit | File(s) | Responsibility |
|---|---|---|
| Byte-aware native spawn | `src/orch/spawn_native.c` (`orch_spawn_native`) | load ELF from `elf_bytes` (no-ELF config + manual `sel4utils_elf_load`) when non-NULL; else CPIO-by-name |
| sto spawn migration | `src/orch/main.c:~530-560` | `spawn_load_elf("sotOs-sto")` → `orch_spawn_native(bytes)` |
| shell spawn migration | `src/orch/main.c:~813-850` (`ORCH_OP_SPAWN_NATIVE`) | `spawn_load_elf(binname)` → `orch_spawn_native(bytes)` |
| Bake + de-CPIO | `src/CMakeLists.txt` (binstore packer), `src/orch/CMakeLists.txt` (`ORCH_CHILD_BINS` + `MakeCPIO DEPENDS`) | sto/shell into binstore, out of CPIO |
| Gates | `scripts/smoke-procd.sh` | sto/shell from-bytes + still-functional |

---

## 4 · Testing

- **`MIGRAR·sto-native-bytes`** — sto spawned from binstore bytes via the byte-aware loader: a loader log line `[spawn-native] 'sotOs-sto' from bytes · NNN bytes · entry=0x...` plus the existing sto/OCC IPC gate (sto serves sotfs — `[sto] ... (real IPC)` / a `REPLAY·*`/OCC gate stays green).
- **`MIGRAR·shell-native-bytes`** — shell spawned from binstore bytes; the sotShell comes up (the `L4·sotshell` boot line / the demo commands run).
- **Must-stay-green (regression-delta, not exit 0** — sandbox can't reach all-green): `TCC·*`, `LIBC·*`, `RUN·sotfs-elf-output`, `MIGRAR·python/busybox-binstore`, `STRESS·simreboot-10x`, `REPLAY·*`, `SP2·*`. sto failing to come up from bytes ⇒ BLOCKED (it is load-bearing for sotfs IPC).

---

## 5 · Phasing (→ implementation plan)

~4 PRs, stacked, super-PR squashed to main on close:

1. **Byte-aware `orch_spawn_native`** — the no-ELF-config + manual `sel4utils_elf_load` path + the `[spawn-native] ... from bytes` log; `elf_bytes==NULL` keeps the CPIO path. Backward-compatible (no migration yet); all gates stay green (sto/shell still CPIO via the NULL path). A minimal proof: temporarily byte-spawn one fixture to confirm the path works (or rely on PR2's sto).
2. **Migrate `sotOs-sto`** — route the sto spawn through `spawn_load_elf`; bake sto into binstore; remove from CPIO. sto must come up + serve sotfs IPC (the go/no-go: it is load-bearing). Gate `MIGRAR·sto-native-bytes`.
3. **Migrate `sotOs-shell`** — route the `ORCH_OP_SPAWN_NATIVE` handler through `spawn_load_elf`; bake shell into binstore; remove from CPIO. Shell comes up. Gate `MIGRAR·shell-native-bytes`.
4. **Closure** — HORIZON + CHANGELOG; note A2 (writable store) queued; tag `v0.35.0-native-spawn`.

---

## 6 · Architectural risks

1. **No-ELF config + manual entry_point (PR1)** — the central risk: with `is_elf=false`, `configure_process_custom` must still produce a complete process, and `sel4utils_spawn_process_v` must use the `child.entry_point` we set. *Mitigation: it is the same `sel4utils_elf_load` the CPIO path uses (and the LUCAS sotbox path uses), fed identical bytes; PR2 verifies sto actually spawns + does real IPC.*
2. **sto is load-bearing (PR2)** — if sto doesn't come up from bytes, sotfs IPC breaks and the boot cascades. *Mitigation: PR2 go/no-go gate; BLOCKED + report (don't ship) if sto fails. Revert leaves sto in CPIO.*
3. **shell via SPAWN_NATIVE (PR3)** — operator-facing; must come up. Fallback: keep shell in CPIO + document if unsafe (sto is the higher-value migration).
4. **Baseline** — regression-delta every PR; sto/OCC + shell + simreboot + all prior TCC/LIBC/MIGRAR gates green.

---

## 7 · Self-review · spec coverage

| Requirement (§1.2) | Section |
|---|---|
| (1) byte-aware `orch_spawn_native` | §2, §2.1, §5 PR1 |
| (2) migrate sto | §3, §5 PR2 |
| (3) migrate shell | §3, §5 PR3 |
| (4) gates | §4, §5 |
| no sel4utils-lib modification | §1.3, §2.1 |
| boot-order safety | §2.2 |
| closure + tag | §5 PR4 |
| risks | §6 |
