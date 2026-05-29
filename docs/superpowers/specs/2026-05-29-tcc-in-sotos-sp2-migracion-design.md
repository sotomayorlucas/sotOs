# SP2-migración · migrate the remaining CPIO child binaries into binstore

> **Status**: Approved design (brainstorming complete).
> **Tag candidate**: `v0.33.1-tcc-migración` (patch on the SP2 emit line · confirm at closure).
> **Arc**: Follow-on to SP2 (`v0.33.0-tcc-emit`) — completes the "TCC/large binaries live in sotfs" goal by migrating the rest of the movable binaries out of the boot CPIO into the binstore region.
> **Sibling arc (designed alongside, separate spec)**: `v0.34.0-tcc-libc` (musl-linked `tcc -o` emit · adds the sysroot region `[60,76 MiB)` and grows the image to 80 MiB). The two arcs are independent and order-flexible; the binstore region `[28,60 MiB)` is stable across both.

## 1 · Goals · Scope · Non-goals

### 1.1 Why

SP2 shipped the binstore region `[28,60 MiB)` + the unified `spawn_load_elf` resolver (binstore → sotfs graph → CPIO fallback) and migrated `tcc.bin` out of the CPIO as the proof. This arc finishes the job: migrate the remaining post-bootstrap-spawned binaries — `python3.12-static` (23.3 MB), `busybox-static` (1.08 MB), `sotOs-shell` (0.18 MB), `sotOs-sto` (0.11 MB) — into binstore so they too are "just sotfs binaries". The dominant payload is CPython at 23.3 MB; moving it shrinks `orch.elf` from ~26 MB to ~2 MB, which also **reduces root's untyped/allocman-pool budget pressure** (a measurable secondary benefit, possibly relieving the sandbox's single-boot allocman limit).

### 1.2 Scope

1. **Bake 4 binaries into binstore**: extend the `build-binstore.sh` invocation to pack `python3.12-static`, `busybox-static`, `sotOs-shell`, `sotOs-sto` alongside `tcc.bin` (5 entries of the 16-entry max).
2. **Remove them from the CPIO**: drop the 4 from `ORCH_CHILD_BINS` and the `MakeCPIO` `DEPENDS` list in `src/orch/CMakeLists.txt`.
3. **Boot-order verification (load-bearing)**: confirm `sotOs-sto` and `sotOs-shell` actually resolve through `spawn_load_elf` at their spawn sites before removing their CPIO copies; if either is unsafe, leave it in CPIO and document.
4. **Gates**: a per-binary `source=binstore` gate plus regression-delta on the gates that exercise each binary.

### 1.3 Non-goals

- **No image growth / no WAL relocation.** The 4 binaries (~25.07 MB incl. tcc) fit in the existing 32 MB binstore region `[28,60)` (~7 MB headroom). The 80 MiB layout + sysroot region `[60,76)` belong to the `v0.34.0-tcc-libc` arc.
- **No `root` CHILD_BINS edits.** root's CPIO cannot use binstore (binstore is only readable after `orch_bootstrap_init`). root's CPIO shrinks ~25 MB *transitively* because `orch.elf` (which embeds orch's CPIO) gets smaller; root's list is untouched.
- **No spawn-call-site code changes.** Binaries are spawned by bare name; `spawn_load_elf` is binstore-first, so migration is build-time only.
- **No test-fixture migration.** The 13 regression fixtures (~0.09 MB total) stay in the CPIO — small, operator-gated, and keeping them out of binstore avoids packer churn.
- **No `SOTFS_BINSTORE_MAX_ENTRIES` change.** 5 entries used of 16.

---

## 2 · Architecture

```
BUILD-TIME (scripts/build-binstore.sh · src/CMakeLists.txt):
  pack tcc.bin + python3.12-static + busybox-static + sotOs-shell + sotOs-sto
       → binstore region [28,60 MiB)   (header 'SBIN' + 4-KiB-aligned entries)
  remove the 4 from ORCH_CHILD_BINS → orch.elf CPIO shrinks ~25 MB

RUNTIME (unchanged code path):
  cmd_python  → ORCH_OP_SPAWN binname="python3.12-static"  ┐
  sto spawn   → ORCH_OP_SPAWN binname="sotOs-sto"          ├→ spawn_load_elf(name)
  shell spawn → ORCH_OP_SPAWN binname="sotOs-shell"        ┘   binstore-first (bare name)
  busybox     → ORCH_OP_SPAWN binname="busybox-static"     ┘   → binstore_read → loader
```

No new components: this arc is a build-system change + a boot-order audit. The binstore backend, packer (multi-binary already), resolver, and layout are all SP2 deliverables reused as-is.

### 2.1 Binstore capacity

5 entries / 16 max. Bytes: tcc 0.41 + python 23.30 + busybox 1.08 + shell 0.18 + sto 0.11 = **25.08 MB** of the 32 MB region → ~6.9 MB headroom. 4-KiB-aligned layout (existing packer convention).

### 2.2 Boot-order constraint (the only real risk)

`binstore` becomes readable only **after** `orch_bootstrap_init` brings up virtio-blk (`bootstrap.c:386`, `binstore_selftest` at `:396`). Therefore:

- **Must stay in CPIO** (spawned by root before orch's storage is up, or are the bootstrap chain): `orch`, `sentinel`, `phantom`, `procd`, `sotinit`, `sotcron`.
- **Movable** (spawned after `bootstrap_init`): `sotOs-sto` (orch spawns it at `bootstrap.c:513`, post-init), `sotOs-shell`, `python3.12-static`, `busybox-static`.

The plan must **audit `orch_spawn_native` / the sto-spawn call site** to confirm sto's load goes through `spawn_load_elf` (not a direct `cpio_get_file`) before removing sto's CPIO copy, and **trace the shell spawn path** likewise. Fallback: any binary whose path isn't confirmed safe stays in the CPIO for this arc and is documented.

---

## 3 · Components and ownership

| Unit | File(s) | Responsibility |
|---|---|---|
| Bake binaries | `scripts/build-binstore.sh` (already multi-arg), `src/CMakeLists.txt` (extend packer invocation with the 4 bin path vars) | pack the 4 binaries into binstore at build |
| CPIO removal | `src/orch/CMakeLists.txt` (`ORCH_CHILD_BINS` + `MakeCPIO DEPENDS`) | drop the 4; orch.elf shrinks |
| Boot-order audit | `src/orch/spawn.c` / `orch_spawn_native`, sto-spawn site (`bootstrap.c:513`), shell-spawn path | confirm each migrated binary resolves via `spawn_load_elf` |
| Gates | `scripts/smoke-procd.sh` / `scripts/smoke-l1-l8.sh` | per-binary `source=binstore` gates + regression-delta |

---

## 4 · Testing

- **Per-binary gates** (in whichever smoke suite boots that binary): `[spawn] load '<name>' · source=binstore` — e.g. `MIGRAR·python-binstore`, `MIGRAR·busybox-binstore`, `MIGRAR·shell-binstore`, `MIGRAR·sto-binstore`.
- **Must-stay-green (regression-delta, not exit 0** — the sandbox can't reach all-green): the gates that exercise the migrated binaries (busybox L2, Python L11, shell, sto/OCC), plus SP1/SP2 TCC gates (`TCC·run-output`, `TCC·trusted-msyscall`, `TCC·from-binstore`, `RUN·sotfs-elf-output`), WAL replay, and simreboot 10/10. No gate that passed on the parent commit may regress.
- **Bonus to measure**: with `orch.elf` ~25 MB smaller, check whether previously-non-firing deep-boot gates (allocman-pool single-boot limit) now fire. If so, document; do not over-claim.

---

## 5 · Phasing (→ implementation plan)

~4 PRs, stacked, super-PR squashed to main on close:

1. **Migrate python + busybox** — extend `build-binstore.sh` invocation in `src/CMakeLists.txt`; remove both from `ORCH_CHILD_BINS` + `MakeCPIO DEPENDS`; add `MIGRAR·python-binstore` + `MIGRAR·busybox-binstore` gates. (The two unambiguously operator/post-bootstrap-spawned, zero boot-order risk.) Confirm orch.elf shrank; measure the allocman/gate bonus.
2. **Migrate sto** — audit `orch_spawn_native` + the `bootstrap.c:513` sto-spawn site to confirm it routes through `spawn_load_elf`; if safe, bake sto + remove from `ORCH_CHILD_BINS`; gate `MIGRAR·sto-binstore`; confirm sto/OCC gates green.
3. **Migrate shell** — trace the shell-spawn path; if safe, bake shell + remove from CPIO; gate `MIGRAR·shell-binstore`; confirm the shell comes up.
4. **Closure** — HORIZON + CHANGELOG; tag `v0.33.1-tcc-migración` (confirm at close); note `v0.34.0-tcc-libc` still queued.

---

## 6 · Architectural risks

1. **sto / shell boot-order (PR2/PR3)** — central risk: if their spawn site bypasses `spawn_load_elf` (direct `cpio_get_file`) or runs before binstore is ready, removing the CPIO copy breaks boot. *Mitigation: audit/trace before removing; fallback = keep in CPIO + document. python + busybox (PR1) carry no such risk.*
2. **binstore capacity / packer time** — 25 MB across 5 entries fits (6.9 MB headroom); packer is idempotent (~seconds for 25 MB). Low risk.
3. **Baseline** — regression-delta on every PR; the migrated binaries' own gates plus SP1/SP2 TCC + simreboot stay green.
4. **Image stability** — binstore bounds `[28,60)` and WAL `[60,64)` are unchanged this arc, so persistence is untouched (the 80 MiB layout is the musl arc's).

---

## 7 · Self-review · spec coverage

| Requirement (§1.2) | Section |
|---|---|
| (1) bake 4 binaries into binstore | §2, §2.1, §3, §5 PR1–PR3 |
| (2) remove from CPIO | §3, §5 PR1–PR3 |
| (3) boot-order verification | §2.2, §5 PR2–PR3, §6.1 |
| (4) gates | §4, §5 |
| no image/WAL change | §1.3, §6.4 |
| combined layout coherence (binstore stable; sysroot is musl arc) | header, §1.3 |
| risks | §6 |
