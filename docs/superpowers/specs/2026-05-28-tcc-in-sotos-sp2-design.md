# TCC emit-to-sotfs + load/run ELF from sotfs + migrate TCC to the binary blob region (SP2)

> **Status**: Approved design (brainstorming complete).
> **Tag candidate**: `v0.33.0-tcc-emit` *(confirm vs the queued `v0.33.0-tcc-libc` musl arc — pick one numbering on closure)*.
> **Arc**: Second sub-project of the "in-OS C dev environment" initiative (after SP1 · `v0.32.0-tcc-run`).
> **Sibling sub-projects (not this one)**: **SP2-migración** · migrate busybox / CPython / shell / sto into the binary blob region + shrink CPIO to the true bootstrap minimum · **SP3** · integrated dev loop (sotnano ↔ tcc ↔ run) + persistence/ergonomics.

## 1 · Goals · Scope · Non-goals

### 1.1 Why

SP1 proved a real Linux toolchain (TinyCC) runs on the LUCAS ABI and delivered `tcc -run` — compile and **execute a C program in memory** inside a sotbox. The next milestone of the in-OS C dev environment is to **produce a persistent artifact** (an ELF file) and **run it as an ordinary program loaded from the filesystem**, and to begin dissolving the "binaries live in the boot CPIO" assumption so a compiler-produced binary is just another file the OS can load.

That initiative decomposes into:

- **SP1 (done · `v0.32.0-tcc-run`)**: `tcc -run` — in-memory compile→JIT→execute.
- **SP2 (this spec)**: TCC **emits a standalone ELF to sotfs**; a generalized **"load + run an arbitrary ELF from sotfs"** path executes it as a new sotbox; and **TCC itself migrates from the CPIO into a binary blob region** of the sotfs disk image, becoming "just another binary" loaded by the generalized path.
- **SP2-migración**: migrate the remaining child binaries (busybox, CPython, shell, sto) into the binary blob region and reduce the CPIO to the minimal bootstrap set.
- **SP3**: the integrated dev loop (sotnano edit ↔ tcc ↔ run) plus source/binary persistence and ergonomics.

SP2 is self-contained and independently testable: it ships the storage substrate (image growth + binary blob region) and the generalized loader, proves them by migrating TCC, and delivers the operator-visible "compile to a file, then run that file" loop.

### 1.2 Scope (SP2)

1. **Grow + repartition the sotfs disk image** from 32 MiB to 64 MiB. New layout: stdlib `[4 KiB, 28 MiB)`, **binaries `[28 MiB, 60 MiB)`** (new), WAL `[60 MiB, 64 MiB)`. Pre-provisions the binary region for the CPython migration arc.
2. **Binary blob region (`binstore`)** — a read-only, build-time-baked indexed archive of binaries in `[28 MiB, 60 MiB)`, read by a dedicated sector-read backend, mirroring the established stdlib-via-image pattern (ADR-010).
3. **Unified spawn resolver** — a single `spawn_load_elf(name_or_path)` helper in orch that resolves the ELF source by naming convention (`/`-paths → sotfs: binstore→graph; bare names → binstore→CPIO fallback) and feeds the bytes to the existing ELF loader.
4. **Migrate TCC into `binstore`** — TCC leaves orch's CPIO and is loaded from the binary region via the generalized path. SP1's `tcc -run` stays green, now sourced from sotfs.
5. **Modest writable-graph bump** — raise the in-RAM DPO graph capacity (`SOTFS_MAX_BLOCKS` 64→256, with matching inode/edge headroom) so TCC-emitted ELFs fit alongside the boot-planted files.
6. **TCC emit-to-file + `run` command** — `tcc -o /tmp/out.elf src.c` emits a standalone ELF to the writable graph; a new `run /tmp/out.elf` command loads it from sotfs and spawns it as an **untrusted** sotbox.
7. **Always-on boot gate** — at boot, emit a freestanding hello to an ELF file and run it from sotfs; assert its serial output, that TCC was loaded from `binstore`, and that a valid ELF was written.

### 1.3 Non-goals (deferred to sibling sub-projects)

- **Migrating busybox / CPython / shell / sto into `binstore` + shrinking the CPIO** → **SP2-migración** (reuses SP2's `binstore` + resolver; CPython at ~24 MiB is the reason the image is grown to 64 MiB now).
- **Runtime-updatable TCC** (writing a new TCC binary at runtime) → out of scope; that needs a *writable* binary store. SP2's `binstore` is read-only (baked at build), which already satisfies "TCC is just another binary loaded from sotfs".
- **Integrated editor↔compile↔run loop + persistence/ergonomics** → **SP3**.
- **musl-linked emit** (`printf`/libc programs emitted to ELF) → the queued **`v0.33.0-tcc-libc`** arc; SP2's emit milestone is freestanding (`-nostdlib`).
- **mmap-backed file I/O for the loader** → sotfs has no mmap backend; SP2 uses the existing read path (`lucas_sotfs_read_file`) into a transient buffer.

---

## 2 · Architecture

```
BUILD-TIME
  scripts/build-binstore.sh: pack {tcc.bin, +future} → binstore region [28,60 MiB) of sotfs.img
      header 'SBIN' { count, entries[ {name[64], offset, size, sha256?} ] } + data

RUNTIME
  operator: sotos> tcc -o /tmp/prog.elf /tmp/src.c        operator: sotos> run /tmp/prog.elf
          │ cmd_tcc (parses -o → emit mode)                        │ cmd_run
          ▼                                                        ▼
   ORCH_OP_SPAWN binname="tcc" trusted=1               ORCH_OP_SPAWN binname="/tmp/prog.elf" trusted=0
          │ spawn_load_elf("tcc")                               │ spawn_load_elf("/tmp/prog.elf")
          │   → binstore_lookup("tcc") ✓                        │   → '/'-path → graph read
          ▼                                                     ▼
   TCC sotbox (loaded from binstore)                   lucas_sotfs_read_file("/tmp/prog.elf") → buf
    ├─ open/write /tmp/prog.elf → op_write             lucas_elf_validate + lucas_elf_load_into_client
    │     → sotfs_file_write (graph) + WAL                  → entry; new UNTRUSTED sotbox
    └─ emitted ELF persists in the graph               runs from its own .text → syscalls' RIP ∈ .text
                                                        → MSYSCALL does NOT fire; sentinel observes
                                                          normally (may score + promote)
```

The core change is a single resolver replacing the CPIO-hardcoded lookup at the `ORCH_OP_SPAWN` handler. Everything downstream (ELF validate, segment load into the client vspace, stack/argv setup, entry jump) is the **existing loader** (`lucas_elf_validate`, `lucas_elf_load_into_client` via `sel4utils_elf_load`, `lucas_stack_setup`), which already loads multi-MB ELFs (CPython ~24 MiB) from CPIO — TCC's 424 KB is small by comparison.

### 2.1 Disk image growth + repartition (`include/sotfs/layout.h` + image build)

Today the 32 MiB virtio-blk image is `stdlib [4 KiB, 28 MiB)` + `WAL [28 MiB, 32 MiB)` (`include/sotfs/layout.h`; stdlib read by `src/lucas/backends_python_stdlib.c` directly via `virtio_blk_read_sector`; ADR-010 `docs/superpowers/specs/2026-05-23-adr-010-stdlib-via-sotfs-img.md`). SP2 grows `SOTFS_IMG_TOTAL_BYTES` to 64 MiB and repartitions:

| Region | Range | Size | Notes |
|---|---|---|---|
| Python stdlib (read-only) | `[4 KiB, 28 MiB)` | ~28 MiB | unchanged offset; ~11 MiB used |
| **Binaries (`binstore`, read-only)** | `[28 MiB, 60 MiB)` | 32 MiB | **new**; TCC now, CPython+others in SP2-migración |
| WAL | `[60 MiB, 64 MiB)` | 4 MiB | `SOTFS_WAL_OFFSET` moves 28 MiB → 60 MiB |

This touches: `layout.h` offsets/sizes, the `.img` assembly step (the script/CMake glue that bakes the stdlib region — extended to also write the `binstore` region), the QEMU/virtio-blk drive size, and the WAL offset. **It is the highest-risk PR** (persistence + boot must survive the relocated WAL and the larger image) and is therefore sequenced first.

### 2.2 Binary blob region (`binstore` · `include/sotfs/binstore.h` + `src/lucas/backends_binstore.c`)

A read-only indexed archive baked into `[28 MiB, 60 MiB)` at build time, structurally mirroring the stdlib region:

- **Format**: a header at the region's first sector — magic `'SBIN'`, version, `count`, and a table of entries `{ char name[64]; uint32_t offset; uint32_t size; uint8_t sha256[32]; }`. Binary data follows the table, sector-aligned. Baked by `scripts/build-binstore.sh` (mirror of `scripts/build-python-stdlib-zip.sh`); the image-assembly step writes it at the 28 MiB offset.
- **Backend**: `binstore_lookup(name) → {offset, size}` and `binstore_read(name, buf, cap)`, reading sectors via `virtio_blk_read_sector` (lazy-init + header cache exactly like `backends_python_stdlib.c`). No DPO-graph involvement — large binaries never enter the in-RAM deception graph.
- **Integrity**: the optional per-entry sha256 backs a round-trip self-test gate (`bake → read → compare`).

### 2.3 Unified spawn resolver (`src/orch/main.c` SPAWN handler + `spawn_load_elf` helper)

Today the handler is hardcoded: `cpio_get_file(_cpio_archive, size, msg.binname)` (`src/orch/main.c:573-574`). SP2 introduces `spawn_load_elf(const char *name, void **bytes, size_t *len, source_kind *src)`:

- `name` contains `/` → **sotfs**: try `binstore_lookup(name)`; else `lucas_sotfs_read_file(name)` (writable graph, `src/lucas/backends_sotfs.c:386`) into a transient buffer.
- bare `name` → try `binstore_lookup(name)` first (migrated binaries shadow CPIO); else `cpio_get_file(...)` (fallback for not-yet-migrated binaries).

The handler calls the resolver, then the unchanged loader. `orch_spawn_msg_t` is **unchanged** — no protocol churn (the SP1 `trusted` field and `argv_pool` packing are reused as-is). CPIO-sourced spawns (sto, shell, busybox, fixtures) keep working through the fallback, so the change is regression-safe. Loading reads the whole ELF into a transient orch buffer (allocman) and frees it after `lucas_elf_load_into_client`; this is the same model the loader already uses for CPIO bytes, sized for 424 KB (trivial vs the 24 MiB CPython it already handles).

### 2.4 Writable-graph bump (`include/sotfs/graph.h`)

The in-RAM DPO graph (`g_sotfs`, a file-scope static in orch's BSS, 38.5 KiB today: 40 inodes / 64 edges / 64 blocks × 512 B) holds small mutable files (agent_deception.py ~30 blocks, planted files, honey/.enc). To fit TCC-emitted ELFs beside them, raise `SOTFS_MAX_BLOCKS` 64→256 (128 KiB writable; orch BSS grows ~150 KiB) with matching `SOTFS_MAX_INODES`/`SOTFS_MAX_EDGES` headroom. Block allocation stays an O(n) linear scan — trivial at 256. A freestanding hello ELF is a few KB (~10 blocks); the emitted ELF is written in ≤512 B chunks (the `SOTFS_WAL_MAX_BLOB` limit) → multiple WAL records, replayed by path.

### 2.5 TCC emit-to-file (`src/sotshell/main.c` `cmd_tcc`)

No TinyCC code changes — TCC already supports `-o`. `cmd_tcc` parses an `-o <out>` form and builds the argv accordingly:

- legacy (SP1): `tcc <src>` → `argv = ["tcc","-B/tmp","-nostdlib","-run",<src>]` (in-memory JIT; needs `/tmp/runmain.o`).
- emit (SP2): `tcc -o <out> <src>` → `argv = ["tcc","-nostdlib","-o",<out>,<src>]`.

The emitted ELF is a **static non-PIE EXEC** with **no INTERP, no relocations, and no `runmain.o`** (that startup stub is a `-run`-only artifact). The freestanding milestone source therefore defines its own entry symbol **`_start`** (raw `write(1,...)` + `exit_group`), so TCC sets `e_entry = _start` and the existing loader/`lucas_elf_entry` jumps straight in. TCC (as a sotbox) writes the output through the normal VFS: `open(/tmp/out.elf, O_WRONLY|O_CREAT|O_TRUNC)` → `op_write` → `sotfs_file_write` (graph blocks) + WAL.

### 2.6 `run` command (`src/sotshell/main.c` `cmd_run`)

`run /tmp/prog.elf [args...]` issues `ORCH_OP_SPAWN` with `binname="/tmp/prog.elf"`, `trusted=0`, `argv=["prog.elf", args...]`. The resolver takes the `/`-path through the sotfs graph read. The new sotbox is **untrusted**: it runs from its own `.text`, so its syscalls' RIP lies inside `.text` and the MSYSCALL (rip-outside-text) detector does not fire; the sentinel scores and may promote it like any ordinary sotbox. This preserves the deception-OS invariant that every compiled program is an observable subject. `trusted` remains exclusive to the `tcc -run` JIT (SP1, untouched).

### 2.7 Bootstrap ordering (why TCC migration is safe)

The boot chain is: kernel loads root + orch; root spawns sentinel/phantom/procd/sotinit/sotcron from root's CPIO; root → `ORCH_OP_BOOTSTRAP` → orch; `orch_bootstrap_init` brings up allocman + virtio-blk + `sotfs_wal_init`; **after that point (`src/orch/main.c:447`) orch can load ELFs from sotfs**; orch then spawns sto, shell, demos. `binstore` (sector reads against the already-probed virtio-blk) is available from the same point. TCC is only ever spawned **post-bootstrap** (operator command or boot gate), so migrating it out of the CPIO into `binstore` has no chicken-and-egg. (The remaining migration of early/infra binaries is exactly what SP2-migración must sequence — out of scope here.)

---

## 3 · Components and ownership

| Unit | File(s) | Responsibility | Depends on |
|---|---|---|---|
| Image grow + repartition | `include/sotfs/layout.h`, `.img` build glue, QEMU/virtio cfg | 64 MiB image; stdlib/binaries/WAL partition; `SOTFS_WAL_OFFSET`→60 MiB | virtio-blk |
| `binstore` region + backend | `include/sotfs/binstore.h` (new), `src/lucas/backends_binstore.c` (new) | read-only indexed binary archive; lookup+read by name | image layout |
| Bake binaries | `scripts/build-binstore.sh` (new) + CMake glue | pack `tcc.bin` (+future) into `[28,60 MiB)` at build | image build |
| Unified spawn resolver | `src/orch/main.c` SPAWN handler + `spawn_load_elf` helper | resolve name → binstore/graph/CPIO; bytes → existing loader | binstore, sotfs read, CPIO |
| Writable-graph bump | `include/sotfs/graph.h` | `SOTFS_MAX_BLOCKS` 64→256 (+inodes/edges) for emitted ELFs | — |
| TCC emit command | `src/sotshell/main.c` (`cmd_tcc`) | parse `-o`; emit-mode argv | resolver (TCC from binstore) |
| `run` command | `src/sotshell/main.c` (`cmd_run`, new) | spawn `/`-path ELF untrusted | resolver (graph read) |
| Milestone + gates | freestanding `_start` source planted at boot + gate in `scripts/smoke-*.sh` | boot-time emit→run from sotfs | all of the above |

---

## 4 · Testing

- **Always-on end-to-end gates** (boot, not operator-driven):
  - `TCC·from-binstore` — TCC is spawned resolved from the binary region, not CPIO (resolver logs `source=binstore` for `tcc`).
  - `TCC·emit-elf` — `tcc -o /tmp/st-hello.elf /tmp/st-hello-emit.c` leaves a valid ELF in the graph (ELF magic + `size > 0`).
  - `RUN·sotfs-elf-output` — `run /tmp/st-hello.elf` loads from the graph, spawns an untrusted sotbox, and its serial line appears (proves emit → load-from-sotfs → execute).
- **Integrity self-test**: `binstore` round-trip (`bake → read → sha256 == tcc.bin`).
- **Baseline (every PR)**: L1–L8 + smoke-procd PASS baseline; Spec A gates + Spec B `SENTINEL·test·*` gates green; **simreboot 10/10**; and SP1's `TCC·run-output` + `TCC·trusted-msyscall` gates green (the `-run` path keeps working, now loaded from `binstore`). Persistence (WAL replay) must survive the relocated WAL and the 64 MiB image. A `run`-spawned untrusted sotbox must not perturb the scoring of other sotboxes.

---

## 5 · Phasing (→ implementation plan)

~8 PRs, stacked, super-PR squashed to main on close (per the project release workflow):

1. **Image to 64 MiB** — repartition `layout.h` (stdlib/binaries/WAL); extend the `.img` assembly; QEMU/virtio drive size; `SOTFS_WAL_OFFSET`→60 MiB. *Highest risk → first.* Gate: full baseline + simreboot 10/10 + Python/stdlib gates green on the new layout.
2. **`binstore` region + backend** — `binstore.h` format + `backends_binstore.c` + `build-binstore.sh` baking `tcc.bin`. Round-trip integrity self-test. (No spawn use yet.)
3. **Unified spawn resolver** — `spawn_load_elf` (binstore→graph→CPIO); refactor the `ORCH_OP_SPAWN` handler onto it. All existing CPIO spawns regression-safe.
4. **Migrate TCC to `binstore`** — `cmd_tcc` resolves `tcc` from binstore; remove `tcc.bin` from orch's CPIO list. `tcc -run` (SP1) stays green. Gate `TCC·from-binstore`.
5. **Writable-graph bump** — `SOTFS_MAX_BLOCKS` 64→256 (+inodes/edges). Confirm boot-planted files + agent_deception fit; simreboot holds.
6. **TCC emit-to-file** — `cmd_tcc` parses `-o`; plant the freestanding `_start` emit source; gate `TCC·emit-elf`.
7. **`run` command + gate** — `cmd_run` spawns `/`-path ELFs untrusted; gate `RUN·sotfs-elf-output`. End-to-end emit→run from sotfs.
8. **Closure** — HORIZON roadmap row + closure subsection; CHANGELOG; tag `v0.33.0-tcc-emit` (resolve numbering vs the queued `v0.33.0-tcc-libc` musl arc); note **SP2-migración** (busybox/CPython/shell/sto → binstore + CPIO shrink) and **SP3** (dev loop) queued; super-PR.

---

## 6 · Architectural risks

1. **Disk image growth (PR1)** — the central risk: virtio-blk addressing at 64 MiB, the `.img` assembly, the relocated WAL (28→60 MiB), and persistence/simreboot over the new layout. *Mitigation: sequence PR1 first; require full baseline + simreboot 10/10 + stdlib reads (Python gates) green before building on it.*
2. **`binstore` correctness (PR2)** — sector offset/alignment errors yield a garbage ELF. *Mitigation: per-entry sha256 round-trip self-test; lazy-init/header-cache pattern copied verbatim from `backends_python_stdlib.c`.*
3. **Resolver regressions (PR3)** — must not break existing CPIO spawns (sto, shell, busybox, fixtures). *Mitigation: CPIO fallback preserved; baseline must stay green at PR3; no `orch_spawn_msg_t` change.*
4. **TCC loaded from sotfs at 424 KB (PR4)** — transient buffer allocation in orch. *Mitigation: the loader already handles 24 MiB (CPython) from CPIO; allocman budget is ample for 424 KB; free after load.*
5. **Emitted-ELF format (PR6)** — `-nostdlib -o` requires a `_start` in the source and must produce a static EXEC the loader accepts (no INTERP, no relocations). *Mitigation: use a `_start` freestanding source; validate the emitted ELF with the existing `lucas_elf_validate` before `run`.*
6. **Writable-graph bump (PR5)** — orch BSS growth + WAL chunking (512 B records) of the emitted ELF + block budget. *Mitigation: 256 blocks is modest (~150 KiB BSS); confirm simreboot replay holds with more records.*
7. **Baseline** — L1–L8 + Spec A + Spec B `SENTINEL·test·*` + SP1 TCC gates + simreboot 10/10 hold at every PR.

---

## 7 · Self-review · spec coverage

| Requirement (§1.2) | Section |
|---|---|
| (1) grow + repartition image to 64 MiB | §2.1, §5 PR1 |
| (2) `binstore` region + backend | §2.2, §5 PR2 |
| (3) unified spawn resolver | §2.3, §5 PR3 |
| (4) migrate TCC into `binstore` | §2.3, §2.7, §5 PR4 |
| (5) writable-graph bump | §2.4, §5 PR5 |
| (6) TCC emit-to-file + `run` | §2.5, §2.6, §5 PR6–PR7 |
| (7) always-on boot gate | §4, §5 PR6–PR7 |
| trust model (`run` untrusted; `trusted` = JIT only) | §2.6, §5 |
| bootstrap ordering safety | §2.7 |
| risks | §6 |
