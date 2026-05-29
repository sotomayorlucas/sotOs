# A2 · Writable on-disk binary store (rwbinstore) + updatable TCC

> **Status**: Approved design (brainstorming complete).
> **Tag candidate**: `v0.36.0-rwbinstore` (confirm at closure).
> **Arc**: Second of the loader pair (A1 = `v0.35.0-native-spawn` shipped the ELF-from-bytes loader). A2 adds a **writable** on-disk binary region so the operator can write/replace a binary at runtime, persist it, and spawn it — reusing A1's byte loader. "Updatable TCC" = the active `tcc` can be served from this writable store (a writable copy shadows the read-only binstore).

## 1 · Goals · Scope · Non-goals

### 1.1 Why

sotOs has two binary stores today, both unsuitable for runtime-updatable binaries: the **binstore** `[28,60 MiB)` is read-only (baked at build), and the **sotfs DPO graph** is writable + persistent + spawnable (the `run` path) but lives in orch's BSS, so it can't scale to a 424 KB TCC without bloating orch's memory. A2 adds a **dedicated writable on-disk binary region** (`rwbinstore`): the operator writes a binary into it, it persists on disk (survives simreboot and a real restart), and orch spawns it via the A1 byte loader. The headline capability: **the compiler binary is a mutable, persistent, replaceable artifact** — `tcc` can run from the writable store instead of the read-only image.

### 1.2 Scope

1. **Grow the image 80 → 96 MiB**, add the writable region **`rwbinstore [80,92 MiB)`** (12 MiB), relocate the WAL `[76,80)` → `[92,96)`.
2. **`backends_rwbinstore.c`**: a writable binary store backed by `virtio_blk_write_sector` — `rwbinstore_write(name, bytes, len)` (allocate a slot, write sectors, update + persist the on-disk index), `rwbinstore_read(name, buf, cap)`, `rwbinstore_lookup(name, *off)`. Index cached in RAM, persisted on disk (survives reboot).
3. **`spawn_load_elf` resolution**: insert rwbinstore **before** the read-only binstore (writable copy shadows read-only): `rwbinstore → binstore → sotfs-graph → CPIO`.
4. **Operator command `bininstall <src> <name>`**: orch reads `<src>`'s bytes (from binstore or sotfs) and `rwbinstore_write`s them as `<name>`. Updatable-TCC demo: `bininstall tcc.bin tcc.bin` → `tcc` now runs from rwbinstore; replace = `bininstall` again.
5. **Gates**: write→spawn (a binary installed into rwbinstore spawns + runs) and persist-across-simreboot.

### 1.3 Non-goals

- **External upload of new bytes** (a serial/upload channel to inject a brand-new TCC) → out of scope; the writable store is populated from binaries already in the image (binstore/sotfs). The capability proven is write/persist/spawn/replace.
- **Deception on the writable binary region** — rwbinstore is a plain non-deceptive store (binary updates are an operator action, not malware to deceive); distinct from the sotfs DPO graph.
- **No WAL for binaries** — the disk region IS the persistence (writeback virtio-blk); no separate WAL records (simpler than the graph).
- **No `sel4utils` changes** — spawning reuses A1's byte loader.

---

## 2 · Architecture

```
BUILD: image 80 -> 96 MiB; rwbinstore region [80,92) starts EMPTY (header with count=0); WAL -> [92,96).

RUNTIME:
  sotos> bininstall tcc.bin tcc.bin
       │ cmd_bininstall → ORCH_OP_BININSTALL(src="tcc.bin", name="tcc.bin")
       ▼ orch: binstore_read("tcc.bin", buf) → rwbinstore_write("tcc.bin", buf, n)
              rwbinstore_write: allocate region slot · virtio_blk write sectors · update+persist index
  sotos> tcc /tmp/x.c        (cmd_tcc · binname "tcc.bin")
       │ spawn_load_elf("tcc.bin"): rwbinstore HIT (writable copy) → bytes
       ▼ orch_spawn_native / sotbox loads the bytes (A1 byte loader)  ← writable TCC runs
  [simreboot]  → rwbinstore index + data are on disk (writeback) → installed binaries persist
```

The writable store mirrors the read-only binstore's on-disk format (header + entry table + 4 KiB-aligned data) but is **mutable**: `rwbinstore_write` allocates the next free region offset, writes the bytes with `virtio_blk_write_sector` (via the existing `vblk_write_block` RMW helper), appends/updates the entry, and rewrites the header+table sectors so the index persists. Reads + spawns are identical to binstore (sector reads → byte loader). Persistence is the disk itself (QEMU `-drive ...,format=raw` writeback survives simreboot and restart).

### 2.1 Region + index

`include/sotfs/layout.h`: `SOTFS_IMG_TOTAL_BYTES` 80→96 MiB; `SOTFS_RWBIN_OFFSET = 80 MiB`, `SOTFS_RWBIN_REGION_BYTES = 12 MiB`, `SOTFS_RWBIN_HEADER_OFFSET = SOTFS_RWBIN_OFFSET`, `SOTFS_RWBIN_DATA_OFFSET = SOTFS_RWBIN_OFFSET + 4 KiB`; `SOTFS_WAL_OFFSET` 76→92 MiB. CMake `truncate -s 96M`. On a fresh image the rwbinstore header is written with `count=0` (empty store) by a tiny build step (or lazily initialized on first write if the magic is absent).

`include/sotfs/rwbinstore.h`: header `{magic 'RWBN', version, count, next_free_off}` + entry table `{name[64], offset, size}[16]`. `next_free_off` tracks the bump allocator within the region.

### 2.2 Spawn resolution

`spawn_load_elf` (src/orch/main.c) gains a first branch for bare names: `rwbinstore_read(name)` → if hit, use it (`source=rwbinstore`); else fall through to `binstore_read` → CPIO. So an installed `tcc.bin` in rwbinstore shadows the read-only one with no change to `cmd_tcc` (it still spawns `tcc.bin`).

---

## 3 · Components and ownership

| Unit | File(s) | Responsibility |
|---|---|---|
| Image grow + region + WAL move | `include/sotfs/layout.h`, `src/CMakeLists.txt` (truncate 96M + init empty rwbinstore header) | 96 MiB; rwbinstore `[80,92)`; WAL→92 |
| rwbinstore format | `include/sotfs/rwbinstore.h` (new) | `'RWBN'` header + mutable entry table |
| rwbinstore backend | `src/lucas/backends_rwbinstore.c` (new), `src/lucas/CMakeLists.txt` | write/read/lookup via virtio-blk; in-RAM + on-disk index |
| Spawn resolution | `src/orch/main.c` (`spawn_load_elf`) | rwbinstore-first for bare names |
| Operator command + orch op | `src/sotshell/main.c` (`cmd_bininstall`), `include/orch/proto.h` (`ORCH_OP_BININSTALL`), `src/orch/main.c` (handler: `binstore_read`→`rwbinstore_write`) | install/replace a binary in rwbinstore |
| Demo + gates | `src/sotshell/main.c` (demo cmds), `scripts/smoke-procd.sh` | updatable-TCC + persistence proof |

---

## 4 · Testing

- **`RWBIN·write-spawn`** — `bininstall tcc.bin tcc.bin` then `tcc -o /tmp/x.elf /tmp/hello-libc.c` (or `tcc -run`) resolves TCC from rwbinstore (`[spawn] load 'tcc.bin' · source=rwbinstore`) and runs (the hosted/`-run` output appears). Proves write→spawn from the writable store.
- **`RWBIN·persist-simreboot`** — after `bininstall`, a simreboot cascade, then the rwbinstore entry is still present (`[rwbinstore] ready · 1 entry` / a re-read of the installed binary succeeds post-reboot). Proves on-disk persistence.
- **Must-stay-green (regression-delta, not exit 0)**: `NATIVE·sto-from-bytes`, `MIGRAR·*`, `TCC·*`, `LIBC·*`, `RUN·sotfs-elf-output`, `SP2·*`, `STRESS·simreboot-10x`, `REPLAY·*` — over the relocated WAL and the larger image.

---

## 5 · Phasing (→ implementation plan)

~6 PRs, stacked, super-PR squashed to main on close:

1. **Image 80→96 MiB** — `layout.h` (rwbinstore region `[80,92)`, WAL→92), CMake `truncate -s 96M` + write an empty `'RWBN'` header (count=0). *Highest risk → first.* simreboot 10/10 + full baseline green on the new layout.
2. **rwbinstore READ + index** — `rwbinstore.h` + `backends_rwbinstore.c` lazy-init (read header+table; empty store = count 0) + `rwbinstore_read`/`rwbinstore_lookup`; boot log `[rwbinstore] ready · N entries`. (No write yet.)
3. **rwbinstore WRITE** — `rwbinstore_write` (bump-allocate, `vblk_write_block`, update + persist header/table). Self-test: write a small blob at boot, read it back, verify bytes (gate `RWBIN·selftest`).
4. **Spawn resolution** — `spawn_load_elf` rwbinstore-first; CPIO/binstore fallback preserved; all existing spawns regression-safe.
5. **`bininstall` + updatable-TCC demo** — `ORCH_OP_BININSTALL` + `cmd_bininstall`; boot demo `bininstall tcc.bin tcc.bin` then run TCC (now from rwbinstore); gates `RWBIN·write-spawn` + `RWBIN·persist-simreboot`.
6. **Closure** — HORIZON + CHANGELOG; tag `v0.36.0-rwbinstore`.

---

## 6 · Architectural risks

1. **Image grow + WAL relocation (PR1)** — the proven pattern (32→64→80→96); simreboot 10/10 before building on it.
2. **Write correctness + index persistence (PR3)** — a wrong offset or an unpersisted index loses/corrupts a binary. *Mitigation: `vblk_write_block` RMW (existing, used by the WAL); self-test write→read-back at boot; the persist-across-simreboot gate.*
3. **Empty-store handling** — a fresh image has an empty rwbinstore (count=0); lazy-init must treat "no entries" as valid (not an error), so `spawn_load_elf` cleanly falls through to binstore. *Mitigation: PR2 boots with an empty store green.*
4. **Spawn-from-rwbinstore** — uses A1's byte loader (proven); the installed TCC is the same bytes as the binstore TCC (copied), so it spawns identically.
5. **Baseline** — regression-delta every PR; sto/shell-from-binstore + TCC/LIBC + simreboot + REPLAY green.

---

## 7 · Self-review · spec coverage

| Requirement (§1.2) | Section |
|---|---|
| (1) image 96 MiB + rwbinstore region + WAL move | §2.1, §5 PR1 |
| (2) rwbinstore backend (write/read/index) | §2, §3, §5 PR2–PR3 |
| (3) spawn resolution rwbinstore-first | §2.2, §5 PR4 |
| (4) `bininstall` + updatable TCC | §2, §3, §5 PR5 |
| (5) gates (write-spawn + persist) | §4, §5 PR5 |
| no external upload / no deception / no WAL for binaries / no sel4utils change | §1.3 |
| closure + tag | §5 PR6 |
