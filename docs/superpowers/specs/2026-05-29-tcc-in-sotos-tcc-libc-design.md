# `v0.34.0-tcc-libc` · musl-linked `tcc -o` emit (hosted C programs in-OS)

> **Status**: Approved design (brainstorming complete).
> **Tag candidate**: `v0.34.0-tcc-libc`.
> **Arc**: Third toolchain arc of the in-OS C dev environment (after SP1 `v0.32.0-tcc-run` and SP2 `v0.33.0-tcc-emit`). Lets `tcc` compile a program that `#include <stdio.h>` and calls `printf`, linking musl libc — entirely inside sotOs.
> **Sibling arc (designed alongside, separate spec)**: SP2-migración (`v0.33.1-tcc-migración` · migrate python/busybox/shell/sto into binstore). Independent and order-flexible; binstore `[28,60 MiB)` is stable across both. **This arc owns the image growth to 80 MiB + WAL relocation + the new sysroot region `[60,76 MiB)`.**

## 1 · Goals · Scope · Non-goals

### 1.1 Why

SP2's `tcc -o` emits only *freestanding* ELFs (`-nostdlib -static`, raw syscalls, no libc/headers). That proves the emit→load→run loop but can't build a real program — no `printf`, no `<stdio.h>`. This arc delivers a **musl sysroot** (headers + `libc.a` + crt + `libtcc1.a`) into the image, exposes it as a real browsable `/usr` filesystem, and makes `tcc` link hosted programs against it. The result: "write a real C program, compile it, run it" inside sotOs.

The musl artifacts already exist in-tree (`external/musllibc/include/` · 181 headers · 912 KB; `libc.a` 2.5 MB + `crt1/crti/crtn.o` under `build/projects/musllibc/build-temp/stage/lib/`), produced by the existing `musllibc` build — nothing new to vendor except `libtcc1.a`.

### 1.2 Scope

1. **Grow the image to 80 MiB + relocate WAL + add the sysroot region.** Layout: stdlib `[0,28M)`, binstore `[28,60M)` (unchanged), **sysroot `[60,76M)`** (16 MB, new), WAL `[76,80M)`.
2. **Sysroot delivery as a real directory tree.** Bake `external/musllibc/include/` → `/usr/include` and the lib artifacts → `/usr/lib` into the sysroot region as a serialized read-only tree (entries for every directory and file).
3. **Sysroot VFS backend** (`backends_sysroot.c`) mounted at `/usr`, implementing `open` / `read` / `stat` / `getdents` — a real, browsable filesystem view (`ls /usr/include`, `cat /usr/include/stdio.h`), reusable by any future tool, not just TinyCC.
4. **`libtcc1.a`**: build (full TinyCC `make`, pinned commit) + commit + bake into `/usr/lib`.
5. **`cmd_tcc` passthrough**: tokenize the operator's line into argv, inject the sysroot search paths + loadability flags, pass the rest through.
6. **Writable-graph bump** 256→1024 blocks (512 KiB) for the larger hosted emitted ELF.
7. **Always-on milestone**: a hosted `printf` hello compiled to an ELF, run from sotfs, output asserted.

### 1.3 Non-goals

- **Dynamic linking** — all emits are `-static` (the L1 loader rejects `PT_INTERP`; the SP2 PR7 lesson).
- **Building musl inside the OS** — the prebuilt musl artifacts are baked at image-build time.
- **Multi-file projects / Makefiles / a real `as`/`ld` pipeline** — TinyCC is single-process compile+assemble+link; one source → one ELF.
- **The writable DPO graph serving headers** — headers/lib stay read-only in the sysroot region, served by the new backend; never planted into the graph (181 files ≫ inode budget).
- **`getdents`-driven include search** — TinyCC opens explicit paths; `getdents` is for operator browsing + future tools (provided because it's cheap and on-theme for a real-OS surface).

---

## 2 · Architecture

```
BUILD-TIME (scripts/build-sysroot.sh · src/CMakeLists.txt):
  serialize external/musllibc/include/  → /usr/include  (181 headers + ~30 dirs)
            + libc.a, crt1/crti/crtn.o, libtcc1.a → /usr/lib
  → sysroot region [60,76 MiB):  header 'SYSR' + entry table (dirs+files) + 4-KiB-aligned data

RUNTIME:
  sotos> tcc -o /tmp/h.elf /tmp/h.c              (cmd_tcc · passthrough)
    argv = [tcc, -I/usr/include, -B/usr/lib, -static, -o, /tmp/h.elf, /tmp/h.c]
        │  TCC opens /usr/include/stdio.h, sys/*.h ─► backend_sysroot (/usr) ─► sectors
        │  TCC links crt1.o + libc.a (+ libtcc1.a if needed) from /usr/lib ─► static EXEC
        └► writes /tmp/h.elf ─► sotfs writable graph (op_write)
  sotos> run /tmp/h.elf  ─► spawn_load_elf (sotfs-graph) ─► new UNTRUSTED sotbox
        └► musl crt1 → __libc_start_main → main → printf → write ─► "[sp2-libc] hello from musl printf"
```

Downstream of the source open + lib read, everything is existing machinery: the ELF loader (handles static EXEC, already loads CPython's musl-static 24 MB binary), `spawn_load_elf` (sotfs-graph branch for `/`-paths), the untrusted-spawn `run` command. The new pieces are the sysroot region + backend + packer + `libtcc1.a` + the `cmd_tcc` tokenizer.

### 2.1 Image / layout / WAL (the high-risk PR)

`include/sotfs/layout.h` (current 64 MiB → 80 MiB):

| Region | Range | Notes |
|---|---|---|
| stdlib (RO) | `[4 KiB, 28 MiB)` | unchanged |
| binstore (RO) | `[28 MiB, 60 MiB)` | unchanged (SP2 + migración binaries) |
| **sysroot (RO)** | `[60 MiB, 76 MiB)` | **new** · 16 MB · musl tree |
| WAL | `[76 MiB, 80 MiB)` | `SOTFS_WAL_OFFSET` 60 MiB → 76 MiB |

New macros: `SOTFS_SYSROOT_OFFSET = 60 MiB`, `SOTFS_SYSROOT_REGION_BYTES = 16 MiB`, `SOTFS_SYSROOT_HEADER_OFFSET = SOTFS_SYSROOT_OFFSET`, `SOTFS_SYSROOT_DATA_OFFSET = SOTFS_SYSROOT_OFFSET + <header+table size, sector-aligned>`. `SOTFS_IMG_TOTAL_BYTES` 64→80 MiB. `VBLK_CAPACITY` already derives from `SOTFS_IMG_TOTAL_BYTES` (no edit). CMake `truncate -s 80M`. This relocates the WAL again (the SP2 PR1 pattern — proven; requires full baseline + simreboot 10/10).

### 2.2 Sysroot on-disk format + backend (`include/sotfs/sysroot.h`, `src/lucas/backends_sysroot.c`)

On-disk: a header `{ magic 'SYSR', version, entry_count, data_offset }` followed by an **entry table** — one entry per directory AND per file:

```c
typedef struct sotfs_sysroot_entry {
    char     path[SOTFS_SYSROOT_PATH_BYTES];  /* relative to mount, e.g. "include/sys/stat.h" or "include/sys" */
    uint8_t  type;     /* 0 = dir, 1 = file */
    uint8_t  _pad[7];
    uint64_t offset;   /* absolute byte offset of file data in the image (0 for dirs) */
    uint64_t size;     /* file size in bytes (0 for dirs) */
} sotfs_sysroot_entry_t;
```

The directory tree is **implicit in the `path` strings + a `parent` derivation** (an entry's parent = its path minus the last component). The backend (`backends_sysroot.c`, mounted at `/usr`, lazy-init + cached table in BSS ≈ 215 entries) implements:
- `op_open(/usr/X)` → strip `/usr/` → linear/scan match an entry → file handle holding `offset`+`size`.
- `op_read` → sector-by-sector via `virtio_blk_read_sector` from `offset + cursor` (the `backends_python_stdlib.c` read loop).
- `op_stat` → from the entry (mode RO; size; dir vs file).
- `op_getdents(/usr/D)` → enumerate entries whose parent == `D` (files and subdirs) → real `ls`.

Read-only: no `write`. Mounted at `/usr` via a new `mount_table[]` slot in `vfs_install_defaults` (alongside `/install/lib`).

### 2.3 `libtcc1.a`

Built from the same pinned TinyCC commit (`3b1fe97a…`) via the **full** `make` (not just `make tcc`) in the Alpine/musl container the VENDOR.md documents (the same build that produces `runmain.o`). Committed at `src/test/tcc-bin/libtcc1.a` (exempted in `.gitignore` like `runmain.o`), baked into the sysroot `/usr/lib`, found by TinyCC via `-B/usr/lib`. Insurance against undefined compiler-helper symbols at link time.

### 2.4 `cmd_tcc` passthrough (`src/sotshell/main.c`)

Replace the current fixed emit/run branches with a tokenizer: split the operator's line on whitespace into argv tokens, then build the spawn argv as `["tcc", "-I/usr/include", "-B/usr/lib", "-static", <operator tokens...>]`. The injected `-static` (+ `-fno-pie`/`-no-pie` as needed) guarantees a loadable non-PIE static EXEC regardless of operator flags (SP2 PR7 lesson). Freestanding stays available — the operator passes `-nostdlib` (the injected `-I/usr/include` is then harmless/unused). `-run` passes through (JIT, unchanged). Respect the `ORCH_SPAWN_ARGV_BYTES` (368 B) cap; the injected flags + paths + a typical `-o out src` fit.

### 2.5 Writable-graph bump (`include/sotfs/graph.h`)

`SOTFS_MAX_BLOCKS` 256 → 1024 (512 KiB writable; orch BSS +~400 KiB), with `SOTFS_MAX_INODES`/`SOTFS_MAX_EDGES` headroom raised accordingly. A TinyCC-linked musl-static `printf` hello (TinyCC dead-strips less than ld, so plan for ~50–150 KB) plus the boot-planted files fit comfortably; headroom lets the operator emit several hosted programs.

---

## 3 · Components and ownership

| Unit | File(s) | Responsibility |
|---|---|---|
| Image grow + sysroot region + WAL move | `include/sotfs/layout.h`, `src/CMakeLists.txt` (truncate 80M) | 80 MiB image; sysroot `[60,76)`; WAL→76 MiB |
| Sysroot on-disk format | `include/sotfs/sysroot.h` (new) | `'SYSR'` header + entry table struct |
| Sysroot backend | `src/lucas/backends_sysroot.c` (new), `src/lucas/CMakeLists.txt`, `src/lucas/vfs.c` (mount `/usr`) | open/read/stat/getdents over the baked tree |
| Sysroot packer | `scripts/build-sysroot.sh` (new) + `src/CMakeLists.txt` | serialize musl include tree + lib into the region |
| `libtcc1.a` | `src/test/tcc-bin/libtcc1.a` (new, committed), `.gitignore` exempt, `VENDOR.md` recipe | compiler-helper lib in `/usr/lib` |
| `cmd_tcc` passthrough | `src/sotshell/main.c` | tokenize + inject sysroot/loadability flags |
| Graph bump | `include/sotfs/graph.h` | 256→1024 blocks for hosted ELFs |
| Milestone + gates | planted `/hello-libc.c` (`backends_sotfs.c`), demo cmds (`sotshell/main.c`), `scripts/smoke-*.sh` | hosted emit→run proof |

---

## 4 · Testing

- **`SYSROOT·ready`** — backend mounts, logs entry count; round-trip read-back of a known header (e.g. `/usr/include/stdio.h` first bytes + size), and a `getdents` of `/usr/include` listing expected names.
- **`LIBC·emit`** — boot demo `tcc -o /tmp/hello-libc.elf /tmp/hello-libc.c` emits a valid static EXEC (ELF magic + plausible size) into the graph; `[spawn] load '/tmp/hello-libc.elf' · source=sotfs-graph`.
- **`LIBC·run-output`** — `run /tmp/hello-libc.elf` → `[sp2-libc] hello from musl printf` on serial.
- **Must-stay-green (regression-delta, not exit 0** — sandbox can't reach all-green): SP2 freestanding emit (`TCC·emit-elf`, `RUN·sotfs-elf-output`), `TCC·run-output`, `TCC·trusted-msyscall`, `TCC·from-binstore`, WAL replay + **simreboot 10/10** over the relocated WAL, and the stdlib/Python gates (sysroot region must not perturb the stdlib region).

---

## 5 · Phasing (→ implementation plan)

~8 PRs, stacked, super-PR squashed to main on close:

1. **Image 64→80 MiB** — `layout.h` (sysroot region `[60,76)`, WAL→76 MiB), CMake `truncate -s 80M`. *Highest risk → first.* Gate: full baseline + simreboot 10/10 + stdlib/Python gates green on the new layout.
2. **Build + commit `libtcc1.a`** — full TinyCC `make` (pinned commit), commit + `.gitignore` exempt + VENDOR.md note; verify it's a valid `ar` archive for x86_64.
3. **Sysroot packer** — `scripts/build-sysroot.sh` serializes the musl include tree + `/usr/lib` artifacts into `[60,76)`; wire into `src/CMakeLists.txt`; round-trip self-test (offsets/sizes).
4. **Sysroot backend** — `sysroot.h` + `backends_sysroot.c` (open/read/stat/getdents) + mount `/usr` in `vfs.c`; boot self-test `SYSROOT·ready` (entry count + header read-back + `getdents /usr/include`).
5. **Graph bump** — `SOTFS_MAX_BLOCKS` 256→1024 (+inodes/edges); confirm boot plants + simreboot hold.
6. **`cmd_tcc` passthrough** — tokenizer + inject `-I/usr/include -B/usr/lib -static`; SP2 freestanding emit + `-run` stay green (regression proof).
7. **Hosted milestone** — plant `/hello-libc.c` (`#include <stdio.h>` + `printf` main), add boot demo `tcc -o /tmp/hello-libc.elf /tmp/hello-libc.c` + `run /tmp/hello-libc.elf`; gates `LIBC·emit` + `LIBC·run-output`. Close any musl-startup syscall gaps that surface (low risk — CPython already exercises the musl surface).
8. **Closure** — HORIZON + CHANGELOG; tag `v0.34.0-tcc-libc`.

---

## 6 · Architectural risks

1. **Image grow / WAL relocation (PR1)** — relocating the WAL 60→76 MiB; mitigated by the proven SP2 PR1 pattern + full baseline + simreboot 10/10 before building on it.
2. **Sysroot backend correctness (PR4)** — path resolution + `getdents` over ~215 nested entries; a wrong offset/parent yields a missing header → cryptic TCC compile error. *Mitigation: round-trip self-test (read-back known headers by path) + `getdents /usr/include` assertion in the gate.*
3. **`libtcc1.a` sufficiency (PR2/PR7)** — defensively built + committed; if a helper symbol is still missing it surfaces at the milestone link step (PR7) with a clear undefined-symbol error.
4. **musl startup syscalls (PR7)** — `crt1`/`__libc_start_main`/TLS setup issue syscalls the freestanding path didn't; **low risk** — CPython (musl-static) already exercises this surface on the LUCAS ABI. Any gap surfaces as ENOSYS and is closed iteratively.
5. **`cmd_tcc` tokenizer / `argv_pool` 368 B cap** — injected flags + paths + operator tokens must fit; the plan verifies the cap and truncation handling.
6. **Emitted ELF size vs graph** — 1024 blocks (512 KiB) is ample for a hosted hello + boot files; low risk.
7. **Baseline** — regression-delta every PR; SP1/SP2 TCC gates + simreboot 10/10 + stdlib/Python gates green.

---

## 7 · Self-review · spec coverage

| Requirement (§1.2) | Section |
|---|---|
| (1) grow image 80 MiB + sysroot region + WAL move | §2.1, §5 PR1 |
| (2) bake musl sysroot tree | §2.2, §4 (packer), §5 PR3 |
| (3) sysroot VFS backend (open/read/stat/getdents) | §2.2, §5 PR4 |
| (4) build + commit + bake `libtcc1.a` | §2.3, §5 PR2 |
| (5) `cmd_tcc` passthrough + injected flags | §2.4, §5 PR6 |
| (6) writable-graph bump | §2.5, §5 PR5 |
| (7) hosted milestone + gates | §4, §5 PR7 |
| static-only / no dynamic linking | §1.3, §2.4 |
| combined layout coherence (binstore stable; this arc owns the 80 MiB grow) | header, §2.1 |
| risks | §6 |
