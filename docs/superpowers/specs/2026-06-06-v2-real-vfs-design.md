# v2 Real VFS — generalize the file-backed lib tree

**Branch:** `feat/v2-real-vfs`
**Date:** 2026-06-06
**Status:** design approved, pre-implementation
**Roadmap:** v2.x compatibility-host — "run real software without special-cases"

## Premise correction (read this first)

The original framing — *"`/lib` is zero-byte placeholders; build a file-backed VFS
backend from scratch"* — is **half stale**. A real file-backed backend already
exists and is gated green on `main`:

- `src/lucas/backends_sysroot.c` serves **real bytes** (`open/read/stat/fstat/
  getdents`) from a baked region of `sotfs.img` `[64,80 MiB)`, mounted at `/usr`.
  On-disk format: header + entry table (`path`, `type`, `offset`, `size`) + 4-KiB
  aligned file data (`include/sotfs/sysroot.h`, `scripts/build-sysroot.sh`).
- `vfs_resolve()` (`src/lucas/vfs.c:89`) already aliases `/lib/*` → the `/usr` mount,
  so ld-musl resolves `DT_NEEDED` libraries through the real backend.
- `handlers_mem.c:lucas_mmap_file_backed` does real file-backed `mmap` (MAP_PRIVATE +
  MAP_FIXED segment overlay + a lazy path for large `.so`s, ≤16 MiB).
- The dynamic linker (N3 D1/D2/D3) shipped: gates `[hello-dyn]` (dynamic musl),
  `[hello-dyn2] libonefn OK` (loads a real `.so` from `/lib`), `[hello-ssl] libcrypto
  OK` (libcrypto via lazy file-backed mmap) are green.

So the literal success criterion — *a dynamic musl binary loads a real `.so` from
`/lib`/`/usr/lib` via the file-backed VFS, no abnormal faults* — **already holds** for
the curated lib set.

The genuinely true part of the premise: `backends_static.c:126-128` defines
`/lib/libc.so`, `/lib/libc.so.6`, `/lib/ld-musl-x86_64.so.1` as zero-byte (`""`)
entries. They are **dead** (shadowed by the `/lib/*` alias) but remain a correctness
wart.

## The real gap (what this branch fixes)

The current backend is **curated, not general**:

1. Every `.so` is hand-added in `src/CMakeLists.txt` (`copy ... libonefn libcrypto ...`).
   Adding a dynamic binary = editing CMake + listing its `.so` = exactly the
   "special-case" v2 wants to eliminate. This is what bites Wine (dozens of libs).
2. The lib dir is packed **flat** (`/usr/lib` only — no subdirs like
   `/usr/lib/x86_64-linux-gnu`).
3. No real symlinks (`libfoo.so` → `libfoo.so.1.2.3`); the SONAME → file mapping is
   faked by the `/lib` alias rather than represented.
4. Caps too small for a real tree: `SOTFS_SYSROOT_MAX_ENTRIES = 384`, region 16 MiB,
   `SOTFS_SYSROOT_PATH_BYTES = 128`.

**Goal:** mount a *real recursive musl lib tree* — with subdirectories and symlinks —
served read-only from the baked region, with no per-lib special-casing in the build.

## Scope

In scope: VFS, path resolution, file-backed reads/mmap (reuse existing), the sysroot
packer + backend, the on-disk format, image layout, and tests.

**Out of scope (do not touch unless needed to keep existing gates compiling):** TLS,
SSH, F12, Sentinel, fork/clone, deception logic, network. No new syscalls (the
`readlink` op is already plumbed through `handlers_fs.c:1588`; the backend just needs
to implement it). No glibc — this serves a **musl** tree (interp = ld-musl); glibc /
real-Wine is a separate, later concern.

## Approach (chosen: A1)

- **A1 — evolve the baked sysroot region (chosen).** Keep the "baked into `sotfs.img`,
  existing file-backed mmap" model; make the packer + backend recursive, add a LNK
  type + `readlink`, raise caps. Reuses the entire mmap / dispatch / gated path.
- A2 — live host mount (virtio-fs/9p): rejected, touches virtio, breaks the sealed-image
  model.
- A3 — new manifest-driven backend: rejected, duplicates `backends_sysroot.c`.

## Design

### On-disk format — `include/sotfs/sysroot.h`

- Add `SOTFS_SYSROOT_TYPE_LNK = 2`. For a symlink entry, `offset`/`size` point at the
  **target-path bytes** in the data region (reuse the existing fields; struct size
  unchanged). `readlink` returns those bytes.
- Raise `SOTFS_SYSROOT_MAX_ENTRIES` 384 → **2048**.
- Raise `SOTFS_SYSROOT_PATH_BYTES` 128 → **192** (deep real trees exceed 128).
- Entry struct stays `{ path[N], type, _pad, offset, size }`. At path=192: 192 + 24 =
  216 bytes/entry; 2048 × 216 ≈ 432 KiB table → the header area must grow (below).

### Image layout — `include/sotfs/layout.h` (the delicate change)

- Grow `SOTFS_SYSROOT_REGION_BYTES` 16 → **48 MiB**.
- Grow the sysroot header area (currently 64 KiB at `SOTFS_SYSROOT_DATA_OFFSET`) to
  **512 KiB** so the 2048-entry table (≈432 KiB) fits before file data.
- Growing sysroot pushes `rwbinstore [80,92)` and `WAL [92,96)` up by +32 MiB →
  raise `SOTFS_IMG_TOTAL_BYTES` 96 → **128 MiB**.
- All runtime consumers use the `#define`s, but the packer scripts **mirror literal
  offsets** (`build-sysroot.sh`, `build-binstore.sh`). These MUST be re-synced, and the
  image MUST be rebuilt fresh (`rm build/images/sotfs.img`) — a stale image silently
  corrupts WAL/rwbinstore. A grep sweep for every literal offset is part of commit 1.

### Packer — `scripts/build-sysroot.sh` + `src/CMakeLists.txt`

- `lib` becomes an `os.walk` recursive emit (mirrors the existing `include` walk).
- Emit LNK entries: for `os.path.islink(p)`, store `os.readlink(p)` as the target blob,
  type LNK. (Targets are kept verbatim — relative or absolute — and resolved at lookup
  time by the backend, not by the packer.)
- `src/CMakeLists.txt`: replace the curated `copy ... libonefn libcrypto ...` list with
  staging of **one real recursive lib tree** (`sysroot-lib/`), seeded from the existing
  `src/test/musl-x86_64/lib` tree plus the gate fixtures (a `.so` reachable only via a
  SONAME symlink). No per-lib special-casing remains.
- Update the `truncate -s 96M` to the new image total and keep the layout comment honest.

### Backend — `src/lucas/backends_sysroot.c`

- Implement `op_readlink`: for a LNK entry, copy the target bytes into the caller buffer
  (truncate to `size`), return length.
- `fill_stat`: LNK → `LX_S_IFLNK | 0777`, `st_size` = target length.
- `find()` / resolution: when a path component resolves to a LNK, **follow it** with a
  bounded depth (`MAX_SYMLINK_FOLLOW = 8`, else `-ELOOP`). `O_NOFOLLOW` on the final
  component returns the link (for `lstat`/`readlink` semantics). musl's loader does its
  own SONAME resolution, but following is needed for `libc.so`-style links.
- `op_open`/`op_stat` honour follow vs no-follow consistently with the handler flags.
- Grow `g_entries[SOTFS_SYSROOT_MAX_ENTRIES]` to the new MAX (static array; ≈432 KiB of
  lucas BSS — documented decision; on-demand table reads deferred).
- `op_getdents`: already emits children by path-prefix; add a subdir-depth test to
  confirm deep hierarchies list correctly (no code change expected, but validated).

### Cleanup — `backends_static.c`, `vfs.c`

- Remove the dead zero-byte `/lib/libc.so`, `/lib/libc.so.6`,
  `/lib/ld-musl-x86_64.so.1` placeholder entries. Keep the `/lib` directory entry so
  `stat("/lib")` succeeds.
- Keep the `/lib/*` → `/usr/lib` alias; update its now-inaccurate comment.

## Tests / gates

- **Host (deterministic, no boot)** — `tools/sysroot-pack-test.py` (or shell): pack a
  fixture tree containing a subdir and a symlink, then read back the header + entry
  table and assert: entry count, the subdir DIR entry, the file FILE entry with correct
  `offset`/`size`, the LNK entry with the correct target bytes. This is the primary,
  fast regression gate for the format + packer.
- **Gate E (guest)** — a dynamic musl binary that loads a real `.so` reachable **only
  via a SONAME symlink** in `/usr/lib` (e.g. `libfoo.so` → `libfoo.so.1`), proving the
  follow path. Plus a probe doing `openat/newfstatat/fstat/read/lseek/mmap` on a real
  file and `getdents64` over `/usr/lib` with subdirs. New gate script
  `tools/real-vfs-gate.sh`.
- **Regression** — `[hello-dyn]`, `[hello-dyn2]`, `[hello-ssl]` and the smoke
  `sysroot-ready` line stay green; judged by regression-delta vs the branch base
  (deep boot gates do not all fire in this sandbox — see
  project_sandbox_smoke_baseline).

## Risks

1. **Layout shift** corrupts WAL/rwbinstore if any literal offset is left unsynced →
   exhaustive grep of offsets + mandatory fresh image rebuild. Highest risk.
2. **Table header overflow** into the data region if MAX_ENTRIES grows without growing
   the header area — addressed by the 512-KiB header budget.
3. **musl-only**: serves a musl tree; glibc / real-Wine is out of scope, documented.
4. **Symlink loops** — bounded follow depth (`-ELOOP` at 8).
5. **`find()` is O(n)** linear per lookup; acceptable for honeypot scale, noted.
6. **`g_entries` static growth** (~432 KiB lucas BSS) — documented; on-demand reads are
   a future option if BSS pressure shows up.

## Limitations (to document in commit 6)

Read-only; musl-only (no glibc); simplified permissions (0444 files / 0555 dirs / 0777
links); `MAP_SHARED` write-back deferred; file-backed mmap capped at 16 MiB; caps
(2048 entries, 192-byte paths, 48-MiB region) — honest, raisable later; symlink follow
bounded at depth 8.

## Commit plan (small commits)

1. **Format + layout** — `sysroot.h` (LNK + caps) + `layout.h` (region/header/image
   growth) + offset-literal grep sweep + host-test scaffold. No behavior change yet.
2. **Packer** — `build-sysroot.sh` recursive lib walk + symlink (LNK) emission; CMake
   stages a real recursive tree (drop the curated list); `sysroot-pack-test` round-trip
   passes.
3. **Backend** — recursive `find()` + `op_readlink` + LNK in stat/open + bounded follow;
   grow `g_entries`; validate getdents over subdirs.
4. **Cleanup** — remove dead zero-byte `/lib` placeholders in `backends_static.c`; fix
   `vfs.c` alias comment.
5. **Gate E** — guest binary loading a real `.so` via a SONAME symlink +
   `openat/stat/read/lseek/mmap` probe + `getdents64` probe + `tools/real-vfs-gate.sh`.
6. **Regression + docs** — run dyn/dyn2/ssl + smoke; document the limitations above.

## Success criterion

A dynamic musl binary inside sotOs loads a real `.so` from `/lib`/`/usr/lib` that is
reachable **only through a symlink in a real recursive tree** packed with **no per-lib
special-casing**, using the file-backed VFS, with no zero-byte placeholders and no
abnormal faults — and the existing dyn/dyn2/ssl gates stay green.

## Result / limitations (as shipped on feat/v2-real-vfs)

**Shipped.** Gate E green: `vfsprobe.bin` (DT_NEEDED=`libvfsprobe.so`, a symlink to
`libvfsprobe.so.1` in the committed recursive tree) loads via the sysroot
symlink-follow path and passes all five probes (symlink-so / fstat / read+lseek /
mmap / getdents over `/usr/lib`) with no abnormal fault. The dead zero-byte
`/lib/*.so` placeholders are gone (`/lib` dir kept for `stat`; `/lib/<x>` routes to
the real `/usr/lib` tree). Regression: `[hello-dyn] dynamic musl OK`,
`[hello-dyn2] libonefn OK`, `[hello-ssl] libcrypto OK 7ba514f8` all still green;
`[sysroot] ready · 237 entries`; rwbinstore + WAL init clean at their offsets.
Adding a lib = drop it in `src/test/sysroot-lib/` (recursive · symlinks preserved by
`cp -a` → LNK); no packer or backend edits per library.

Limitations:
- Read-only; musl-only (interp ld-musl); glibc / real-Wine out of scope.
- Simplified permissions: files 0444, dirs 0555, links 0777.
- MAP_SHARED file-backed write-back deferred; file-backed mmap capped at 16 MiB.
- Caps: 2048 entries, 192-byte paths, 48-MiB sysroot region — raisable later.
- Symlink follow bounded at depth 8 (-ELOOP beyond).
- find() is O(n) linear per lookup (acceptable at honeypot scale).
- `g_entries` is a static ~432 KiB lucas BSS array; on-demand table reads deferred.
- The fixture's prebuilt `vfsprobe.bin` + `libvfsprobe.so.1` are committed and built
  with host musl-cross (`make -f Makefile.fixture`); CMake bakes them, it does not
  build them. `real-vfs` runs first in `demo_commands[]` (before the captive `bbsh`
  GATE-TEMP) so its markers land in a headless boot window.
