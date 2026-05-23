# ADR-010 · Python stdlib via grown sotfs.img + zipimport

## Date
2026-05-23

## Status
Accepted · 2026-05-23 · landed across L11-γ scaffold (`0bbbc42`) + U1..U5

## Context

L11-β-2 (commit `631d5a2`) landed the first real CPython 3.12 core-init
victory on sotOs: a statically-linked musl Python binary loads, runs the
ELF entrypoint via the LUCAS runtime, dispatches the ~50 syscalls
`Py_InitializeFromConfig` needs (futex, mmap, openat, readlinkat, the
clone-without-actually-cloning fixture, etc.), and reaches the path-config
phase intact.  At that point it dies on:

```
Fatal Python error: init_fs_encoding · failed to get the Python codec of
the filesystem encoding
ModuleNotFoundError: No module named 'encodings'
```

CPython's `sys.path` resolved correctly to `/install/lib/python3.12` (per
its embedded path-config table compiled in from python-build-standalone),
but **nothing is mounted there**.  L11-β shipped only the interpreter, not
the stdlib that the interpreter needs to construct its first `str` object
from `bytes`.

The next batch had to make `/install/lib/python3.12` resolvable to real
stdlib modules · specifically `encodings/__init__.py`, `os.py`,
`codecs.py`, `io.py`, plus the long tail of imports the rest of Python
core-init touches.  Several architectural options surfaced during scoping.

## Decision

We **grow sotfs.img from 4 MiB to 32 MiB**, partition it by static offset,
and pack the stdlib as a single ZIP that Python's built-in `zipimport`
loads.  Concretely:

1. **Layout.**  `include/sotfs/layout.h` declares:
   - `SOTFS_IMG_TOTAL_BYTES = 32 MiB`
   - `[0 .. 4 KiB)` · `struct sotfs_stdlib_header` (magic `'STLB'`,
     version `1`, `zip_size`, 16-byte reserved tail)
   - `[4 KiB .. 28 MiB)` · `python312.zip` body
   - `[28 MiB .. 32 MiB)` · sotFS WAL (existing region, just shifted)

2. **Builder.**  `scripts/build-python-stdlib-zip.sh` downloads the
   `python-build-standalone` release `20260510` tarball
   (cached under `build/cache/` after first run), extracts
   `install/lib/python3.12`, repacks it as a single deflate-compressed
   zip (`python312.zip`), and writes header + zip into the head of
   sotfs.img at build time.

3. **VFS backend.**  `src/lucas/backends_python_stdlib.c` mounts at
   `/install/lib` (LUCAS VFS slot 6).  It parses the header at mount
   time, exposes a single read-only regular file named `python312.zip`,
   and services reads directly out of the sotfs.img storage region via
   the existing virtio-blk path.  CPython's `sys.path` picks the zip up
   because the python-build-standalone build embeds
   `/install/lib/python3.12.zip` (zip semantics: a single zip file ON
   sys.path acts as a package root) as the second `sys.path` entry.

4. **WAL relocation.**  `src/sotfs/wal.c` starts its append cursor at
   `SOTFS_WAL_OFFSET = 28 MiB` so the WAL region cannot collide with the
   stdlib region.  WAL behaviour is otherwise unchanged · all existing
   sotFS-γ persistence tests are untouched.

5. **`VBLK_CAPACITY` bump.**  The virtio-blk QEMU device exposes
   32 MiB · `settings.cmake` and the QEMU `-drive` size both update in
   the scaffold commit (`0bbbc42`).

## Consequences

**Pros:**

- **sotfs.img is now multi-purpose**, but multi-purpose with a clean
  by-offset separation · no on-disk filesystem metadata negotiates the
  boundary.  Either region can be reasoned about in isolation; either
  region's code reaches the other only through a constant offset.
- **Python core has access to its stdlib** · the encodings ModuleNotFound
  fatal disappears, `Py_InitializeFromConfig` completes, and real Python
  scripts (anything pure-Python) can run.
- **Build pipeline downloads python-build-standalone tarball on first
  build** (~80 MB), then caches it under `build/cache/`.  Subsequent
  builds are no-op on the stdlib unless the version constant changes.
- **`VBLK_CAPACITY` bumped to 32 MiB** · QEMU memory footprint
  unchanged (RAM stayed at 2 GiB after the L11-β bump from 1 GiB).  Disk
  is virtual · no actual host disk pressure.
- **WAL persistence preserved.**  WAL still flushes through the same
  storage backend, just at offset 28 MiB instead of offset 0.
  Recovery on next boot reads from the new offset.

**Cons:**

- **28 MiB stdlib ceiling.**  Currently ~17 MB of headroom (`python312.zip`
  measures ~11 MB), but a future bundled-library expansion (numpy, pip's
  vendored wheels, larger stdlib in 3.13) could squeeze.  Mitigated by
  the layout being a single constant to bump.
- **No native extensions.**  `.so` modules are not in the zip.  Modules
  CPython statically linked at python-build-standalone build time
  (`_socket`, `_ssl`, `_hashlib`, `_ctypes`, `_decimal`, `zlib`) work;
  pure shared-object modules don't.  This is downstream of MS-M3-full
  (ADR-009) · ld-musl runtime in LUCAS.
- **No pip-on-target yet.**  pip ships in the zip but cannot write to a
  read-only zip.  L11-δ plan: VFS overlay backend that copies pip's
  install target into a writable region.
- **Cold-start cost.**  zipimport pays decompression + central-directory
  scan per import.  Empirically ~50 s of QEMU boot wall time during
  Python init · motivated bumping the smoke QEMU timeout 40 s → 90 s in
  commit `edf06c9`.

## Alternatives considered

### A · Second virtio-blk device dedicated to stdlib

Add a second `-drive` to QEMU, expose a second virtio-blk PCI device,
discover it in orch, mount it under `/install/lib`.  Each device backs a
single concern.

Rejected · multi-device discovery requires meaningful new infrastructure:
PCI scan loop has to iterate (currently single-device fast path), kernel
cmdline gains a device-ordering convention, the bootstrap dance in
`src/root/main.c` ferries two IOPort caps and two virtio config regions
instead of one.  All for a feature whose only benefit over the chosen
path is "cleaner mental model".  By-offset partitioning of a single image
costs ~20 lines in `include/sotfs/layout.h` and a `SOTFS_WAL_OFFSET`
arithmetic change in `wal.c`.  The infrastructure cost was the deciding
factor.

### B · CPIO bundled into orch.elf

Pack the stdlib into orch's existing CPIO (where the LUCAS binary, the
Python interpreter, the sentinel binary, etc. already live) and mount it
read-only from RAM via the existing CPIO backend.

Rejected · the stdlib is ~11 MB compressed.  orch.elf is currently
~14 MB and the per-process load budget (root spawns orch via
`sel4utils_spawn_process_v` against a 256 KiB static allocman pool ·
ADR-007) is already tight.  Adding 11 MB to orch.elf bloats the BSS+CPIO
section, pushes the load image past the size where the static-allocman
pool can satisfy the PT mapping retypes in one pass, and would force us
to revisit the dynamic-pool dead-end from A1-Robust.  Disk-backed via
virtio is the correct cost class for stdlib-sized data.

### C · Sibling "stdlib server" process

Spawn a Path-D sibling (ADR-007) whose entire job is to serve stdlib file
opens via IPC.  Each `open(/install/lib/python3.12/encodings/__init__.py)`
from LUCAS becomes a `seL4_Call` into the stdlib server, which returns
the bytes.

Rejected for L11-γ · cleaner architecturally (separation of concerns,
no on-disk-layout coupling between WAL and stdlib), but adds non-trivial
overhead per file open + a sibling process to maintain.  CPython issues
~hundreds of opens during init.  The IPC roundtrip cost stacks; the
chosen path serves the same bytes via a constant-offset disk read
inline.  Revisit in L11-δ or later if multi-tenant Python (e.g. multiple
sotBoxes each with their own stdlib view) becomes a concern.

### D · Static C string embed (minimal encodings only)

Carve out just `encodings/__init__.py`, `encodings/aliases.py`,
`encodings/utf_8.py`, `codecs.py`, `os.py`, and a handful of others, embed
them as C string literals in a built-in module, register them via
`PyImport_AppendInittab` before `Py_InitializeFromConfig`.

Rejected · doesn't scale.  The user goal for L11-γ → L11-δ is "real
Python · sockets, files, scripts, eventually pip".  A whitelisted
hand-curated subset answers the immediate `encodings` fatal but every
new use case forces another curation pass + a recompile.  The zip
approach scales to *any* pure-Python stdlib module for free.

## References

- ADR-007 · `2026-05-22-adr-007-path-d-sibling-spawn.md` · sibling
  pattern (referenced in Alternative C and as the rejected
  stdlib-server topology).
- ADR-008 · `2026-05-23-adr-008-nbsend-over-call.md` · async IPC pattern
  (would have been the right primitive if Alternative C had been
  chosen).
- ADR-009 · `2026-05-23-adr-009-musl-compat-roadmap.md` · MS-M3-full is
  the prerequisite for shared-object stdlib modules (the "Limitations ·
  no native extensions" item).
- Tag `v0.9-musl-static-cert` · CPython core-init victory · the floor
  this ADR builds on.
- python-build-standalone release `20260510` · upstream source of the
  prebuilt CPython 3.12 + stdlib that the U1 builder script
  consumes.
- `include/sotfs/layout.h` · on-disk layout constants · scaffold commit
  `0bbbc42`.
- `src/lucas/backends_python_stdlib.c` · VFS backend (U2).
- `scripts/build-python-stdlib-zip.sh` · the packer (U1).
- CPython documentation · `Lib/zipimport.py` · zip-as-sys.path-entry
  semantics.
