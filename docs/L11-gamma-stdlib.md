# L11-γ · Python stdlib via grown sotfs.img

## Context · post v0.9 victory

The v0.9-musl-static-cert tag landed CPython 3.12 as a static musl binary on
LUCAS · `Py_InitializeFromConfig` enters cleanly, the path-config bring-up
runs all the way through `_PyConfig_InitPathConfig`, and roughly fifty
syscalls from the CPython trace reach real handlers.  The interpreter then
**fatals** with:

```
Fatal Python error: init_fs_encoding: failed to get the Python codec of the
filesystem encoding
Python runtime state: core initialized
ModuleNotFoundError: No module named 'encodings'
```

CPython's path config dumps `/install/lib/python3.12` as the resolved stdlib
prefix, but there is nothing at that VFS path.  L11-β shipped the
interpreter binary alone · no `encodings/`, no `os.py`, no `codecs.py`.  The
Python core literally cannot construct strings from bytes until the
`encodings` package imports, so the very first
`PyUnicode_DecodeFSDefault` after path-config dies.

L11-γ exists to put a stdlib behind `/install/lib/python3.12` so this final
gate opens.

## Solution · grow sotfs.img + pack stdlib as zip

Rather than provision a second backing device or balloon `orch.elf` with a
CPIO of ~10 MB of `.py` files, we **grow the existing sotfs.img from 4 MiB
to 32 MiB** and partition it by offset:

```
[0 .. 4 KiB)        · struct sotfs_stdlib_header  (magic / version / zip_size)
[4 KiB .. 28 MiB)   · python312.zip               (~10-12 MB · ~16 MB headroom)
[28 MiB .. 32 MiB)  · sotFS WAL                   (unchanged behaviour · shifted offset)
```

The stdlib is packed as a **single ZIP file** · `python312.zip`.  Python's
built-in `zipimport` handler treats a zip file on `sys.path` as a package
root and transparently imports modules out of it · no `.py` files on the
real VFS, just one blob.  `encodings/__init__.py`, `os.py`, `codecs.py`,
`io.py`, every module the interpreter pulls during init lives inside the
zip and zipimport hands them to the loader byte-for-byte.

The new VFS backend (`src/lucas/backends_python_stdlib.c`) parses the
header at mount time, registers a single read-only file named
`python312.zip` at the mount point, and serves reads directly out of the
sotfs.img storage region · no allocation, no caching beyond what virtio-blk
already provides.

## Implementation

L11-γ ships in six commits:

- **Scaffold** (`0bbbc42`) · `include/sotfs/layout.h` constants
  (`SOTFS_IMG_TOTAL_BYTES`, `SOTFS_STDLIB_ZIP_OFFSET`, `SOTFS_WAL_OFFSET`),
  `VBLK_CAPACITY` bump from 4 MiB to 32 MiB, WAL cursor relocation, smoke
  timeout bump (QEMU now boots ~50 s longer because Python init is
  expensive).
- **U1** · `scripts/build-python-stdlib-zip.sh` · downloads
  `python-build-standalone` release `20260510`, extracts
  `install/lib/python3.12`, repacks as a single `python312.zip`, prepends
  the `sotfs_stdlib_header`, writes the result into the head of sotfs.img.
- **U2** · `src/lucas/backends_python_stdlib.c` · the new VFS backend.
  Reads the header, exposes `python312.zip` at slot 6 of the LUCAS mount
  table, services reads via the existing virtio-blk path.
- **U3** · mount wiring · `src/lucas/vfs.c` mounts the new backend at
  `/install/lib` during LUCAS bootstrap.  CPython's path config finds
  `python312.zip` on `sys.path` and zipimport takes over.
- **U4** · `sotShell python "..."` operator command · convenience wrapper
  that spawns Python with `-c <code>` and routes stdout/stderr back to the
  operator console.  Validates the stdlib actually loads under operator
  control without a full ELF round-trip.
- **U5** · this memo + ADR-010 + CHANGELOG (docs-only).

## Boot output expected (post-L11-γ)

The path-config dump that v0.9 ended on is replaced by a clean Python
startup banner.  The smoke fixture script issues:

```
sotShell> python "print('hello from python on sotOs · L11-γ stdlib loaded')"
```

and the expected serial output is:

```
hello from python on sotOs · L11-γ stdlib loaded
```

No fatal, no stack trace, no path-config debug dump.  The exact phrasing
is the signature the smoke check matches on.

## Verification

- `just run` · boot to operator console, type the `python "..."` command
  above, observe the banner.
- `just smoke` · **46/46** signature checks still pass.  L11-γ is purely
  additive · no existing check changes meaning; the new Python banner check
  is gated on the L11-γ flag and counts as a separate check in a later
  batch.
- `just build` · sanity build · the stdlib zip recipe runs once, caches the
  python-build-standalone tarball under `build/cache/`.

## Limitations

- **28 MiB stdlib ceiling.** `python312.zip` currently measures ~11 MB so
  we have ~17 MB of headroom.  If the stdlib outgrows the region, the next
  step is either (a) growing sotfs.img again (cheap · one constant), or
  (b) per-module compression and on-the-fly inflation in the VFS backend
  (more invasive · pushed to L11-δ if needed).
- **No native extensions (`.so`).** L11-γ ships only the pure-Python
  modules.  `_socket`, `_ssl`, `_hashlib`, `_ctypes` are statically linked
  into the interpreter binary already (per the python-build-standalone
  static config).  Modules that exist *only* as shared objects in upstream
  CPython are out of reach until MS-M3-full lands (ld-musl runtime · ADR-009).
- **No pip yet.** `pip` itself ships in the stdlib zip (vendored), but it
  needs network reachability + a writable site-packages.  The first is
  blocked on sotNet-δ outbound TLS; the second wants a VFS overlay
  backend.  Both are scoped to L11-δ.
- **No `__pycache__`.** zipimport will not write `.pyc` files back into a
  read-only zip.  Cold-start cost is paid every boot · empirically ~50 s on
  the smoke QEMU, which is why `edf06c9` bumped the smoke timeout
  40 s → 90 s.
