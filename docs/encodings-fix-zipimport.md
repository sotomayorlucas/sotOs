# ADR · Python `ModuleNotFoundError: encodings` · zipimport SEEK_END root cause

Status: accepted (paired with sibling unit L9-SEEK_END).
Scope: LUCAS Linux-ABI translator, `lucas_sys_lseek`.
Audience: future contributors hitting the next Python bootstrap blocker.

## TL;DR

Python 3.12 fails at `init_fs_encoding` because CPython's `zipimport`
needs `lseek(fd, -22, SEEK_END)` to locate the End-Of-Central-Directory
record of `python312.zip`, and our `lucas_sys_lseek` returns `-EINVAL`
for `SEEK_END` (whence == 2). The fix is a generic `SEEK_END` branch
that asks the VFS backend for the file's size via `op_fstat` and
computes the new cursor in the handler. No backend change required.

## 1 · The bug · zipimport's EOCD lookup

CPython's pure-Python zipimport reads zip archives without `unzip`; it
walks the central directory directly. To find that directory it must
first locate the End-Of-Central-Directory (EOCD) record, which is the
last 22+N bytes of the file (22 fixed fields plus an optional comment
up to 64 KiB).

`Lib/zipimport.py` around line 348 (CPython 3.12):

```python
# _read_directory(archive):
# ...
fp.seek(-END_CENTRAL_DIR_SIZE, 2)   # -22, SEEK_END
header_position = fp.tell()
buffer = fp.read(END_CENTRAL_DIR_SIZE)
if buffer[:4] != STRING_END_ARCHIVE:
    # scan further back for archives with a comment
    ...
```

Source: https://github.com/python/cpython/blob/3.12/Lib/zipimport.py

Without `SEEK_END`, there is no way for zipimport to find the EOCD
short of reading the whole archive linearly, which Python does not
implement. The `seek` call returning `-EINVAL` raises `OSError`, which
zipimport catches and re-raises as
`ZipImportError("can't read Zip file: ...")`. That bubbles up through
the import machinery as `ModuleNotFoundError: No module named
'encodings'`, and finally CPython's `init_fs_encoding` aborts with
`Fatal Python error: init_fs_encoding`.

Error propagation summary:

```
lseek(fd, -22, SEEK_END) → -EINVAL
  → Python OSError
  → ZipImportError("can't read Zip file: /install/lib/python312.zip")
  → ModuleNotFoundError: No module named 'encodings'
  → Fatal Python error: init_fs_encoding
```

## 2 · The fix · generic SEEK_END via op_fstat

Sibling unit L9-SEEK_END replaces the stub at
`src/lucas/handlers_fs.c:524`:

```c
/* before */
case 2:  return -(int64_t)22;                              /* SEEK_END · L2 defers */
```

with a real SEEK_END implementation that delegates the size lookup to
the VFS backend:

```c
/* after (L9-SEEK_END) */
case 2: {                                                  /* SEEK_END */
    if (!e->mount || !e->mount->ops || !e->mount->ops->fstat)
        return -(int64_t)22;
    struct lucas_stat_min st_min = {0};
    int64_t fr = e->mount->ops->fstat(e->mount->backend_state,
                                       e->handle, &st_min);
    if (fr < 0) return fr;
    new_cursor = (int64_t)st_min.size + (int64_t)offset;
    break;
}
```

Why this is safe across all VFS backends:

- Every backend already exposes `op_fstat` returning `st_size` (used by
  the existing `lucas_sys_fstat` / `lucas_sys_stat` paths, so it is
  exercised in production today).
- `STDIO`/`PIPE` fds short-circuit to `-ESPIPE` earlier in
  `lucas_sys_lseek` (lines 517-519), so they never reach the switch.
- Negative `new_cursor` (e.g. `offset = -file_size - 1`) is caught by
  the existing guard at `src/lucas/handlers_fs.c:527`.

Why we did not add `op_lseek` to the backend ops struct:

- Cursor tracking is handler-side (`lucas_fd_t::cursor`) and the
  backends are intentionally stateless on byte offset; the handler
  owns the cursor invariant.
- Adding `op_lseek` would require every backend (zipfs, sotfs,
  python_stdlib, hostproc, devfs, ...) to implement an identical
  one-liner returning `st_size`.
- The chosen design keeps the per-backend surface area small and
  reuses an op that already exists.

## 3 · Expected boot progression post-fix

Pre-fix:

```
[Py] path config printed
[Py] Fatal Python error: init_fs_encoding: failed to get the Python
     codec of the filesystem encoding
ModuleNotFoundError: No module named 'encodings'
```

Post-fix (expected sequence):

```
[Py] path config printed
[Py] zipimport: open(/install/lib/python312.zip)
[Py] zipimport: fstat → st_size
[Py] zipimport: lseek(-22, SEEK_END)         ← now succeeds
[Py] zipimport: read(22)                     ← EOCD
[Py] zipimport: lseek(cd_offset, SEEK_SET)
[Py] zipimport: read(cd_size)                ← central directory
[Py] zipimport: per-module lseek + read      ← encodings/__init__.py, aliases.py, utf_8.py, codecs.py
[Py] encodings loaded
[Py] import os
[Py] import site
[Py] __main__ evaluation
[Py] either prints something on stdout or hits the next stub
```

Syscall sequence Python issues to bootstrap encodings:

1. `openat(AT_FDCWD, "/install/lib/python312.zip", O_RDONLY)`
2. `fstat(fd, &st)` to size-check the archive
3. `lseek(fd, -22, SEEK_END)` — what L9 unlocks
4. `read(fd, buf, 22)` — read EOCD record
5. `lseek(fd, eocd.cd_offset, SEEK_SET)` — seek to central directory
6. `read(fd, buf, cd_size)` — read central directory
7. For each needed module: `lseek(fd, local_header_off, SEEK_SET)` +
   `read(fd, buf, compressed_size)` + in-process inflate.

## 4 · Next-blocker hypotheses

When the next bootstrap failure shows up, check these in order:

### 4.1 · mmap file-backed

Python may try to `mmap` the zip archive for faster random access.
Our `lucas_sys_mmap` supports `MAP_ANONYMOUS` cleanly; file-backed
mappings are partial (the U5 unit). If `mmap` returns `-ENOSYS` or
`-EINVAL`, zipimport falls back to plain `read`. Verify the fallback
path actually triggers and is not masked by a different errno.

### 4.2 · getdents64 on /install/lib/python3.12/

If Python walks `sys.path[1]` (the unzipped `Lib` directory), our
`python_stdlib` backend has `op_getdents = NULL`, which causes
`lucas_sys_getdents64` to return `-EBADF` (see
`src/lucas/handlers_fs.c:537`). Two options if this fires:

- (a) Implement `getdents` on a mount that serves
  `/install/lib/python3.12/`.
- (b) Accept the warning if Python only uses it for `.pth` discovery,
  which is non-fatal.

### 4.3 · write to stdout for unbuffered output

`stdio` uses `lucas_sys_write` which is wired and produces output
visible in the QEMU log. Should work; only flag if no output appears
after `init_fs_encoding` succeeds.

### 4.4 · sigaction / signal mask

Python sets up `SIGINT`, `SIGPIPE`, etc. during interpreter init.
Check if our stubs return `0` (acceptable — Python treats it as
success) or `-ENOSYS` (Python may abort during `_PySignal_Init`).

## 5 · Fallback strategies

These are documented for posterity in case L9-SEEK_END proves
insufficient. Not planned for implementation now.

### (B) Extract encodings as plain .py files

- Change `scripts/build-python-stdlib-zip.sh` to ALSO extract
  `encodings/__init__.py`, `encodings/aliases.py`,
  `encodings/utf_8.py`, and `codecs.py` to a known path on the
  sotfs image.
- Add a second VFS mount serving these from disk like
  `/install/lib/python3.12/`.
- Python's `FileFinder` will discover them before falling through to
  the zip importer, so the EOCD lookup is no longer on the critical
  path for bootstrap.
- Trade-offs: a few hundred KB of extra disk space, more code in the
  build script, but bypasses zipimport entirely for the bootstrap
  modules.

### (C) Freeze encodings into the Python binary

- Rebuild CPython with `encodings/*.py` baked into the binary via
  `Tools/freeze/freeze.py` or PyOxidizer.
- Trade-offs: requires modifying the `python-build-standalone`
  Dockerfile or vendoring CPython source; biggest engineering
  investment, but fastest at runtime and removes the bootstrap
  dependency on the filesystem altogether.

## 6 · References

- CPython zipimport source ·
  https://github.com/python/cpython/blob/3.12/Lib/zipimport.py
  (cite: `Lib/zipimport.py:348`, the `fp.seek(-END_CENTRAL_DIR_SIZE,
  2)` call).
- sotOs VFS backend (python stdlib mount) ·
  `src/lucas/backends_python_stdlib.c`.
- sotOs lseek handler · `src/lucas/handlers_fs.c:510-530`.
- Sibling PRs:
  - L9-SEEK_END · adds the real SEEK_END branch (link when known).
  - VFS-FS-TRACE · adds per-syscall trace points for FS ops (link when
    known).
  - ENCODINGS-2 · PR #73 · hardens `sotfs.img` header generation so the
    zip archive is byte-correct on disk in the first place.
