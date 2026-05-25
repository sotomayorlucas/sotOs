# LUCAS stub audit · post-L9

**Date:** 2026-05-24
**Branch baseline:** `main @ a292249` (after PR #74 L9-SEEK_END, #75 VFS-FS-TRACE,
#76 ENCODINGS-MEMO merged).
**Goal:** enumerate every stubbed handler in `src/lucas/handlers_*.c` so the
next /batch of fixes is data-driven, ordered by likelihood of being the next
Python 3.12 boot blocker.

## Methodology

1. `grep -nE "return -\(int64_t\)(9|14|22|29|38|95)\b|return 0;|ENOSYS|TODO|stub|defer|placeholder|fake|FIXME"` over every `src/lucas/handlers_*.c` (149 + 207 lines of hits). Results in `/tmp/stub-grep*.txt` during prep.
2. Read each match in context to distinguish "real handler with a normal errno return for bad args" from "stub/fake" returns.
3. Cross-referenced unimplemented syscall numbers against the post-SET_FS musl analysis in `docs/py-scout-missing-syscalls.md` (5f36251 · 2026-05-24) which already lists the 45 missing syscalls Python's static binary contains.
4. For each stub: confirmed presence/absence of a `case LX_SYS_*` arm in `src/lucas/dispatch.c` (the default arm routes to `sys_enosys` and logs `[lucas] ENOSYS sysno=<rax> …`).
5. Backend ops tables (`vfs_ops_t`) inspected for `getdents/readlink/write/etc = NULL` rows that turn into `-EBADF` at the handler layer.

Authoritative syscall numbers cross-checked against musl `arch/x86_64/bits/syscall.h.in` (consulted in the PY-scout memo).

## Scope clarification

There are two distinct stub categories:

- **Handler-level stubs** · the syscall has a dedicated `lucas_sys_*` handler that hard-codes a return value (`return 0`, fake fd, fake counter) or returns `-ENOSYS` directly. Examples: `epoll_wait` (real now via iomux), `eventfd2` (real fd allocation but no read/write hookup), `madvise` (no-op), `nanosleep` (no real sleep).
- **Dispatch-level gaps** · the syscall is not in the `dispatch.c` switch at all and falls through to `sys_enosys`. Examples: `mremap`, `umask`, `clock_getres`, `setrlimit`, `getrusage`, `rename`, `unlink`, `mkdir`, `chmod`, …

Both bite Python; the dispatch-level gaps are usually the cheaper fixes (no state, just a `return 0` or zero-filled struct).

## Priority 0 · likely Python early-boot blockers

These are the syscalls Python 3.12 emits within the first ~10k instructions after `arch_prctl(ARCH_SET_FS)` returns. They are extracted from the PY-scout memo (`docs/py-scout-missing-syscalls.md`) and re-validated against the current `dispatch.c` (none of them have been added since that memo, modulo the L9-SEEK_END / L8-set_tid_address work which targets *different* syscalls).

| Syscall | Number | Handler · file:line | Current return | Python use case | Difficulty | Notes |
|---------|--------|---------------------|----------------|-----------------|------------|-------|
| mremap | 25 | (no dispatch case) | `-ENOSYS` via `sys_enosys` | musl `realloc` of large blocks · cpython `pymalloc` arena grow past initial 256 KiB mmap reservation | M (≈40 LOC: reuse `lucas_sys_mmap` + `lucas_sys_munmap` for move=1; same as PY-scout sketch) | Almost certainly first miss after init_fs_encoding succeeds |
| clock_getres | 229 | (no dispatch case) | `-ENOSYS` | `import time` at module init calls clock_getres(CLOCK_MONOTONIC, CLOCK_PROCESS_CPUTIME_ID) before site.py loads | S (≈10 LOC: copy {tv_sec=0, tv_nsec=1} to client, return 0) | Trivial stub unblocks `import time` |
| getrusage | 98 | (no dispatch case) | `-ENOSYS` | `_PyImport_BootstrapImp` and `resource` module probe RUSAGE_SELF | S (≈10 LOC: zero-fill 144-byte struct rusage) | Python doesn't actually read the values on success path |
| umask | 95 | (no dispatch case) | `-ENOSYS` | cpython `posixmodule.c` reads-modify-writes `umask(022)` then `umask(orig)` at init to cache the current umask | S (≈5 LOC: static u_int saved = 022; r = saved; saved = arg0; return r) | sotOs has no on-disk perms, so the value is purely cosmetic |
| setrlimit | 160 | (no dispatch case) | `-ENOSYS` | `Py_Main` calls setrlimit(RLIMIT_STACK, …) on some pyconfig.h builds | S (≈5 LOC: log + return 0) | Mirror of existing prlimit64 (302) handler |
| clone CLONE_THREAD | 56 (flags) | handlers_proc.c:376-424 | calls lucas_thread_clone (threading.c) | Python `_thread` / `threading.Thread` · GIL + worker pools | M (already a real implementation, may have edge cases · see threading.c L7 contamination notes) | Already implemented; flagged as P0 only because Python's threading hits it eventually and bugs there have been a recurring source of slot contamination (L7 vacant-WAKE storm) |
| futex UNKNOWN op | 202 | handlers_python.c:225-228 | `-ENOSYS` for any op outside WAIT/WAIT_BITSET/WAKE/WAKE_BITSET/REQUEUE/CMP_REQUEUE/WAKE_OP | If Python's pthread upgrade-path or condvar trampoline uses FUTEX_LOCK_PI / FUTEX_UNLOCK_PI / FUTEX_TRYLOCK_PI, this trips | M (each op needs its own state machine; PI variants are non-trivial) | Watch the `[futex] UNKNOWN op=` log line · current code only routes 0/1/3/4/5/9/10 |

## Priority 1 · likely Python steady-state blockers

Syscalls Python definitely emits but only past hello-world / on first OS-module use.

| Syscall | Number | Handler · file:line | Current return | Python use case | Difficulty | Notes |
|---------|--------|---------------------|----------------|-----------------|------------|-------|
| getgroups | 115 (real) / 185 (LUCAS wrong) | handlers_python.c:457-464 | dispatch case `LX_SYS_getgroups = 185` is **dead code**; real Python emits rax=115 which hits `sys_enosys` | `os.getgroups()` in posix module init | S (1-line fix: change `#define LX_SYS_getgroups 185` → `115` in `include/lucas/syscalls.h:135`; verify no collision) | **Already documented as a bug** in PY-scout memo. Independent of any handler work |
| rename | 82 | (no dispatch case) | `-ENOSYS` | `os.rename` linked unconditionally by cpython | M (route to sotfs op_rename if it exists; otherwise -EROFS) | sotfs backend has no rename op today (would need vfs_ops_t extension) |
| unlink | 87 | (no dispatch case) | `-ENOSYS` | `os.unlink`, tempfile cleanup, shutil.rmtree | M (sotfs op_unlink missing) | tempfile is one of the first stdlib imports |
| mkdir | 83 | (no dispatch case) | `-ENOSYS` | `os.mkdir`, tempfile.mkdtemp | M (sotfs op_mkdir missing) | |
| rmdir | 84 | (no dispatch case) | `-ENOSYS` | `os.rmdir`, tempfile cleanup | M | |
| chmod | 90 | (no dispatch case) | `-ENOSYS` | `os.chmod`, shutil | S (no-op return 0 since sotFS doesn't track perms; same shape as fchmod handler) | fchmod (91) already exists as a no-op-accept in handlers_fs.c |
| fadvise64 | 221 | (no dispatch case) | `-ENOSYS` | cpython io · `_io._IOBase` may probe seq-access hints | S (no-op return 0) | |
| truncate | 76 | (no dispatch case) | `-ENOSYS` | `os.truncate` (path variant) · ftruncate is fd-variant, already stubbed | M (resolve path via vfs then route to backend; or no-op return 0) | ftruncate (77) is already a silent-success stub at handlers_python.c:413-432 |
| link | 86, symlink 88, chown 92, lchown 94 | (no dispatch case) | `-ENOSYS` | os.{link,symlink,chown,lchown} · linked unconditionally | M (sotfs ops missing; safe to no-op or -EROFS) | None should fire in a hello-world; bundled here for grouping |
| eventfd2 read/write | 290 (create) | handlers_python.c:329-369 | `eventfd2` allocates fd 101 with counter_slot but `read(fd)` / `write(fd)` against it has no special path; it falls into `LUCAS_FD_VFS` with NULL mount → -EBADF (handlers_fs.c:177 / handlers_fs.c:214) | asyncio self-pipe wakeup; only used if Python touches asyncio | M (needs read/write op dispatch in handlers_fs.c when `mount==NULL && counter_slot is valid`) | Comment at handlers_python.c:326-328 explicitly says hookup is deferred |
| getdents64 on python_stdlib backend | 217 | handlers_fs.c:558-579 + backends_python_stdlib.c:192 | `e->mount->ops->getdents == NULL` → `-EBADF` | `os.listdir("/install/lib/python3.12")` to discover modules; importlib falls back to per-file probing today | M (add a real `op_getdents` to `backends_python_stdlib.c` that walks the carved file list) | python_stdlib mounts at `/install/lib`; sotfs/static/proc backends already have op_getdents · contrast at backends_python_stdlib.c:192, backends_shm.c:394, backends_pty.c:360 (all NULL) |
| sigaction storage layout | 13 (rt_sigaction) | handlers_proc.c:264-276 → signals.c:83-116 | Real implementation: stores handler/flags/restorer/mask in st->signal_handlers[] | Python sets SIGINT/SIGTERM/SIGPIPE handlers at init | (already implemented) | Listed for completeness · no action needed unless we see [signals] EINVAL log lines |
| nanosleep | 35 | handlers_proc.c:577-583 | `return 0` immediately, no actual sleep | time.sleep · Python doesn't call it during init but tests/benchmarks rely on accuracy | M (would need a real timer · LUCAS has no kernel timer integration yet) | Low priority for hello-world; high priority for any real workload |
| clock_gettime | 228 | handlers_proc.c:727-737 | tick_fake_clock advances by 1 ms per syscall · returns synthetic ts | time.time, time.monotonic | (already a fake-clock implementation) | Adequate for boot; monotonicity is preserved but absolute time is meaningless |
| gettimeofday | 96 | handlers_proc.c:713-725 | same fake clock | time.gmtime, datetime.now | (already implementation) | |

## Priority 2 · low impact / not yet seen

Syscalls listed in PY-scout but unreachable from `python3 -c "print(2+2)"` (they belong to modules the hello-world never imports). Group-listed; each can be a one-line `return 0` if it shows up.

| Syscall | Number | Source module |
|---------|--------|---------------|
| flock | 73 | fcntl module · likely unreachable unless app uses file locks |
| setreuid | 113, setgroups 116, getresuid 118, getresgid 120 | os auth helpers |
| getpriority/setpriority | 140/141 | os.{get,set}priority |
| sched_setscheduler 144, sched_get_priority_{max,min} 146/147, sched_rr_get_interval 148, sched_setaffinity 203 | os.sched_* family |
| mlock 149, munlock 150 | resource module |
| chroot 161, sync 162, sethostname 170 | os.{chroot,sync}, socket.sethostname |
| clock_settime 227 | time.clock_settime · rare |
| shmget 29, shmat 30, shmctl 31, shmdt 67 | SysV shm · multiprocessing |
| pause 34, getitimer 36, alarm 37, setitimer 38 | signal timer helpers |
| vfork 58 | subprocess module (uses vfork-only fast path on Linux) |

## Special focus · post-L9 follow-up candidates

### lseek SEEK_DATA / SEEK_HOLE

`lucas_sys_lseek` (handlers_fs.c:528-556) now supports `SEEK_SET (0)`, `SEEK_CUR (1)`, and `SEEK_END (2)` post PR #74. `SEEK_DATA (3)` and `SEEK_HOLE (4)` hit `default: return -22 (-EINVAL)`. Python 3.12 stdlib does **not** call these · they are zfs/btrfs sparse-file primitives only used by `posix_fallocate` heuristics or by archival tools. Document but no action required for Python boot.

### mmap file-backed (U5 partial · MS-M5 partial)

handlers_mem.c:97-219 implements `lucas_mmap_file_backed` for the `MAP_PRIVATE` + VFS-fd case. Current scope cap is **1 MiB per mapping** (handlers_mem.c:101-106 returns `-ENOMEM` for larger). All other cases short-circuit:

- `MAP_PRIVATE` with non-VFS fd (handlers_mem.c:108-115): `-ENOSYS`.
- `MAP_SHARED` (any path, handlers_mem.c:117-121): `-ENOSYS` because write-back is unimplemented.
- `MAP_PRIVATE` len > 1 MiB: `-ENOMEM` (cap is arbitrary, can be raised).

**Python 3.12 impact:** the musl dynamic linker uses `MAP_PRIVATE` for `.text` and `.data` segments of dlopen'd `.so` files, and the cpython `zipimport` codepath uses `mmap(MAP_SHARED, fd=zipfd)` to memory-map the bytecode pyc cache. The 1 MiB cap could bite if any single `.so` text segment exceeds it (libcpython itself is statically linked so .so loading does not happen for hello-world, but any C-extension import would). `MAP_SHARED` on the pyc-cache will hit `-ENOSYS` once Python tries it · documented in `docs/encodings-fix-zipimport.md`.

Fix shape:
- Raise/remove the 1 MiB cap (handlers_mem.c:101): change `LUCAS_MMAP_FILE_MAX` to e.g. 16 MiB or use `vspace_t` quota.
- Implement `MAP_SHARED` write-back: track the mapping in `st->mmaps[]`, on `munmap` walk frames and write back via `e->mount->ops->write` (sotfs supports write today).

### getdents64 on python_stdlib backend

`lucas_sys_getdents64` (handlers_fs.c:558-579) requires `e->mount->ops->getdents != NULL`. The `python_stdlib` backend at `backends_python_stdlib.c:185-194` explicitly sets `.getdents = NULL`:

```c
static const vfs_ops_t python_stdlib_ops = {
    .open     = op_open,
    .close    = op_close,
    .read     = op_read,
    .write    = NULL,    /* read-only */
    .stat     = op_stat,
    .fstat    = op_fstat,
    .getdents = NULL,    // ← Python's os.listdir on /install/lib returns -EBADF
    .readlink = NULL,
};
```

**Python 3.12 impact:** `importlib._bootstrap_external` uses `os.scandir(path)` (which under the hood calls `getdents64`) to enumerate directories in `sys.path`. The fallback path probes each module name with `open(path/<name>.py)` one-by-one but it is slow and may explain some import-init perf issues. More critically, the stdlib also uses `os.listdir` in a few site.py paths that walk `sys.path[0]/site-packages/*.pth`. Returning `-EBADF` from getdents64 makes those walks silently empty, which may degrade rather than abort.

Fix shape: backends_python_stdlib.c keeps an in-memory table of carved files (the sotfs-img approach in ADR-010 keeps the file list known statically). Add an `op_getdents` that walks that list, formats `linux_dirent64` records, advances the cursor. Pattern to copy: `backends_static.c:469-518` and `backends_sotfs.c:529-590`. Both are 50-80 LOC.

### sigaction / rt_sigaction stubs

handlers_proc.c:264-276 forwards to `lucas_signals_rt_sigaction` (signals.c:83-116). Real implementation: stores handler/flags/restorer/mask per signal, copies old-act out on demand, validates sig range (1..64) and rejects SIGKILL/SIGSTOP. **Not a stub** · adequate for Python.

Same story for `rt_sigprocmask` (signals.c:120-146) and `sigaltstack` (signals.c:161-190). All three handle the storage layout fully.

The only stub element: actual **delivery** of signals (the trampoline that pushes a frame on the alt stack and jumps to the user handler) is implemented in signals.c via `lucas_signals_rt_sigreturn` (signals.c:417-…) and the `LUCAS_EXEC_REPLY_RAW` sentinel. Async signal delivery (sending SIGINT from another sotBox via `kill()`) is handled in handlers_proc.c:747-786 — terminate-on-SIGINT/TERM/KILL, no-op on SIGPIPE/SIGCHLD. So a Python `signal.signal(SIGINT, handler)` will install the handler but the handler will only fire on synchronous kill from another sotBox, not on Ctrl-C from the serial console (there is no console-input → signal path yet).

### futex stub

handlers_python.c:44-230 implements per-op dispatch:
- `FUTEX_WAIT / FUTEX_WAIT_BITSET` (op 0, 9): real implementation. Reads userspace value, returns `-EAGAIN` if changed, otherwise SaveCaller-parks the sotBox with `LUCAS_WAIT4_DEFERRED`.
- `FUTEX_WAKE / FUTEX_WAKE_BITSET` (op 1, 10): real implementation. Walks waiter queue, wakes up to `val` matchers. Has L6/L7 circuit-breaker for musl-vacant WAKE storm (8192-attempt suspension).
- `FUTEX_REQUEUE / FUTEX_CMP_REQUEUE` (op 3, 4): logs and returns 0 (no actual move). **Stub** · Python's `threading.Condition.notify_all` uses REQUEUE to avoid thundering-herd, so this matters once Python imports `threading`.
- `FUTEX_WAKE_OP` (op 5): returns 0. **Stub** · used by glibc internally for some atomic primitives, probably not by musl.
- All other ops (LOCK_PI=6, UNLOCK_PI=7, TRYLOCK_PI=8, WAIT_REQUEUE_PI=11, CMP_REQUEUE_PI=12): `-ENOSYS`. **Stub** · PI variants are used by glibc's `PTHREAD_PRIO_INHERIT` mutexes but musl doesn't emit these.

Fix priorities:
- `FUTEX_REQUEUE` for `threading.Condition`: M (needs the waiter queue to support moving entries between addresses).
- `FUTEX_WAKE_OP`: L (rarely used, can stay 0 until proven needed).

### getrandom stub

handlers_proc.c:603-616 is a **real** implementation backed by `sotos_arc4random_buf` (ChaCha20). Returns up to 4096 bytes per call. Not a stub. Python's `os.urandom`, `secrets`, and hashlib salting all work correctly.

### prctl PR_SET_NAME

LUCAS does not dispatch `prctl` (syscall 157) at all · it falls through to `sys_enosys`. Python uses `prctl(PR_SET_NAME, "MainThread")` to set the thread name for `/proc/self/task/<tid>/comm`. cpython does not abort on -ENOSYS · it just doesn't update the name. **No blocker for boot.**

Fix shape: 5-LOC `lucas_sys_prctl` returning 0 for PR_SET_NAME / PR_GET_NAME (codes 15, 16) and `-EINVAL` for everything else.

### fcntl coverage

handlers_fs.c:702-771 covers F_GETFD/F_SETFD/F_GETFL/F_SETFL/F_DUPFD/F_DUPFD_CLOEXEC/F_GETLK/F_SETLK/F_SETLKW/F_GETOWN/F_SETOWN. Unknown cmds return 0 (permissive · handlers_fs.c:770). Good coverage; Python's `os.set_blocking` (which uses F_GETFL/F_SETFL) works. The advisory-lock paths (F_GETLK/F_SETLK/F_SETLKW) are real-stub: log + return 0 (lock granted) · adequate for hello-world but tempfile.NamedTemporaryFile in some configurations uses F_SETLK to coordinate cleanup between concurrent test runners.

## Recommended next /batch fixes (top 5)

Order = decreasing likelihood of being the next Python boot blocker, with low-cost wins prioritised.

1. **Unit A · `MISSING-1` · stub `mremap` (sysno 25)** · ≈40 LOC in a new `handlers_python.c` block. Pattern: validate `MREMAP_MAYMOVE` flag, allocate via `lucas_sys_mmap(new_size)`, copy from old vaddr via `lucas_copy_from_client + lucas_copy_to_client`, free old via `lucas_sys_munmap`. Add `LX_SYS_mremap=25` to syscalls.h + dispatch case. Cited as **P0 first-hit** in PY-scout.

2. **Unit B · `MISSING-2` · stub `clock_getres` (sysno 229)** · ≈10 LOC. Return `{tv_sec=0, tv_nsec=1}` for any clockid; copy via `lucas_copy_to_client`. Same handler file as Unit A. Unlocks `import time`.

3. **Unit C · `BUG-1` · fix `LX_SYS_getgroups` number** · 1-LOC change in `include/lucas/syscalls.h:135` (185 → 115). Verify no LX_SYS_* collision at 115 (PY-scout says safe). Effectively re-activates the existing handler. **Independent** of any code changes; bundle with Unit A/B.

4. **Unit D · `MISSING-3` · stub `umask` (sysno 95), `setrlimit` (sysno 160), `getrusage` (sysno 98)** · ≈25 LOC total (one new handler each, all return 0 or zero-fill). Add three dispatch cases. Unlocks the `os` module init and the `resource` module probe.

5. **Unit E · `BACKEND-1` · implement `op_getdents` in `backends_python_stdlib.c`** · ≈60 LOC mirrored from `backends_static.c:469-518`. Walks the static `g_files[]` table, emits `linux_dirent64` records, manages cursor. Unblocks `os.listdir("/install/lib/python3.12")` which importlib uses to enumerate modules. Optional follow-on: add `op_readlink` so `readlinkat("/install/lib/.../whatever")` doesn't return `-EINVAL` (currently routed via the synthetic `/proc/self/exe` shortcut in handlers_fs.c:620-645).

After these five land, re-run the Python boot smoke and harvest the first `[lucas] ENOSYS sysno=…` line · that tells us what to add next (Unit F+ per PY-scout's Unit-3 cadence). Past the top 5, the remaining 40 missing syscalls are almost certainly stdlib-import-only and can be added on-demand with `return 0` stubs.

## Out of scope for this audit

- The +2 RIP-drift bug (`docs/python-current-state.md` Phase A/B) · orthogonal; L8/M2-bug-5 covers it.
- sotnet-α / socket-syscall stubs (handlers_net.c) · Python doesn't import the `socket` module in hello-world (the syscalls are linked but never called).
- The shm subsystem (handlers_shm.c) · LUCAS-private numbers 1001/1002; Python doesn't use POSIX shm_open in hello-world.
- The pledge gate (dispatch.c:159-196) · always passes for `PLEDGE_ALL` which is the Python sotBox default.
