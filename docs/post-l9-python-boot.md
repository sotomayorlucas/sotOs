# POST-L9 · Empirical Python-on-LUCAS boot observation

**Date:** 2026-05-24
**Branch:** `main` @ `a292249` (post L9-SEEK_END + VFS-FS-TRACE + ENCODINGS-MEMO)
**Baseline tag:** `v0.11.2-zipimport-seek-end`
**Scope:** Observation only · no source modification.
**Smoke regression:** 45/46 (L5·profile pre-existing margin).
**Logs:** `/tmp/py-default-752609.log` (default, 240s) · `/tmp/py-trace-755060.log` (FS_TRACE=ON, 240s).

---

## Summary

**Classification: SAME — no observable post-`SET_FS` progress in the 240 s smoke window.**

A fresh 240 s default-config boot prints
`[lucas] arch_prctl SET_FS · base=0x1b5bf08` and then produces no
further Python-attributable output until QEMU is killed by `timeout`.
The boot demo phase (4 sotShell tier sweeps + busybox/udp_send/pthread/
arch_prctl_test) plus the 24 MiB Python ELF vspace map consume ~239 s
of the 240 s budget, leaving Python ≈ 1 s of wall-clock time after
`SET_FS`.  The FS_TRACE=ON variant emits **zero `[fs]` lines for the
entire run**, proving Python issues no FS syscall in that one-second
window: it is either still in pre-FS init (musl `__init_tp` → cpython
allocator/signal setup) or stuck in a non-FS spin loop before any
`open`/`read`.  A meaningful POST-L9 observation requires a budget
bump (240 → 480 s) or a Python-only boot profile.

---

## Pre-L9 baseline (cited memos)

- **`docs/python-current-state.md`** · Python reaches musl `_start` →
  `arch_prctl SET_FS`, then the *next* syscall triggers the +2-RIP
  cascade; sotBox dies `exit code=139`.  Zero user-visible Python output.
- **`docs/py-sample-silent-hang.md`** · Python "silent" for 120 s
  post-`SET_FS`; kernel trace (`KernelLucasTrace=ON`, narrow gate)
  proved 9 180 iterations of `set_tid_address` at `0x120f014` with
  `rax=-9` — RAX-smear in the reply frame, not a true silence.
- **`docs/encodings-fix-zipimport.md`** (sibling of L9) · After
  L8-set_tid landed, Python printed its **path-config block** and died
  with `ModuleNotFoundError: No module named 'encodings'` due to
  `zipimport.py:348 fp.seek(-22, 2)` returning `-EINVAL`.  L9-SEEK_END
  (`src/lucas/handlers_fs.c:521-540`) routes `whence=2` through
  `op_fstat`, so that specific blocker is resolved.

**Expected post-L9 sequence** (per encodings-fix-zipimport §3):

```
[Py] path config printed
[Py] openat /install/lib/python312.zip
[Py] fstat → st_size
[Py] lseek(-22, SEEK_END)   ← L9 unlocks
[Py] read(22)               ← EOCD
[Py] read(cd_size)          ← central directory
[Py] per-module reads → encodings loaded → __main__ → "hello…"
```

---

## Post-L9 default boot (`/tmp/py-default-752609.log`)

QEMU exit: 124 (`timeout 240`).  Log: 59 767 lines.

Verbatim tail (last 13 lines · everything from Python TCB-ready to
SIGTERM):

```
[lucas] vfs: installed mount table (4 entries · /proc + / + /tmp + /dev/p) + U4 /dev/shm
[vfs] /lib mount installed (MS-M5 scaffold · placeholder)
[vfs] /install/lib mount installed (L11-γ · stdlib zip)
[lucas] client resumed · executing Linux ELF
[orch] sotbox_init done · slot=0 · entering shared fault loop
[orch] SPAWN 'python3.12-static' sotbox_init rc=0
[orch] sotbox_init done · entering shared fault loop
[orch] orch_fault_loop entering · shared_ep=136 · alive=1
[lucas] arch_prctl SET_FS · base=0x1b5bf08
[root] L11-γ · python3.12-static SPAWNED · stdlib-loaded banner incoming?
[sotshell] no interactive input · exiting clean
qemu-system-x86_64: terminating on signal 15 from pid 752613 (timeout)
```

| `grep -cE …` marker                               | Count |
|---------------------------------------------------|------:|
| `No module named 'encodings'`                     | **0** |
| `Fatal Python error`                              | 0     |
| `Python path config`                              | 0     |
| `init_fs_encoding`                                | 0     |
| `hello from python`                               | 0     |
| `Traceback`                                       | 0     |
| `FAULT VMFault` in Python slot                    | 0     |
| `lucas_sys_exit_group` for Python pid             | 0     |
| `arch_prctl SET_FS · base=0x1b5bf08` (Python TLS) | 1     |

The L11-γ direct spawn from `src/root/main.c:654` happens at log line
41611.  Lines 41611-59760 (~18 000 lines of `[refill]/[split]`) are the
vspace map for Python's 4 PT_LOAD segments (~30 MiB at 4 KiB each).
`arch_prctl SET_FS` lands at 59764.  SIGTERM at 59767.  **No FAULT,
no exit_group, no Python output, and no second `SET_FS`** in the
post-spawn window.  The orch fault loop is "entering" but never
reports "all sotBoxes exited".

---

## Post-L9 FS_TRACE boot (`/tmp/py-trace-755060.log`)

Same QEMU command, built with `cd build && ../init-build.sh -DKernelLucasFsTrace=ON`
which propagates to `CONFIG_LUCAS_FS_TRACE=1` (`CMakeLists.txt:20-23`,
`include/lucas/fs_trace.h:17-19`).  Build green; QEMU exit 124; 59 767
lines (identical line count — FS_TRACE is a no-op until any FS syscall fires).

```
$ grep -c '^\[fs\]' /tmp/py-trace-755060.log
0
```

**Zero `[fs]` lines for the entire 240 s run.**  This is the single
most decisive observation in this memo.  Annotated walk of the post-
spawn lines (byte-identical tail to the default run):

| log line                  | what Python / orch is doing                                       |
|---------------------------|-------------------------------------------------------------------|
| `vfs: mount table`        | LUCAS installs the per-sotbox VFS (proc/root/tmp/devp + U4 shm)  |
| `/install/lib L11-γ`      | python_stdlib backend bound (zip-import target)                   |
| `client resumed`          | `seL4_TCB_Resume` on Python's main TCB · RIP=`_start`            |
| `orch_fault_loop alive=1` | orch listens on shared_ep                                         |
| `arch_prctl SET_FS`       | musl `__init_tp` sets fs.base via `lucas_sys_arch_prctl`         |
| `python3.12-static SPAWNED` | root's post-spawn banner; **not** evidence of Python output      |
| `no interactive input`    | sotShell main polled 100 ms for serial · timed out                |
| `signal 15`               | outer `timeout 240` wrapper sent SIGTERM to QEMU                  |

Empirical wall-clock between `SET_FS` and SIGTERM is ≈ **1 s**.  That
is not enough for Python to reach any FS syscall, even if every kernel
+ orch path is healthy.

---

## Next-blocker hypothesis

Given PY-sample's previously recorded silence pattern with the same
SPAWNED-then-quiet shape, the highest-prior hypothesis is that Python
is **spinning post-`SET_FS` on a non-FS syscall** and the 240 s budget
simply hides the spin.  Candidates by precedence in musl's
`_start` → `__init_libc` → `Py_Main`:

1. **`set_tid_address` (sysno 218)** —
   `src/lucas/handlers_proc.c:299-310`.  PY-sample saw 9 180 iterations
   with `rax=-9` despite the handler returning `fake_pid` correctly.
   L8-set_tid added `clear_child_tid = tidptr` (handler now matches
   Linux semantics) but did NOT change the return path.  If the kernel
   sysretq still smears `rax` from `1 → -9` between fault N and N+1,
   the loop recurs.  PY-sample §Cause-of-the-cascade pins this to
   `src/lucas/fault_loop.c:330-360` (reply-frame `SetRegisters` before
   `Resume`).
2. **`brk` (sysno 12)** — first call from `PyMem_RawMalloc`; partial
   return + restart loop would also look like silent-spin.
3. **`rt_sigaction` (sysno 13)** — Python sets `SIGINT`/`SIGPIPE` during
   interpreter init; stub-`0` first call, smeared `-ENOSYS` next call.
4. **`mmap` anonymous (sysno 9)** — cpython allocator arena; same
   "first OK, second smeared" pathology.

Concrete file:line for the most likely smear pathway —
`src/lucas/fault_loop.c:346` (`g_vm_fault_cap[slot]--` in the
reply-frame block) is where the per-slot fault counter is decremented;
the surrounding `SetRegisters` write is where PY-sample reported
`rax=1 → rax=-9` corruption.  `src/lucas/handlers_proc.c:308`
(`return (int64_t)st->fake_pid`) is the L8 handler's return point.

(Consistent with zero-`[fs]`: if Python had unblocked
`init_fs_encoding`, the trace would show at least one `[fs] openat`
for `/install/lib/python312.zip` and one `[fs] fstat`.)

---

## Recommended fix scope (next /batch)

Single-unit candidate · **POST-L9-BUDGET** · observability before
correction:

1. Bump the reproducer `timeout` 240 → 480 s for the FS_TRACE run only
   (do NOT touch `scripts/smoke-l1-l8.sh`).
2. Run once with `KernelLucasTrace=ON` + `KernelLucasFsTrace=ON`
   together.  Within 30 s of `SET_FS` the trace will tell us:
   - **(a)** RIP `0x120f014` reappears with `mr_rax=-9` → same RAX-smear
     PY-sample identified; instrument `src/lucas/dispatch.c` per
     PY-sample §Recommendation.
   - **(b)** A `[fs] openat` for `python312.zip` fires → walk the
     trace; first `< 0` return is the real next blocker (likely
     `getdents64` on `python_stdlib` per encodings-fix §4.2 ·
     `op_getdents=NULL` → `lucas_sys_getdents64` returns `-EBADF` at
     `src/lucas/handlers_fs.c:537`).
   - **(c)** Something new — document and recurse.

Scope tag: 1 PR · ≤ 30 LoC · docs + (if appropriate) a single
`printf` in `src/lucas/dispatch.c` `LX_SYS_set_tid_address` case to
log `(invocation_count, returned_rax)`.  Forbidden surface: seL4
kernel source.

---

## Restoration state

- `KernelLucasFsTrace`: **OFF** in `build/CMakeCache.txt` after final
  `rm -rf build && just build` (verified).
- No source modifications.  Working tree clean except the new memo
  `docs/post-l9-python-boot.md` and untracked worktree-local layout
  symlinks (`external`, `kernel`, `tools`, `init-build.sh`, `projects`).
- Smoke regression after restore: **45/46** (`Summary: 45 passed, 1
  failed`).  Single failure is the pre-existing `L5·profile UBUNTU`
  timing margin (`docs/py-sample-silent-hang.md` §Restoration state).

## Artifacts

| File                          | Description                                |
|-------------------------------|--------------------------------------------|
| `/tmp/py-default-752609.log`  | 240 s default boot · OFF · 59 767 lines     |
| `/tmp/py-trace-755060.log`    | 240 s FS_TRACE=ON boot · zero `[fs]` lines  |

These artifacts live in `/tmp/` per the unit's "memo is the
deliverable" convention.

## References

- L8-set_tid `e7649c9` (#71) · L9-SEEK_END `e174da7` (#74) ·
  VFS-FS-TRACE `3354529` (#75) · ENCODINGS-MEMO `a292249` (#76).
- `docs/encodings-fix-zipimport.md` · `docs/py-sample-silent-hang.md`
  · `docs/python-current-state.md`.
- `src/lucas/handlers_fs.c:521-540` (L9-SEEK_END branch).
- `src/lucas/handlers_proc.c:299-310` (L8-set_tid handler).
- `include/lucas/fs_trace.h` (`LUCAS_FS_TRACE` macro).
- `src/lucas/fault_loop.c:81-95,330-360` (fault budget + reply frame).
- `src/root/main.c:634-664` (L11-γ direct Python spawn).
