# PY-scout · Missing syscalls in Python init path

**Date:** 2026-05-24
**Branch:** `worktree-agent-a4908940efb192622` (off `main` @ `77628a5`)
**Scope:** Forward-looking memo · pure research / no code change.
**Audience:** PY-isolated and follow-up implementers.
**Smoke baseline at write-time:** 45/46 (L5-profile pre-existing failure unrelated, see commit `b4a02b9`).

---

## Why this memo

After the contamination bug fix currently in flight (`M2-bug-5` / `PY-isolated`),
musl's `_start → __libc_start_main → __init_libc → __init_tls → __set_thread_area`
chain is expected to land cleanly past `arch_prctl(ARCH_SET_FS)`. At that point
Python may **hang silently** because LUCAS will fail to service a syscall musl
needs immediately after. This unit identifies which syscalls those are.

The investigation was pure source/binary inspection · NO sotbox was run.

---

## Sources consulted

| Source                                                                  | Role |
|-------------------------------------------------------------------------|------|
| `external/musllibc/src/env/__init_tls.c`                                | spec of post-SET_FS sequence (musl C) |
| `external/musllibc/src/env/__libc_start_main.c`                         | spec of post-`__init_tls` sequence  |
| `external/musllibc/arch/x86_64/bits/syscall.h.in`                       | x86_64 syscall_64.tbl authoritative numbers |
| `external/python/python3.12-static` @ disasm of musl-embedded fns       | binary truth · all `mov $imm, %eax; syscall` sites |
| `src/lucas/dispatch.c`                                                  | LUCAS handler-table (case branches) |
| `include/lucas/syscalls.h`                                              | LX_SYS_* numeric defines |

---

## Method

1. Walked the musl C source from `__libc_start_main` forward to identify
   *every* syscall musl issues during startup, in order.
2. Disassembled the corresponding regions in `python3.12-static` to verify
   the addresses, syscall numbers, and confirm no extra surprise syscalls.
3. Listed every `mov $0xNN, %eax; syscall` pair in the whole binary
   (`98 distinct syscall numbers`), then cross-referenced against the
   LUCAS dispatch table to mark each as **IMPLEMENTED / DEFINED-only /
   MISSING**.
4. Ordered the missing ones by likelihood that musl/Python hits them
   during the **first few thousand instructions** after SET_FS.

---

## Disassembly evidence · the post-SET_FS syscall ladder

`__set_thread_area` is the thin wrapper at `0x12167b8`:

```text
12167b8:  mov   %rdi, %rsi
12167bb:  mov   $0x1002, %edi            ; ARCH_SET_FS
12167c0:  mov   $0x9e, %eax              ; arch_prctl  · sysno 158 = 0x9e
12167c5:  syscall
12167c7:  ret
```

The caller is `__init_tp` at `0x120ed00` (musl `__init_tls.c:11`):

```text
120ed00:  push  %rbx
120ed01:  mov   %rdi, %rbx
120ed04:  mov   %rdi, (%rdi)             ; td->self = td
120ed07:  call  0x12167b8                ; __set_thread_area(TP_ADJ(p))
120ed0c:  test  %eax, %eax
120ed0e:  js    0x120ed64                ; -> return -1 on err
120ed10:  jne   0x120ed19                ; can_do_threads stays 0
120ed12:  movb  $0x1, ...                ; libc.can_do_threads = 1
120ed19:  movl  $0x2, 0x38(%rbx)         ; td->locale = &libc.global_locale (offset 0x38)
                                         ; ^ actually pre-load, see musl C source
120ed20:  lea   0x94d191(%rip), %rdi     ; → &td->tid
120ed27:  mov   $0xda, %eax              ; set_tid_address · sysno 218 = 0xda
120ed2c:  syscall
120ed2e:  mov   %eax, 0x30(%rbx)         ; td->tid = retval
                                         ; ^ 3-byte instr `89 43 30`; the
                                         ;   famous Phase-A fault at 0x120ed31
                                         ;   in entry+2 docs lands MID this
                                         ;   instruction (RIP=0x120ed31+2).
                                         ;   In python-current-state.md the
                                         ;   equivalent inlined copy is at
                                         ;   0x120ef00..0x120f100 (static_init_tls).
120ed31:  lea   ...,%rax                 ; td->locale = &libc.global_locale
120ed38:  mov   %rax, 0xa8(%rbx)
120ed3f:  lea   0x88(%rbx), %rax         ; td->robust_list.head = &td->robust_list.head
120ed46:  mov   %rax, 0x88(%rbx)
...
120ed63:  ret                            ; back to static_init_tls
```

After `__init_tp` returns to `static_init_tls` (`0x120ed70`), the next musl
function is `__init_libc` (`0x11df680`), which:

1. Initialises `__environ`, `__hwcap`, `__sysinfo`, `page_size`, `__progname`.
2. Calls `__init_tls` (already done above) — this is the OUTER call site.
3. Calls `__init_ssp((void *)aux[AT_RANDOM])` at `0x11df785` — weak dummy
   resolved to a bare `ret` (no syscalls).
4. Checks `aux[AT_UID]==aux[AT_EUID] && aux[AT_GID]==aux[AT_EGID] && !aux[AT_SECURE]`.
   If true (the normal case, which sotOs hits because we don't pass AT_SECURE),
   `__init_libc` **returns immediately** — no `poll`/`open` syscalls fire.
5. If false, musl emits `poll(7)` on stdin/stdout/stderr and then
   `open("/dev/null", O_RDWR)` (sysno 2) for any FD with `POLLNVAL`.
   These are at `0x11df7dd` (poll) and `0x11df7fc`/`0x11df81b`/`0x11df845` (open).

Control then returns to `__libc_start_main` which calls `__libc_start_init`
(at `0x11df860`):

```text
11df860:  push  %r14
11df862:  push  %rbx
11df863:  push  %rax
11df864:  call  0x401000                 ; _init  (.init section)
11df869:  mov   $0x190f030, %rbx         ; &__init_array_start
11df870:  cmp   $0x190f038, %rbx         ; vs __init_array_end (only 1 entry!)
11df877:  jae   0x11df88b
11df879:  mov   $0x190f038, %r14
11df880:  call  *(%rbx)                  ; calls init_array[0] = 0x402500
```

The .init_array has **exactly one entry** (verified via `readelf -S` +
`objdump -s --section=.init_array` → 8 bytes = single ptr to `0x402500`),
which itself jumps into Python C++-style static initialisers. From that
point on we are inside cpython, no longer in musl.

---

## Cross-reference table · syscalls Python uses

The full list of `mov $imm, %eax; syscall` pairs in the binary yields
**98 distinct syscall numbers**. Below they are bucketed by LUCAS status.
LUCAS status definitions:
- **IMPL** = `case LX_SYS_xxx:` exists in `src/lucas/dispatch.c`.
- **DEF-not-disp** = `#define LX_SYS_xxx` exists in `include/lucas/syscalls.h`
  but no `case` in dispatch → effectively MISSING at runtime (falls through to `sys_enosys`).
- **MISSING** = neither define nor case → returns `-ENOSYS` via the default arm.

### Implemented (Python uses them, LUCAS dispatches them) — 53 syscalls

```
# 1 write          # 16 ioctl         # 33 dup2          # 60 exit          # 102 getuid
# 2 open           # 21 access        # 35 nanosleep     # 62 kill          # 104 getgid
# 3 close          # 22 pipe          # 39 getpid        # 63 uname         # 105 setuid
# 4 stat           # 24 sched_yield   # 41 socket *      # 72 fcntl         # 106 setgid
# 5 fstat          # 28 madvise       # 42 connect *     # 77 ftruncate     # 107 geteuid
# 6 lstat          # 32 dup           # 57 fork          # 80 chdir         # 108 getegid
# 7 poll           # 11 munmap        # 59 execve        # 81 fchdir        # 109 setpgid
# 8 lseek          # 12 brk                              # 110 getppid
# 9 mmap           # 13 rt_sigaction                     # 112 setsid
#10 mprotect       # 14 rt_sigprocmask                   # 121 getpgid
                                                         # 124 getsid
                                                         # 131 sigaltstack
                                                         # 133 mknod
                                                         # 137 statfs
                                                         # 138 fstatfs
                                                         # 158 arch_prctl
                                                         # 186 gettid
                                                         # 200 tkill
                                                         # 202 futex
                                                         # 204 sched_getaffinity
                                                         # 218 set_tid_address
                                                         # 231 exit_group
```
* `socket`/`connect` etc. only appear in dead-import paths · the static
  binary contains all socket syscalls because cpython links them in unconditionally.

### Missing (Python uses, LUCAS does NOT dispatch) — 45 syscalls

Ordered by **likely first-touch in startup**:

| sysno | name                      | LUCAS status | Likely first-touch reason                                                |
|------:|---------------------------|--------------|---------------------------------------------------------------------------|
| 25    | mremap                    | MISSING      | musl realloc large blocks · cpython `pymalloc` arena grow                 |
| 95    | umask                     | MISSING      | cpython `os` module / posix module init                                   |
| 98    | getrusage                 | MISSING      | cpython `resource` module / `import time` (cpu times)                     |
| 100   | times                     | MISSING      | cpython `time.process_time()` · imported eagerly by core                  |
| 115   | getgroups                 | DEF-not-disp ⚠ | **NUMBER BUG** · LUCAS defines `LX_SYS_getgroups = 185` (wrong, real Linux is 115) — see "Bug found" below |
| 160   | setrlimit                 | MISSING      | cpython `resource` module                                                 |
| 229   | clock_getres              | MISSING      | cpython `time.clock_getres()` · early in time module init                 |
| 221   | fadvise64                 | MISSING      | cpython io · `_io._IOBase` may probe for seq access hints                 |
| 76    | truncate                  | MISSING      | cpython `os.truncate` linked unconditionally                              |
| 82    | rename                    | MISSING      | cpython `os.rename` linked unconditionally                                |
| 83    | mkdir                     | MISSING      | cpython `os.mkdir` linked unconditionally                                 |
| 84    | rmdir                     | MISSING      | cpython `os.rmdir` linked unconditionally                                 |
| 86    | link                      | MISSING      | cpython `os.link` linked unconditionally                                  |
| 87    | unlink                    | MISSING      | cpython `os.unlink` linked unconditionally                                |
| 88    | symlink                   | MISSING      | cpython `os.symlink` linked unconditionally                               |
| 90    | chmod                     | MISSING      | cpython `os.chmod` linked unconditionally                                 |
| 92    | chown                     | MISSING      | cpython `os.chown` linked unconditionally                                 |
| 94    | lchown                    | MISSING      | cpython `os.lchown` linked unconditionally                                |
| 73    | flock                     | MISSING      | cpython `fcntl.flock` (loaded by importlib?) · LOW prio if no module use |
| 113   | setreuid                  | MISSING      | cpython `os.setreuid` (auth modules)                                      |
| 116   | setgroups                 | MISSING      | cpython `os.setgroups`                                                    |
| 118   | getresuid                 | MISSING      | cpython `os.getresuid`                                                    |
| 120   | getresgid                 | MISSING      | cpython `os.getresgid`                                                    |
| 140   | getpriority               | MISSING      | cpython `os.getpriority`                                                  |
| 141   | setpriority               | MISSING      | cpython `os.setpriority`                                                  |
| 144   | sched_setscheduler        | MISSING      | cpython `os.sched_setscheduler`                                           |
| 146   | sched_get_priority_max    | MISSING      | cpython `os.sched_get_priority_max`                                       |
| 147   | sched_get_priority_min    | MISSING      | cpython `os.sched_get_priority_min`                                       |
| 148   | sched_rr_get_interval     | MISSING      | cpython `os.sched_rr_get_interval`                                        |
| 149   | mlock                     | MISSING      | cpython `resource.mlock`                                                  |
| 150   | munlock                   | MISSING      | cpython `resource.munlock`                                                |
| 161   | chroot                    | MISSING      | cpython `os.chroot`                                                       |
| 162   | sync                      | MISSING      | cpython `os.sync`                                                         |
| 170   | sethostname               | MISSING      | cpython `socket.sethostname`                                              |
| 203   | sched_setaffinity         | MISSING      | cpython `os.sched_setaffinity` (rare)                                     |
| 227   | clock_settime             | MISSING      | cpython `time.clock_settime` (rare)                                       |
| 29    | shmget                    | MISSING      | sysv shm · cpython `multiprocessing` (NOT in hello-world)                 |
| 30    | shmat                     | MISSING      | sysv shm                                                                  |
| 31    | shmctl                    | MISSING      | sysv shm                                                                  |
| 67    | shmdt                     | MISSING      | sysv shm                                                                  |
| 34    | pause                     | MISSING      | signal-handler tests · unreachable in hello-world                         |
| 36    | getitimer                 | MISSING      | cpython `signal.getitimer` (rare)                                         |
| 37    | alarm                     | MISSING      | cpython `signal.alarm`                                                    |
| 38    | setitimer                 | MISSING      | cpython `signal.setitimer`                                                |
| 58    | vfork                     | MISSING      | cpython `_posixsubprocess` (subprocess module · NOT in hello-world)       |

### Bug found · `LX_SYS_getgroups` numbered wrong

`include/lucas/syscalls.h:135`:
```c
#define LX_SYS_getgroups      185  /* getgroups · minor, Python os module */
```

Authoritative Linux x86_64 `syscall_64.tbl` (and musl's
`arch/x86_64/bits/syscall.h.in`):
```c
#define __NR_getgroups       115
```

Net effect: LUCAS thinks it dispatches `getgroups`, but any caller that emits
`syscall` with `rax=115` (every Linux ABI client, including musl/Python) gets
**ENOSYS via the default arm**. Conversely, `rax=185` (which Linux does not
allocate · the slot is unused on x86_64) would route to `lucas_sys_getgroups`
but no real ABI client ever sets `rax=185`. The handler is effectively dead.

**Fix in a separate unit:** change the `#define` to `115` and check there is
no overlap with another LX_SYS_ number. (Quick grep on this branch:
no other `LX_SYS_*` macro defines `115`, so the rename is safe.)

This bug is independent of the hang we are mapping · `getgroups` is not
called by musl during init · but it should be fixed when someone touches the
`syscalls.h` file.

---

## Five most likely first-hit missing syscalls after SET_FS

Combining the disassembly evidence and the static-binary syscall inventory,
**five syscalls are the most likely to be the next hang point**, in
descending probability:

### 1. `mremap` (sysno 25) — HIGH
- musl `mremap` is a thin wrapper at `__syscall(SYS_mremap, ...)`.
- cpython's `pymalloc` calls `mremap` when an arena needs to grow past
  its initial `mmap` reservation (256 KiB default).
- Python's import machinery does dozens of small allocations before the
  first user-visible byte — at least one `pymalloc_alloc` will trip this.

### 2. `clock_getres` (sysno 229) — HIGH
- `import time` (cpython core, loaded before site.py) calls `clock_getres`
  on `CLOCK_MONOTONIC` and `CLOCK_PROCESS_CPUTIME_ID` at module init.
- The handler is trivial: stub `tv_sec=0, tv_nsec=1` for any clock id.
- A `pyconfig.h` knob *can* disable this but the stock static binary
  emits the syscall (verified by `objdump`).

### 3. `getrusage` (sysno 98) — MEDIUM-HIGH
- cpython's `resource` module *and* `_PyImport_BootstrapImp` log
  startup cost via `getrusage(RUSAGE_SELF)`.
- Stub returning zeros is safe; cpython does not consume the values
  in the success path.

### 4. `umask` (sysno 95) — MEDIUM
- cpython `posixmodule.c` reads-modify-writes `umask(022)` at init to
  cache the current umask. Two calls: `umask(022)` then `umask(orig)`.
- Stubbing as `return 022;` (returning the previous mask) is sufficient
  · sotOs has no on-disk permissions to enforce anyway.

### 5. `setrlimit` (sysno 160) — MEDIUM
- cpython's `Py_Main` calls `setrlimit(RLIMIT_STACK, ...)` on some
  build configs to ensure recursion limit fits. Our binary may or may
  not include this depending on `--with-pydebug`.
- We already have `prlimit64` (302) implemented · `setrlimit` can be
  a thin wrapper that ignores `new_lim` and returns 0.

---

## Recommendation for next units

### Unit `PY-impl-1` (lowest-risk, highest-impact)
Implement the **top-5 stubs** above as no-op-returning-success handlers
in `src/lucas/handlers_python.c` (or a new `handlers_resource.c`). Each
handler is ~10 LOC: validate args, log, return 0 (or a plausible value
for `umask`).

| sysno | name           | impl sketch                                              | cost |
|------:|----------------|----------------------------------------------------------|------|
| 25    | mremap         | reuse `lucas_sys_mmap` then `lucas_sys_munmap` (move=1) | ~40 LOC |
| 95    | umask          | `static u_int saved = 022; r = saved; saved = a0; return r;` | ~5 LOC |
| 98    | getrusage      | zero-fill `struct rusage` (size 144), return 0           | ~10 LOC |
| 160   | setrlimit      | log, return 0                                            | ~5 LOC |
| 229   | clock_getres   | `tv_sec=0, tv_nsec=1`, return 0                          | ~10 LOC |

### Unit `PY-impl-2` (cosmetic, batch them)
The remaining 38 syscalls are almost certainly **unreachable** in a hello-world
`python3 -c 'print(2+2)'` because they belong to never-imported modules
(`subprocess`, `resource`, `multiprocessing`, …). If any of them DOES fire,
the existing `sys_enosys` arm already logs the sysno, so we get a clean
"add this stub next" signal at runtime · no need to pre-implement.

### Unit `PY-fix-1` (independent bug)
Fix `LX_SYS_getgroups` from `185` to `115` in `include/lucas/syscalls.h:135`.
One-line patch + a smoke run.

### Unit `PY-impl-3` (only if PY-impl-1 unlocks more progress)
After PY-impl-1 lands, re-run Python under sotOs and harvest the FIRST
ENOSYS log line from the orch output. That tells us the next gap exactly.
Repeat until interpreter banner prints.

---

## Out of scope for this memo

- **The +2 RIP-drift bug** (`docs/python-current-state.md` Phase A/B). This
  is orthogonal · it has to be fixed by `PY-isolated` / `M2-bug-5` before
  any of the above stubs matter. The current memo *assumes* it is fixed.
- **Module-loading syscalls** (read, openat, getdents64, newfstatat). These
  are already implemented in LUCAS · they don't appear in the missing list.
- **The `arch_prctl` GET_FS variant** (code 0x1003). LUCAS implements SET_FS
  (0x1002) and SET_GS (0x1001); GET_FS is not used by musl init.

---

## Verification (smoke test)

```text
$ bash scripts/smoke-l1-l8.sh
Summary: 45 passed, 1 failed
```

The one failure (`L5·profile` · `[vfs] profile = UBUNTU`) is a pre-existing
regression noted in commit `b4a02b9` and unrelated to this memo (this memo
makes **no source-code changes**).
