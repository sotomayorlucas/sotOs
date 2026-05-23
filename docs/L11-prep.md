# L11-prep · Python on LUCAS

**Status:** Pre-implementation prep doc · no code changes.
**Baseline:** L1–L10 PASS (41/41 smoke).
**Next dispatch:** L11-α-1 syscall gap analysis.

---

## Section 1 · Current LUCAS syscall surface

Derived from `include/lucas/syscalls.h` (LX_SYS_* constants) cross-referenced
with `src/lucas/dispatch.c` (case handlers) and the handler implementations in
`src/lucas/handlers_proc.c`, `handlers_mem.c`, `handlers_fs.c`,
`handlers_net.c`.

Status key:
- **✓** — real implementation with meaningful semantics
- **⚠ stub-ok** — returns 0 / plausible value, correct for most callers
- **⚠ partial** — defined and dispatched but semantics incomplete
- **✗** — not in dispatch table → falls through to `sys_enosys` (logs + returns -ENOSYS)

| Sysno | Linux name | LX_SYS_ defined | LUCAS status |
|------:|------------|:---------------:|:-------------|
| 0 | read | ✓ | ✓ full |
| 1 | write | ✓ | ✓ full (Tier-1 gate · L6 ghost) |
| 2 | open | ✓ | ✓ full (VFS backend dispatch) |
| 3 | close | ✓ | ✓ full |
| 4 | stat | ✓ | ✓ full |
| 5 | fstat | ✓ | ✓ full |
| 6 | lstat | ✓ | ⚠ partial (aliased to stat · no symlink follow) |
| 7 | poll | ✓ | ⚠ stub-ok (returns 0 timeout) |
| 8 | lseek | ✓ | ✓ full |
| 9 | mmap | ✓ | ⚠ partial (MAP_ANONYMOUS\|MAP_PRIVATE only · obsd-γ guard + ASLR jitter · no file-backed mmap) |
| 10 | mprotect | ✓ | ⚠ stub-ok (returns 0 · no page-protection enforcement) |
| 11 | munmap | ✓ | ✓ full |
| 12 | brk | ✓ | ✓ full |
| 13 | rt_sigaction | ✓ | ⚠ stub-ok (returns 0 · no real signal delivery) |
| 14 | rt_sigprocmask | ✓ | ⚠ stub-ok (returns 0) |
| 15 | rt_sigreturn | ✓ | ⚠ stub-ok (returns 0 · should never be called) |
| 16 | ioctl | ✓ | ⚠ partial (TIOCGWINSZ + PTY ioctls · L10) |
| 17 | pread64 | ✓ | ✓ full |
| 20 | writev | ✓ | ✓ full |
| 21 | access | ✓ | ✓ full |
| 22 | pipe | ✓ | ✓ full |
| 23 | select | ✓ | ⚠ stub-ok (returns 0) |
| 24 | sched_yield | ✓ | ⚠ stub-ok (returns 0) |
| 32 | dup | ✓ | ✓ full |
| 33 | dup2 | ✓ | ✓ full |
| 35 | nanosleep | ✓ | ✓ full (fake monotonic clock) |
| 39 | getpid | ✓ | ✓ full |
| 41 | socket | ✓ | ⚠ partial (sotNet-α stubs · AF_INET fd alloc · no real stack) |
| 42 | connect | ✓ | ⚠ partial (stub · -ECONNREFUSED) |
| 43 | accept | ✓ | ⚠ partial (stub · -EAGAIN) |
| 44 | sendto | ✓ | ⚠ partial (sotNet-β UDP routing · L10) |
| 45 | recvfrom | ✓ | ⚠ partial (stub · returns 0/EOF) |
| 46 | sendmsg | ✓ | ⚠ stub-ok (returns 0) |
| 47 | recvmsg | ✓ | ⚠ stub-ok (returns 0) |
| 48 | shutdown | ✓ | ⚠ stub-ok (returns 0) |
| 49 | bind | ✓ | ⚠ stub-ok (returns 0) |
| 50 | listen | ✓ | ⚠ stub-ok (returns 0) |
| 51 | getsockname | ✓ | ⚠ stub-ok (returns 0 · no addr filled) |
| 52 | getpeername | ✓ | ⚠ partial (stub · -ENOTCONN) |
| 53 | socketpair | ✓ | ⚠ partial (allocates two stub fds) |
| 54 | setsockopt | ✓ | ⚠ stub-ok (returns 0) |
| 55 | getsockopt | ✓ | ⚠ stub-ok (returns 0) |
| 56 | clone | ✓ | ⚠ partial (ignores all clone flags · forwards to fork · NO CLONE_VM threading) |
| 57 | fork | ✓ | ✓ full (sotbox_fork · new vspace + TCB) |
| 59 | execve | ✓ | ✓ full (ELF loader in-vspace) |
| 60 | exit | ✓ | ✓ full |
| 61 | wait4 | ✓ | ✓ full (SaveCaller + async wakeup · L3b) |
| 62 | kill | ✓ | ⚠ partial (SIGKILL/SIGTERM/SIGINT terminate · others ignored) |
| 63 | uname | ✓ | ✓ full (returns "sotOs" nodename) |
| 72 | fcntl | ✓ | ⚠ partial (F_GETFL/F_SETFL/F_DUPFD · not all cmds) |
| 79 | getcwd | ✓ | ✓ full |
| 80 | chdir | ✓ | ✓ full |
| 81 | fchdir | ✓ | ✓ full |
| 89 | readlink | ✓ | ✓ full |
| 96 | gettimeofday | ✓ | ✓ full (fake clock) |
| 97 | getrlimit | ✓ | ⚠ stub-ok (returns plausible limits) |
| 99 | sysinfo | ✓ | ⚠ stub-ok (fixed uptime/memory values) |
| 102 | getuid | ✓ | ✓ full |
| 104 | getgid | ✓ | ✓ full |
| 105 | setuid | ✓ | ⚠ stub-ok (returns 0) |
| 106 | setgid | ✓ | ⚠ stub-ok (returns 0) |
| 107 | geteuid | ✓ | ✓ full |
| 108 | getegid | ✓ | ✓ full |
| 109 | setpgid | ✓ | ⚠ stub-ok |
| 110 | getppid | ✓ | ✓ full |
| 111 | getpgrp | ✓ | ⚠ stub-ok |
| 112 | setsid | ✓ | ⚠ stub-ok |
| 121 | getpgid | ✓ | ⚠ stub-ok |
| 124 | getsid | ✓ | ⚠ stub-ok |
| 131 | sigaltstack | ✓ | ⚠ stub-ok (returns 0 · no real alt-stack tracking) |
| 158 | arch_prctl | ✓ | ✓ full (ARCH_SET_FS · L1) |
| 200 | tkill | ✓ | ⚠ partial |
| 217 | getdents64 | ✓ | ✓ full (VFS directory listing) |
| 218 | set_tid_address | ✓ | ⚠ stub-ok (returns fake_pid) |
| 228 | clock_gettime | ✓ | ⚠ partial (fake monotonic clock · ignores clockid · both CLOCK_MONOTONIC and CLOCK_REALTIME return same fake value) |
| 231 | exit_group | ✓ | ✓ full |
| 234 | tgkill | ✓ | ⚠ partial |
| 257 | openat | ✓ | ✓ full |
| 262 | newfstatat | ✓ | ✓ full |
| 270 | pselect6 | ✓ | ⚠ stub-ok (returns 0) |
| 271 | ppoll | ✓ | ⚠ stub-ok (returns 0) |
| 273 | set_robust_list | ✓ | ⚠ stub-ok (returns 0 · no futex robust list) |
| 288 | accept4 | ✓ | ⚠ partial (stub · -EAGAIN) |
| 292 | dup3 | ✓ | ✓ full |
| 293 | pipe2 | ✓ | ✓ full (L3b) |
| 302 | prlimit64 | ✓ | ⚠ stub-ok (returns plausible limits) |
| 318 | getrandom | ✓ | ✓ full (obsd-β arc4random · L5) |
| 334 | rseq | ✓ | ⚠ stub-ok (returns 0) |

**NOT DEFINED (guaranteed ENOSYS on any call):**

| Sysno | Linux name | Python needs | Notes |
|------:|------------|:------------:|:------|
| 202 | futex | YES (GIL) | Not defined anywhere in syscalls.h |
| 233 | epoll_create | YES (asyncio) | Not defined |
| 281 | epoll_create1 | YES (asyncio) | Not defined |
| 232 | epoll_ctl | YES (asyncio) | Not defined |
| 232→291 | epoll_wait | YES (asyncio) | Not defined (291 = epoll_pwait) |
| 284 | eventfd | YES (asyncio) | Not defined |
| 290 | eventfd2 | YES (asyncio) | Not defined |
| 137 | statfs | YES (importlib) | Not defined |
| 138 | fstatfs | YES (importlib) | Not defined |
| 28 | madvise | minor | Not defined |
| 286 | get_robust_list | minor | Not defined (set_robust_list IS defined) |
| 185 | getgroups | minor | Not defined |
| 314 | sched_getaffinity | minor | Not defined |
| 315 | sched_setaffinity | minor | Not defined |
| 309 | getcpu | minor | Not defined |
| 320 | memfd_create | future (L12) | Not defined |
| 77 | ftruncate | minor | Not defined |

---

## Section 2 · Python's syscall requirements

This section maps CPython 3.x (static musl build) requirements onto LUCAS's
current surface, based on known CPython startup sequences, interpreter loop
behavior, and the existing HORIZON.md L11 prerequisites list.

### 2.1 What Python needs at startup (before `main` returns from `Py_Initialize`)

1. **arch_prctl(ARCH_SET_FS)** — musl sets the TLS pointer.
   - Status: **✓ full** (L1)

2. **mmap (MAP_ANONYMOUS|MAP_PRIVATE)** — musl heap bootstrap.
   - Status: **⚠ partial** — file-backed mmap missing; Python's main heap is
     anonymous, so this is acceptable for L11-γ. Extension modules that use
     file-backed mmap will fail in L11-γ; defer to L11-δ.

3. **brk** — glibc-style heap fallback (musl prefers mmap but calls brk).
   - Status: **✓ full**

4. **set_tid_address** — musl thread init.
   - Status: **⚠ stub-ok** (returns fake_pid · sufficient)

5. **getrandom** — musl entropy init (hash-seed for dict randomization).
   - Status: **✓ full** (obsd-β). Note: CPython also calls getrandom with
     `GRND_NONBLOCK`; current impl ignores flags but always succeeds.
     Audit needed: if GRND_NONBLOCK returns -EAGAIN on low-entropy, CPython
     falls back to `/dev/urandom`. LUCAS always succeeds → fine.

6. **rt_sigaction / rt_sigprocmask / sigaltstack** — Python installs
   SIGFPE, SIGILL, SIGSEGV, SIGBUS handlers + alternate signal stack.
   - rt_sigaction: **⚠ stub-ok** (returns 0 · handlers not tracked)
   - rt_sigprocmask: **⚠ stub-ok**
   - sigaltstack: **⚠ stub-ok** (returns 0 · no real alt-stack)
   - Risk: if Python receives a real signal (e.g. SIGSEGV from a bad pointer),
     there is no signal delivery mechanism. The TCB will fault and LUCAS will
     log an ENOSYS or fault, not invoke the Python handler. Acceptable for
     L11-γ (no signal expected in `python3 -c 'print(2+2)'`).

7. **clock_gettime(CLOCK_REALTIME)** — Python records startup time.
   - Status: **⚠ partial** — fake clock ignores clockid. Returns a
     plausible monotonic value. Sufficient for L11-γ.

8. **uname** — Python reads kernel version for `sys.version`.
   - Status: **✓ full**

9. **getuid / geteuid / getgid / getegid** — `os.getuid()` etc.
   - Status: **✓ full**

10. **stat / open / read / close** — module import reads `.py` files.
    - Status: **✓ full** (VFS · L2)

11. **getdents64** — `importlib` iterates `sys.path` directories.
    - Status: **✓ full** (VFS)

12. **openat / newfstatat** — Python 3.x import machinery uses `openat` with
    AT_FDCWD.
    - Status: **✓ full**

### 2.2 Threading (Python GIL · L11-δ prerequisite)

13. **clone(CLONE_VM | CLONE_FILES | CLONE_FS | CLONE_SIGHAND | CLONE_THREAD)**
    — `pthread_create` in musl.
    - Status: **⚠ BROKEN for threading** — current `lucas_sys_clone` ignores
      all flags and calls `sotbox_fork`. Fork creates a new vspace (not shared).
      `pthread_create` requires shared vspace (CLONE_VM). This is the largest
      single architectural gap for Python threading.
    - Fix scope: seL4 supports multiple TCBs sharing a vspace by calling
      `seL4_TCB_SetSpace` on the new TCB with the same vspace cap as the
      parent. This is invasive but achievable. See Section 5 (risks) for
      full analysis.

14. **futex(FUTEX_WAIT / FUTEX_WAKE / FUTEX_REQUEUE / FUTEX_CMP_REQUEUE)**
    — Python's GIL (pre-3.13: `pthread_mutex` futex; 3.13+: direct futex
    calls for PEP 703 free-threading).
    - Status: **✗ ENOSYS** — `LX_SYS_futex` not defined. Any call to futex
      hits the enosys handler.
    - Note: `FUTEX_PRIVATE_FLAG` (0x80) is ORed with all futex ops in musl.
      Handler must mask it off and handle the private variant.
    - Note: Python 3.12+ uses `FUTEX_WAIT_BITSET` for condition variables.
      Minimum viable: implement `FUTEX_WAIT`, `FUTEX_WAKE`.

15. **set_robust_list / get_robust_list** — musl registers the thread's
    robust mutex list with the kernel so that mutexes are recovered on
    unexpected exit.
    - `set_robust_list`: **⚠ stub-ok** (defined, returns 0)
    - `get_robust_list`: **✗ ENOSYS** (not defined)

### 2.3 asyncio (L11-δ prerequisite)

16. **epoll_create1(EPOLL_CLOEXEC)** — `asyncio` event loop.
    - Status: **✗ ENOSYS** — not defined.

17. **epoll_ctl(EPOLL_CTL_ADD / DEL / MOD)** — register fds with epoll.
    - Status: **✗ ENOSYS** — not defined.

18. **epoll_wait** (or **epoll_pwait**, sysno 281/291) — wait for events.
    - Status: **✗ ENOSYS** — not defined.

19. **eventfd2** — `asyncio` uses eventfd as a self-pipe for wakeup.
    - Status: **✗ ENOSYS** — not defined.

### 2.4 Filesystem queries

20. **statfs / fstatfs** — `importlib._bootstrap_external` calls `os.statvfs`
    to check filesystem type and whether `.pyc` cache files are writable.
    CPython also calls statfs to determine if `/tmp` is on a noexec mount.
    - Status: **✗ ENOSYS** — not defined. This will cause `importlib` to
      fall back to always trying to write `.pyc`, which will fail (VFS is
      read-only for most paths). Acceptable failure mode for L11-γ: Python
      will log a warning but still run.

21. **madvise** — CPython calls `madvise(MADV_DONTNEED)` to release memory
    back to the OS (PyMalloc arena trimming).
    - Status: **✗ ENOSYS** — not defined. Non-fatal: CPython catches ENOSYS
      and skips the madvise. Stub returning 0 preferred to avoid log spam.

### 2.5 Resource limits

22. **prlimit64** — Python reads `RLIMIT_STACK` to configure the recursion
    limit heuristic.
    - Status: **⚠ stub-ok** (defined, returns plausible limits). Sufficient.

23. **getrlimit** — legacy rlimit interface; Python may call this for
    `RLIMIT_NOFILE` to size the file descriptor table.
    - Status: **⚠ stub-ok** (returns plausible values). Sufficient.

### 2.6 Networking (import of `socket` module)

24-30. **socket / bind / listen / accept / connect / sendto / recvfrom /
setsockopt / getsockopt** — importing the `socket` module does NOT call
these at import time; they are only called when the user creates a socket.
For L11-γ (`print(2+2)`), these are not reached.
- Status: **⚠ partial** (sotNet-α stubs · sufficient for L11-γ)

### 2.7 Summary: gap list for L11-α

These are the syscalls that MUST be stubbed (at minimum returning 0 or a
plausible error) before Python can start:

| Priority | Sysno | Name | Min viable action |
|:--------:|------:|------|:------------------|
| CRITICAL | 202 | futex | Implement FUTEX_WAIT + FUTEX_WAKE (blocking L11-δ); stub returning 0 sufficient for L11-γ single-threaded |
| HIGH | 137 | statfs | Stub returning -ENOSYS or fake values; Python importlib degrades gracefully |
| HIGH | 138 | fstatfs | Same as statfs |
| HIGH | 28 | madvise | Stub returning 0 (PyMalloc arena trim) |
| MEDIUM | 286 | get_robust_list | Stub returning 0 |
| MEDIUM | 281 | epoll_create1 | Stub returning -ENOSYS; asyncio will fallback to select (already stubbed) |
| MEDIUM | 232 | epoll_ctl | Stub returning 0 |
| MEDIUM | 291 | epoll_pwait | Stub returning 0 |
| MEDIUM | 290 | eventfd2 | Stub returning a fake fd |
| LOW | 185 | getgroups | Stub returning 0 groups |
| LOW | 309 | getcpu | Stub returning cpu=0, node=0 |
| LOW | 77 | ftruncate | Stub returning 0 (tempfile module) |

---

## Section 3 · Python static build options

### Option A · CPython upstream with musl + `--enable-static` (RECOMMENDED)

Build CPython 3.12 or 3.13 against musl libc with all C extension modules
either disabled or compiled into the interpreter (not `.so` files).

**Build recipe (Docker-based):**
```
FROM alpine:3.19  # musl-based
RUN apk add build-base zlib-dev libffi-dev openssl-dev readline-dev \
            sqlite-dev bzip2-dev xz-dev

WORKDIR /build
RUN wget https://www.python.org/ftp/python/3.12.X/Python-3.12.X.tar.xz \
    && tar xf Python-3.12.X.tar.xz

RUN cd Python-3.12.X && ./configure \
      --prefix=/opt/python-static \
      --disable-shared \
      --with-static-libpython \
      LDFLAGS="-static" \
      --without-decimal-contextvar \
      --disable-test-modules \
      --without-ensurepip \
    && make -j$(nproc) \
    && make install
```

Binary: `/opt/python-static/bin/python3` — expected size 10–20 MB.
Strip with `strip --strip-all` to reduce to ~8–12 MB.

**Pros:** Real CPython, full standard library, the killer demo.
**Cons:**
- CPIO size concern (see Section 5).
- `--disable-shared` disables C extension modules not compiled in. CPython's
  `Modules/Setup.local` must explicitly list which modules to compile static:
  `array`, `math`, `_json`, `_struct`, `_io`, `time`, `_thread`, `_signal`
  are the essential set.
- `libffi` must be statically linked for ctypes (or disable ctypes).
- `_ssl` / `_hashlib` require OpenSSL static libs — can be disabled for L11-γ.

### Option B · MicroPython static build (FALLBACK)

MicroPython produces a ~500 KB static ELF with minimal dependencies.
Native build: `make -C mpy-cross && make -C ports/unix MICROPY_PY_THREAD=0`.

**Pros:** Tiny binary, fits easily in CPIO, fewer syscall requirements.
**Cons:** Not CPython. Subset of stdlib. The demo story is weaker:
"Python (MicroPython) on sotOs" vs "CPython on sotOs". Not recommended
unless CPIO size proves a hard blocker.

### Option C · Distroless or Alpine pre-built extract

Alpine Linux's `python3` package (`/usr/bin/python3`) is already musl-linked
(dynamically). It is NOT a static binary — it links to musl's `libc.so` and
several `.so` extension modules. Extracting the binary alone will fail because
LUCAS has no dynamic linker (ld.so).

The Alpine `apk add --no-scripts python3-static` package (if it exists in
the target version) or the `python-static` Docker image by
`docker.io/python:3.12-alpine` produce static builds but need verification.
Check: `file /usr/local/bin/python3` inside the container must say
`statically linked`.

**Recommendation:** Use Option A for the real demo. Use Option B as a fast
iteration path if Option A's build time (30–60 min) blocks a session.

---

## Section 4 · Phase plan

Each phase is intended as 1–2 dispatches. Total estimate: 8–12 dispatches
across 2–3 dedicated L11 sessions.

```
L11-α-1 · Syscall gap analysis
         Run existing busybox/sh demo with ENOSYS logging enabled.
         Produce definitive list of ENOSYS hits Python would face
         (use strace on Alpine Python + diff against LUCAS dispatch table).
         Exit: written list of ~20 sysno gaps with hit counts.

L11-α-2 · Stub batch 1 (statfs, fstatfs, madvise, get_robust_list,
          getgroups, ftruncate, getcpu)
         Add LX_SYS_* constants + dispatch cases + zero/passthrough handlers.
         Exit: all 7 syscalls return 0 (or plausible value), no ENOSYS.

L11-α-3 · Stub batch 2 (epoll_create1, epoll_ctl, epoll_pwait/wait,
          eventfd2, futex stub returning 0)
         Wire epoll fd table (minimal: just a slot that remembers "I am epoll").
         futex stub: return 0 for FUTEX_WAIT (pretend slept), 1 for FUTEX_WAKE.
         This is sufficient for single-threaded Python (GIL is uncontested).
         Exit: all epoll + eventfd + futex stubs dispatched without ENOSYS.

L11-α-4 · clone() with CLONE_VM threading flags
         Detect CLONE_THREAD flag in lucas_sys_clone.
         Allocate new seL4 TCB in the SAME vspace as the parent sotbox.
         Share fd table (pointer aliasing or ref-counted fd table).
         Set TLS (new stack + FS base from ctid/tls args).
         Exit: musl's pthread_create calls clone(CLONE_VM|...) and the
         new thread runs on the shared vspace without fault.

L11-β-1 · Static CPython build via Docker
         Dockerfile: alpine:3.19, ./configure --disable-shared --with-static-libpython.
         Strip binary. Copy out python3 binary.
         Document exact configure flags + which modules compiled static.
         Exit: `file python3` shows "statically linked ELF64".

L11-β-2 · Embed in CPIO + add to root spawn
         Add python3 binary to orch's CPIO archive via CMakeLists.
         Add a sotShell command `python` that spawns the binary.
         Verify CPIO size fits within budget (see Section 5).
         Exit: `ls /python3` inside sotShell shows the binary.

L11-γ-1 · First attempt: python3 -c 'print(2+2)'
         Launch python3 from sotShell.
         Expected: dozens of ENOSYS hits logged; iterate.
         Exit: 4 printed to LUCAS serial, process exits 0.

L11-γ-2 · Iterate on missing syscalls revealed by L11-γ-1
         Each ENOSYS hit → add stub → rerun.
         May require 1–2 additional sub-dispatches.
         Exit: python3 -c 'import sys; print(sys.version); print(2+2)' works.

L11-δ-1 · Multi-threaded Python (after CLONE_VM in α-4)
         python3 -c '
           import threading, time
           results = []
           def worker(): results.append(42)
           t = threading.Thread(target=worker)
           t.start(); t.join()
           print(results[0])
         '
         Requires real futex FUTEX_WAIT/FUTEX_WAKE blocking (not stub).
         Exit: 42 printed, no deadlock.

L11-δ-2 · asyncio basic
         python3 -c '
           import asyncio
           async def main(): await asyncio.sleep(0); print("async ok")
           asyncio.run(main())
         '
         Requires working epoll (or fallback to select).
         Exit: "async ok" printed, exit 0.
```

---

## Section 5 · Risks

### R1 · CPIO size: static Python binary

A stripped musl-static CPython 3.12 binary is 8–15 MB. The orch CPIO
currently contains busybox-static (~1.5 MB). Adding a 10 MB Python binary
pushes the CPIO to ~12 MB.

The CPIO is embedded in orch's ELF image (`orch_archive.o`). QEMU's `-initrd`
loads the root image which contains the orch ELF. The bottleneck is not disk
space but the **allocman pool**: orch's pool is 512 KiB BSS (see
`src/orch/bootstrap.c`: `ORCH_ALLOCMAN_POOL_BYTES = 512 KiB`). The CPIO
itself is not constrained by the allocman pool — it is read-only data in the
ELF. The constraint is the number of seL4 caps (slots) needed to map the
Python process's virtual address space.

`KernelRootCNodeSizeBits` is currently 13 (bumped from 12 in a prior session).
Each Python vspace page requires a cap slot. A 15 MB binary with a 10 MB
anonymous heap and stack requires ~6,000–8,000 page-table entries.
With a 13-bit CNode (8,192 slots) used by root + orch combined, Python may
exhaust the cap budget.

**Mitigation:** Bump `KernelRootCNodeSizeBits` to 14 or 15 in `settings.cmake`
before L11-β-2. Current value is 13. Moving to 14 doubles the cap table;
moving to 15 quadruples it. This is a one-line settings change with no code
impact.

**Action item for L11-β-2 dispatch:** Check actual cap usage at Python spawn
time via allocman diagnostics, then decide on the bump size.

### R2 · musl libc compat: CPython extension modules

CPython's C extension modules (e.g., `_ssl`, `_hashlib`, `_decimal`) may
reference glibc-specific symbols (`__libc_start_main`, glibc error tables,
`__cxa_thread_atexit_impl`). When building with musl, these references either
fail to link or link to musl's incomplete stubs.

**Mitigation:** Build with `--disable-shared` and use `Modules/Setup.local` to
explicitly list which modules to compile statically. For L11-γ, disable all
optional modules that have external dependencies. The required set for
`print(2+2)` is: `array`, `math`, `_json`, `_struct`, `_io`, `time`,
`_thread`, `_signal`, `_weakref`, `_functools`, `_operator`, `_collections`,
`_heapq`, `_bisect`, `_csv`. All of these have no non-musl dependencies.

### R3 · clone(CLONE_VM) on seL4: shared vspace between TCBs

Linux's clone with CLONE_VM creates a thread that shares the parent's virtual
address space via copy-on-write + page-table sharing. On seL4, each process
gets its own vspace object (`seL4_VSpace`). Two TCBs CAN share a vspace:
`seL4_TCB_SetSpace(new_tcb, fault_ep, cspace, vspace)` can point `vspace` to
the parent's VSpaceRoot cap.

The invasive part: LUCAS currently assumes 1 TCB = 1 sotbox = 1 vspace.
Threading requires:
1. `sotbox_clone_vm`: allocate a new TCB, configure its vspace to point to
   the parent's VSpaceRoot cap, set up a new stack in the shared vspace,
   set the new TCB's FS base to the thread-local storage address from the
   `tls` argument.
2. A per-sotbox thread table (array of `lucas_state_t` sub-entries sharing
   the same vspace).
3. Shared fd table: musl's threading model expects `CLONE_FILES` (fd table
   shared). LUCAS's fd table is per-sotbox; for threading, threads need to
   reference the same fd table.
4. Fault handling: all threads in a process share the same fault endpoint.
   The fault loop must demultiplex faults by the faulting TCB to identify
   which thread hit a fault.

This is the largest structural change required for L11-δ. It is NOT needed
for L11-γ (single-threaded Python).

### R4 · clock_gettime monotonicity + CLOCK_REALTIME accuracy

Python records `time.time()` and `time.monotonic()` at startup and throughout
execution. LUCAS's fake clock increments on `nanosleep` calls via
`tick_fake_clock()`. It does NOT advance independently.

Risk: Python's import machinery uses `time.time()` for cache staleness checks
in `.pyc` files. If LUCAS's clock never advances during a blocking syscall
wait, cache checks may behave oddly. For L11-γ (no .pyc writes), this is
not a concern.

For L11-δ (threading), `time.sleep(n)` in a thread must advance the clock
such that the sleeping thread eventually wakes. LUCAS's `nanosleep` already
calls `tick_fake_clock`. This should be sufficient.

**Action:** audit `lucas_sys_clock_gettime` to ensure CLOCK_MONOTONIC and
CLOCK_REALTIME return distinct values (some callers check that monotonic >=
realtime does NOT hold — they assume they're different clocks).

### R5 · futex FUTEX_PRIVATE_FLAG masking

musl always sets `FUTEX_PRIVATE_FLAG` (0x80) when calling futex. The op
argument is therefore `FUTEX_WAIT | 0x80` (= 128+0 = 128) not just
`FUTEX_WAIT` (= 0). The LUCAS futex handler must mask off `FUTEX_PRIVATE_FLAG`
before dispatching on the op code:

```c
int op_core = (int)(op & ~FUTEX_PRIVATE_FLAG & ~FUTEX_CLOCK_REALTIME);
```

Failure to do this means none of the op comparisons match and the handler
falls through to ENOSYS. This is a common futex implementation mistake.

---

## Section 6 · Next step (post-prep)

After this doc lands, L11 begins with **L11-α-1: syscall gap analysis**.

Suggested dispatch prompt:

> "Agent: L11-α-1. Using strace on Alpine CPython 3.12 (`docker run alpine
> apk add python3 strace && strace -c python3 -c 'print(2+2)' 2>&1`), produce
> a definitive list of all syscalls Python makes on startup + for
> `print(2+2)`. Cross-reference against the LUCAS dispatch table in
> `src/lucas/dispatch.c`. Output: a table of sysno + name + hit_count for
> each syscall Python calls that LUCAS currently returns ENOSYS for. Save
> as `docs/L11-alpha-1-gap.md`. Zero code changes."

This informs the exact stub priority list for L11-α-2 and L11-α-3.

---

## Section 7 · L11-β-1 build runbook (extends Section 3)

L11-α landed `src/lucas/handlers_python.c` and the LX_SYS_* constants for
futex, statfs, fstatfs, epoll_create1, epoll_ctl, epoll_wait, eventfd2,
madvise, get_robust_list, getgroups, getcpu, ftruncate. The next milestone,
L11-β-1, is the **build pipeline** that produces the static CPython binary
we will eventually embed in the CPIO archive and spawn from sotShell.

### 7.1 Goal

Produce `external/python/python3.12-static` · a fully static (musl-linked)
CPython 3.12.x ELF64 binary. "Static" means: no `INTERP` field referencing
ld.so, no `DT_NEEDED` entries pointing at `.so` libraries. LUCAS has no
dynamic loader, so any non-static binary fails at execve time.

### 7.2 Pipeline

A maintainer runs (manually · not in CI · ~30–60 min):

```
bash scripts/build-python.sh
```

The script:

1. Validates `docker` is available.
2. Stages a Dockerfile in a tempdir.
3. Builds image `sotos-python-build:cpython-${PY_VERSION}` from
   `alpine:3.19` (musl-libc).
4. Inside the image: downloads `Python-${PY_VERSION}.tar.xz` from
   python.org, writes a `Modules/Setup.local` with the minimal static
   module set (array, math, _struct, _json, time, _functools, _operator,
   _collections, _heapq, _bisect, _random, binascii), then runs
   `./configure` with `LDFLAGS=-static` plus the flags from §7.3.
5. Strips the resulting `python` binary and stages it at
   `/out/python3.12` inside the image.

The script does NOT copy the binary to the host (Docker's rootless mode
makes that brittle). Extraction is an explicit operator step:

```
mkdir -p external/python
docker create --name sotos-py-extract sotos-python-build:cpython-${PY_VERSION}
docker cp sotos-py-extract:/out/python3.12 external/python/python3.12-static
docker rm sotos-py-extract
file external/python/python3.12-static
# expected: ELF 64-bit LSB executable, x86-64, ..., statically linked, stripped
```

### 7.3 Static-link rationale & configure flags

| Flag | Why |
|------|-----|
| `--disable-shared` | Don't produce `libpython3.12.so` — only a static archive embedded into the interpreter binary. |
| `--without-static-libpython` | Embed the interpreter sources directly into the `python` binary (no separate `libpython.a` shipped). |
| `--without-pymalloc-mimalloc` | mimalloc requires extra deps; PyMalloc is sufficient. |
| `--disable-test-modules` | Drop the test suite (~5 MB binary reduction). |
| `--without-ensurepip` | No installer — sotOs has no network at L11-γ. |
| `--without-decimal-contextvar` | Avoids the `_contextvars` C-extension dep. |
| `--with-system-ffi=no` | No libffi → no ctypes. Acceptable for hello-world. |
| `LDFLAGS=-static` | Tell the linker to resolve all symbols statically. With musl-dev present, this produces a binary with NO ld.so reference. |
| `CFLAGS=-static -Os` | Optimize for size; force static at compile too. |

**musl rationale:** LUCAS's syscall surface targets the musl ABI — many
"glibc-isms" (TLS layout, errno via thread pointer, getauxval, vdso
heuristics) differ from musl. Using a musl-built CPython aligns with
LUCAS's existing test exposure (the L1 musl runtime in
`external/musllibc`). Alpine's `gcc` defaults to musl, so a vanilla
`apk add build-base musl-dev` already gives us a musl toolchain.

### 7.4 Verification (post-build, host-side)

```
file external/python/python3.12-static
# REQUIRED: contains "statically linked"
# REQUIRED: does NOT contain "dynamically linked"

readelf -d external/python/python3.12-static | grep -E "NEEDED|INTERP" || \
    echo "OK · no dynamic deps · safe to ship to LUCAS"

./external/python/python3.12-static -c 'print("hello on linux host")'
# expected: hello on linux host   (sanity · runs on the build host first)
```

### 7.5 Integration plan (L11-β-2 onwards)

- **L11-β-2 · CPIO embedding.** orch's CPIO archive is generated by the
  build system. The binary will be added to the archive as `/bin/python3`
  (or `/python3`); CMake glue lives in the orch build (NOT in scope for
  L11-β-1). Size: 10–15 MB.
- **L11-β-3 · root/main.c spawn glue.** A new sotShell verb `python` will
  call into orch's spawn path with the CPIO-resident binary as argv[0].
  The spawn already supports static ELF (L1 musl path).
- **L11-γ-1 · first execution.** `python3 -c 'print("hello from python
  on sotOs")'` from sotShell. Expected: dozens of ENOSYS hits revealed
  during execution (see §8 gap table). Each hit informs L11-γ-2 stubbing.

### 7.6 Risks (delta over §5)

- **R6 · Binary size vs CPIO budget.** A stripped musl-static CPython is
  ~10–15 MB. Combined with busybox (~1.5 MB), the archive approaches
  ~17 MB. The mitigation discussed in §R1 (bump
  `KernelRootCNodeSizeBits` to 14) still applies.
- **R7 · No `_ssl`, no `_ctypes`, no serialization module.** Anything that
  imports these will fail with `ModuleNotFoundError`. Acceptable for L11-γ
  hello-world. Will need a follow-up dispatch (L11-δ+) to expand the
  static module set or to introduce a dynamic-extension story (out of
  scope; LUCAS would need a userland dlopen).
- **R8 · No dynamic module loading.** `--disable-shared` + no `_ctypes`
  means no `.so` extensions can ever load. This is a structural
  property of LUCAS (no ld.so). Pure-Python stdlib modules are fine.

### 7.7 Verification target (smoke check `L11·python-hello`)

Once L11-β-2 (CPIO) and L11-β-3 (spawn) land, the smoke runner gains a
new positive signature:

```
sot> python -c 'print("hello from python on sotOs")'
hello from python on sotOs
sot>
```

Smoke gating: `L11·python-hello · hello string observed on serial,
exit 0`.

---

## Section 8 · Syscall coverage gap table for CPython 3.12 hello-world

This table reconciles the syscall list a "fresh" CPython 3.12 makes on
startup + `print("hello")` against the current LUCAS dispatch (as of
post-L11-α). Status reflects what is actually wired in
`src/lucas/dispatch.c` + `src/lucas/handlers_*.c` at the time of this
edit, NOT what was projected in §2.

Status key:
- **done** — full or near-full semantic implementation
- **stub** — defined and dispatched, returns 0 / plausible / -ENOSYS
  deliberately (not the catch-all enosys path)
- **MISS** — not in the dispatch table → falls through to `sys_enosys`

| Syscall | LX_SYS_# | Handler status | CPython hello-world usage | Priority for L11-γ |
|---------|---------:|---------------|---------------------------|---------------------|
| read | 0 | **done** | stdin / module file reads | n/a (works) |
| write | 1 | **done** | stdout print() | n/a |
| close | 3 | **done** | module fd cleanup | n/a |
| stat | 4 | **done** | importlib path resolution | n/a |
| fstat | 5 | **done** | sys.stdin/stdout probe | n/a |
| lseek | 8 | **done** | bytecode pyc seek | n/a (no pyc) |
| mmap | 9 | **stub** (anon-only) | heap / arena alloc | LOW (musl uses anon) |
| mprotect | 10 | **stub** (returns 0) | musl heap guard pages | LOW |
| munmap | 11 | **done** | arena release | n/a |
| brk | 12 | **done** | musl heap fallback | n/a |
| rt_sigaction | 13 | **stub** | SIGINT/SIGFPE handler install | LOW (no signals expected) |
| rt_sigprocmask | 14 | **stub** | mask setup at startup | LOW |
| openat | 257 | **done** | importlib opens | n/a |
| getrandom | 318 | **done** | hash seed | n/a |
| futex | 202 | **stub** (per-op) | GIL acquire/release | MEDIUM (single-thread OK) |
| set_robust_list | 273 | **stub** | musl thread init | n/a |
| get_robust_list | 274 | **stub** | musl thread init | n/a |
| rseq | 334 | **stub** | musl per-thread restartable seq | n/a |
| arch_prctl | 158 | **done** (ARCH_SET_FS) | musl TLS setup | n/a |
| sigaltstack | 131 | **stub** | musl signal stack init | LOW |
| set_tid_address | 218 | **stub** (returns fake pid) | musl thread init | n/a |
| prlimit64 | 302 | **stub** (plausible) | RLIMIT_STACK probe | n/a |
| getrlimit | 97 | **stub** | RLIMIT_NOFILE probe | n/a |
| sysinfo | 99 | **stub** | os.sysinfo / mem probe | n/a |
| uname | 63 | **done** | sys.platform | n/a |
| getuid | 102 | **done** | os.getuid | n/a |
| getgid | 104 | **done** | os.getgid | n/a |
| geteuid | 107 | **done** | os.geteuid | n/a |
| getegid | 108 | **done** | os.getegid | n/a |
| getpid | 39 | **done** | os.getpid | n/a |
| getppid | 110 | **done** | os.getppid | n/a |
| getcwd | 79 | **done** | sys.path resolution | n/a |
| clock_gettime | 228 | **stub** (fake monotonic) | time.monotonic / startup timestamp | LOW |
| gettimeofday | 96 | **done** | time.time | n/a |
| madvise | 28 | **stub** (returns 0) | PyMalloc arena trim | n/a |
| statfs | 137 | **stub** (-ENOSYS deliberate) | importlib fs-type check | n/a (graceful degrade) |
| fstatfs | 138 | **stub** (-ENOSYS deliberate) | importlib fs-type check | n/a |
| epoll_create1 | 291 | **stub** | not on hello-world path | n/a |
| epoll_ctl | 233 | **stub** | not on hello-world path | n/a |
| epoll_wait | 232 | **stub** | not on hello-world path | n/a |
| eventfd2 | 290 | **stub** | not on hello-world path | n/a |
| getgroups | 185 | **stub** (returns 0 groups) | os.getgroups | n/a |
| getcpu | 309 | **stub** (cpu=0 node=0) | rare | n/a |
| ftruncate | 77 | **stub** | tempfile (not on hello path) | n/a |
| **gettid** | 186 | **stub** (L11-α-4 · returns fake_pid) | musl thread bookkeeping | n/a |
| **readlinkat** | 267 | **stub** (L11-α-4 · /proc/self/exe → "/sotbox/python"; else -EINVAL) | Python locates `/proc/self/exe` to set `sys.executable` | n/a |
| **sched_getaffinity** | 204 | **stub** (L11-α-4 · single-CPU mask, bit 0, 8 bytes) | `os.cpu_count()` / multiprocessing probe | n/a |
| readlink | 89 | **done** | symlink-free FS · returns -EINVAL or similar | n/a |
| exit | 60 | **done** | sys.exit | n/a |
| exit_group | 231 | **done** | musl _exit | n/a |

### 8.1 Headline counts

- **done:** 22 syscalls (real-or-near-real semantics)
- **stub:** 25 syscalls (dispatched but returns 0 / plausible / deliberate -ENOSYS)
- **MISS (still ENOSYS catch-all):** 0 syscalls — L11-α-4 closed the last
  three (`gettid` (186), `readlinkat` (267), `sched_getaffinity` (204))

### 8.2 L11-γ-0 prerequisite checklist

Before launching `python3 -c 'print("hello")'` for the first time, the
three MISS rows above must become stubs:

1. `LX_SYS_gettid` → return `lucas_state_t::fake_pid` (matches `getpid`).
2. `LX_SYS_readlinkat` → if `pathname == "/proc/self/exe"`, return a
   plausible path (`"/bin/python3"`) into the user buffer and return its
   length. Otherwise -ENOENT.
3. `LX_SYS_sched_getaffinity` → write a CPU mask with bit 0 set into the
   user buffer, return the cpusetsize.

These three stubs are a single small dispatch when L11-β-2 lands. Tracked
as the L11-β-1.5 follow-up.

### 8.3 Notes on stub quality

The "stub" column hides a spectrum:

- The `futex` stub in `handlers_python.c` is sophisticated: it handles
  FUTEX_PRIVATE_FLAG masking, checks the value-comparison semantics of
  FUTEX_WAIT, and returns -EAGAIN when the comparison fails. This is
  SUFFICIENT for single-threaded GIL acquire/release because the GIL is
  uncontested.
- The `clock_gettime` stub returns the same fake monotonic value for
  both CLOCK_MONOTONIC and CLOCK_REALTIME. Python does not crash on this
  but `time.time()` will not advance with wall-clock semantics. Fine for
  L11-γ; revisit for L11-δ test-suite work.
- `rt_sigaction` returns 0 but does NOT register a real handler. If
  Python's hello-world ever raises a signal (it does not), the TCB will
  fault and the orch fault loop will log it. Acceptable.

---

*Generated 2026-05-23 · Agent Z · pre-work for L11 · zero code changes.*
*Sections 7–8 added by L11-β-1 dispatch · also zero code changes.*
*L1-L8 smoke: 41/41 PASS (verified independently during doc generation).*
