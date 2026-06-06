# Phase 1 — Wine Startup Characterization (host Alpine + podman)

## Pinned versions
- alpine: 3.20
- wine: **wine-9.0-r0 x86_64** (`wine --version` → `wine-9.0`)
- musl: **musl-1.2.5-r3 x86_64**
- host: podman 5.8.2, rootless, Fedora (mount needs `:Z`)

## Probes run
- `wine --version`, `wineboot --init`, `wine cmd /c ver` under `strace -f -y -tt -e trace=all`.
- Sizes: `strace-version.raw` **67 lines** (short-circuits — prints the version WITHOUT full loader init), `strace-wineboot.raw` **2,322,944 lines**, `strace-cmdver.raw` **2,163,543 lines**. `wine cmd /c ver` completed for real: printed `Microsoft Windows 10.0.19043`.
- wineboot is the canonical heaviest path (prefix bootstrap), as planned.

## Real syscall set (93 distinct)

accept access arch_prctl bind brk chdir chmod clock_getres clone close connect dup dup2 epoll_create1 epoll_ctl epoll_pwait eventfd2 execve exit exit_group fchdir fchmod fcntl fgetxattr fork fremovexattr fsetxattr fstat fstatfs ftruncate futex getcwd getdents64 geteuid getpid getppid getrandom getsockname gettid getuid getxattr ioctl kill listen lseek lstat membarrier mkdir mmap mprotect munmap open pipe pipe2 poll prctl pread64 prlimit64 pwrite64 read readlink readv recvfrom recvmsg rename rt_sigaction rt_sigprocmask rt_sigreturn sched_getaffinity sched_setaffinity sched_yield select sendmsg setsid setsockopt set_thread_area set_tid_address shutdown sigaltstack socket socketpair stat symlink sysinfo tgkill timerfd_create umask uname unlink utimensat wait4 write writev

## Syscall histogram (top 15 by frequency, union of the 3 probes)

```
 837032 read
 802426 rt_sigprocmask
 409693 write
 299133 epoll_pwait
 203010 writev
  91732 readlink
  69480 close
  62573 getdents64
  57693 open
  56911 stat
  33739 mmap
  32736 fstat
  23979 fcntl
  20708 mprotect
  19326 pread64
```

Note `rt_sigprocmask` at #2 (802k calls) — Wine brackets nearly every wineserver request with signal masking — and `epoll_pwait` at #4 (the wineserver event loop). These are hot-path, not just startup.

## .so dependency chain

- 138 distinct `.so` paths *attempted* (includes musl search-path misses across `/lib`, `/usr/local/lib`, `/usr/lib`).
- **39 distinct `.so` successfully opened** (`so-opened.txt`), in load order:
  - Wine builtins (x86_64-unix): `ntdll.so`, `ws2_32.so`, `win32u.so`, `mountmgr.so`, `avicap32.so`, `bcrypt.so`, `crypt32.so`, `winspool.so`, `winegstreamer.so`, `wineps.so`, `localspl.so`, `dnsapi.so`, `nsiproxy.so`, `winebus.so` (14)
  - System libs: `ld-musl-x86_64.so.1`, `libgcc_s.so.1`, `libz`, `libbz2`, `libfreetype`, `libfontconfig`, `libexpat`, `libpng16`, `libbrotli{dec,common}`, `libXext` (X11 probe), the gstreamer stack (`libgstreamer-1.0` + video/audio/tag/base + `libglib-2.0`/`libgobject`/`libgmodule`/`libffi`/`libpcre2`/`liborc`/`libintl`), `libudev` (25)
- `winex11.so`/`libX11.so.6` were *probed* but not found (no X in the container) — Wine continues headless. Good news for a CLI-first sotOs attempt: **X11 is optional at startup**.

## Process architecture (execve chain)

```
wineboot (sh script) → basename/dirname → /usr/bin/wine
  → /usr/bin/wine-preloader (reserves Win32 address space, MAP_FIXED)
  → spawns /usr/bin/wineserver (separate process — THE Wine "kernel")
  → wine-preloader again for C:\windows\system32\wineboot.exe
  → ... (94 clone/clone3 calls total across the tree)
```

Wine is a **multi-process system**: every Wine process talks to `wineserver` over unix-domain sockets (`socketpair`/`sendmsg`/`recvmsg` + fd-passing SCM_RIGHTS) — not optional, the first thing startup does after the preloader.

## MAP_FIXED / threads / signals / /proc

**THE Win32 address-space reservation (wine-preloader):**
```
mmap(0x10000,     1048576,    PROT_NONE, MAP_PRIVATE|MAP_FIXED|MAP_ANONYMOUS|MAP_NORESERVE) = 0x10000
mmap(0x110000,    1743716352, PROT_NONE, MAP_PRIVATE|MAP_FIXED|MAP_ANONYMOUS|MAP_NORESERVE) = 0x110000   ← 1.74 GB at 1MiB!
mmap(0x7f000000,  16711680,   PROT_NONE, MAP_PRIVATE|MAP_FIXED|MAP_ANONYMOUS|MAP_NORESERVE) = 0x7f000000
mmap(0x7ffffe000000, 33488896, PROT_NONE, MAP_PRIVATE|MAP_FIXED|MAP_ANONYMOUS|MAP_NORESERVE) = 0x7ffffe000000
```
Plus dozens of file-backed `MAP_FIXED` segment maps (the preloader manually maps `wine`, `ld-musl`, `ntdll.so`, `libgcc_s` at chosen addresses, replacing the kernel's loader).

**Threads:** 94 `clone`/`clone3` across the boot; `/proc/<pid>/task/<tid>/comm` written/read per thread (thread naming); `sched_{get,set}affinity`, `membarrier`, `tgkill` used.

**Signals (rt_sigaction installs in wineboot):** SIGSEGV ×18, SIGBUS ×18, SIGILL ×18, SIGFPE ×18, SIGTRAP ×18, SIGUSR1 ×18 (≈ per-thread re-install of the Windows exception model), plus SIGABRT/SIGINT/SIGQUIT/SIGPIPE/SIGCHLD/SIGTERM/SIGHUP/SIGALRM/SIGIO/SIGXFSZ. `sigaltstack` + `rt_sigreturn` in the set → real signal *delivery* is exercised, not just installation.

**/proc dependencies:** `readlink("/proc/self/...")`-style path resolution, `/proc/<pid>/task/<tid>/comm` (38 distinct files seen). NOTE: `/proc/self/maps` did not appear in the wineboot trace top sample but address-space introspection is implied by the preloader design.

**Natural failures (NOT sotOs gaps):** PATH-search `stat` ENOENTs, `wait4` ECHILD polls, `readlink` EINVAL on non-symlinks (musl resolves paths by readlink-ing every component), `.so` search-path ENOENTs, `TIOCGWINSZ` ENOTTY on pipes.

## Startup critical path (narrative)

1. `wine` script/launcher → **wine-preloader** re-execs itself, reserves the low Win32 address space (`0x10000`, `0x110000`+1.74GB, DOS/PE regions) with `MAP_FIXED|MAP_NORESERVE` *before* musl's ld runs, then manually maps wine + ld-musl + `ntdll.so` file-backed `MAP_FIXED`.
2. `ntdll.so` boots the Win32 personality: installs the exception-model handlers (SIGSEGV/SIGBUS/SIGILL/SIGFPE/SIGTRAP + sigaltstack), sets up TEB/PEB inside the reserved region.
3. First wineserver contact: `socketpair`/`connect` + `sendmsg`(SCM_RIGHTS); **if absent, wineboot forks/execs `wineserver`** (epoll_pwait event loop, the fd/handle authority).
4. Thread bring-up: `clone` ×94, futex, `/proc/.../comm` naming, per-thread signal re-install.
5. Real work: PE loading of `wineboot.exe`/`cmd.exe` via `open`+`pread64`+`mmap`, registry/prefix I/O (`getdents64`, `rename`, `utimensat`, xattrs).

## First conceptual wall observed

**The wine-preloader address-space reservation**: `mmap(0x110000, 1.74GB, PROT_NONE, MAP_FIXED|MAP_NORESERVE)` plus file-backed `MAP_FIXED` segment placement. sotOs `handlers_mem.c` lazy-mmap allocates from `MMAP_BASE` upward and does not honor arbitrary (especially low) `MAP_FIXED` hints — candidate Phase-3 confirmation.

Runner-up structural items (in startup order, all *before* any PE code runs):
1. `wineserver` as a second cooperating process + unix sockets with **SCM_RIGHTS fd passing** (`socketpair`/`sendmsg`/`recvmsg`).
2. The Windows exception model: per-thread SIGSEGV/SIGTRAP handlers + `sigaltstack` + **real fault → signal-handler delivery** (sotOs's fault-loop owns faults; ADR-006 forwards syscalls, not exceptions).
3. 93-syscall surface incl. epoll (`epoll_create1/ctl/pwait` at 299k calls), `eventfd2`, `timerfd_create`, xattrs (`fgetxattr`/`fsetxattr`/`fremovexattr`), `sched_*affinity`, `membarrier`, `tgkill`.
