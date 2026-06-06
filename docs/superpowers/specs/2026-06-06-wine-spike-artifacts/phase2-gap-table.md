# Phase 2 — sotOs Gap Table (Wine startup vs dispatch.c)

## Summary
- Wine needed: **93 distinct syscalls** (union of `wine --version` / `wineboot --init` / `wine cmd /c ver` straces, wine-9.0-r0 + musl-1.2.5-r3 on alpine:3.20 — see phase1-host-characterization.md).
- sotOs status: **impl=88, no-op=0, ENOSYS/missing=5**.
- HORIZON L16 predicted ~50+ extra stubs / 8–12 weeks (docs/HORIZON.md L16 §Prerequisites line 323 + appendix lines 1048–1050).
- **Measured reality: 5 gaps, of which 3 are trivial.** ZERO of HORIZON's predicted L16 stub list (`ptrace`, `process_vm_*`, `userfaultfd`, `io_uring_*`, `clone3`, `openat2`, `epoll_pwait2`, `futex_waitv`, `seccomp`, `personality`, `pidfd_*`, `kcmp`, `mincore`, `msync`, `inotify_*`) appears in any of the three startup traces.
- Tooling: `scripts/wine-spike/phase2-diff.py src/lucas/dispatch.c /tmp/wine-spike/syscall-set.txt` (case-label token is `LX_SYS_<name>`; safe_noop[] at dispatch.c:318).

## Gap table — the 5 gaps (annotated)

| syscall | needed-at-startup? | sotOs status | difficulty | notes |
|---------|--------------------|--------------|------------|-------|
| `fremovexattr` | wineboot/cmdver only (151×; not `wine --version`) | ENOSYS | **trivial** | Wine clears `user.DOSATTRIB` per file during prefix bootstrap; real kernel returns ENODATA anyway → a stub returning -ENODATA is byte-honest. `fgetxattr`/`fsetxattr` already impl. |
| `pwrite64` | wineboot/cmdver only (2×) | ENOSYS | **trivial** | wineserver writes 1 byte into its tmpmap files. `pread64` already impl — symmetric handler. |
| `sched_setaffinity` | wineboot/cmdver only (75×) | ENOSYS | **trivial no-op** | Wine pins server/worker threads; returning 0 is valid on a single-vCPU sotbox (`sched_getaffinity` already impl). Candidate for `safe_noop[]`. |
| `set_thread_area` | wineboot/cmdver only (4×) | ENOSYS | **structural (avoidable)** | `seg_32bit=1 base=0x7ffc2000` — this is WoW64 32-bit TLS segment setup (GDT entry). Only needed for 32-bit prefix parts; a 64-bit-only Wine config avoids it. Honoring it for real needs kernel-level GDT support. |
| `timerfd_create` | wineboot/cmdver only (1×) | ENOSYS | **moderate** | Wine's event loop timer. `epoll_*`/`eventfd2` already impl; a timerfd is the same fd-sink pattern + a deadline. |

`wine --version` uses NONE of the 5 gaps → the pure loader path is, on paper, already inside the implemented surface.

## Implemented rows (88)

| syscall | needed-at-startup? | sotOs status | difficulty | notes |
|---------|--------------------|--------------|------------|-------|
| accept | yes | impl | — | |
| access | yes | impl | — | |
| arch_prctl | yes | impl | — | |
| bind | yes | impl | — | |
| brk | yes | impl | — | |
| chdir | yes | impl | — | |
| chmod | yes | impl | — | |
| clock_getres | yes | impl | — | |
| clone | yes | impl | — | |
| close | yes | impl | — | |
| connect | yes | impl | — | |
| dup | yes | impl | — | |
| dup2 | yes | impl | — | |
| epoll_create1 | yes | impl | — | |
| epoll_ctl | yes | impl | — | |
| epoll_pwait | yes | impl | — | |
| eventfd2 | yes | impl | — | |
| execve | yes | impl | — | |
| exit | yes | impl | — | |
| exit_group | yes | impl | — | |
| fchdir | yes | impl | — | |
| fchmod | yes | impl | — | |
| fcntl | yes | impl | — | |
| fgetxattr | yes | impl | — | |
| fork | yes | impl | — | |
| fsetxattr | yes | impl | — | |
| fstat | yes | impl | — | |
| fstatfs | yes | impl | — | |
| ftruncate | yes | impl | — | |
| futex | yes | impl | — | |
| getcwd | yes | impl | — | |
| getdents64 | yes | impl | — | |
| geteuid | yes | impl | — | |
| getpid | yes | impl | — | |
| getppid | yes | impl | — | |
| getrandom | yes | impl | — | |
| getsockname | yes | impl | — | |
| gettid | yes | impl | — | |
| getuid | yes | impl | — | |
| getxattr | yes | impl | — | |
| ioctl | yes | impl | — | |
| kill | yes | impl | — | |
| listen | yes | impl | — | |
| lseek | yes | impl | — | |
| lstat | yes | impl | — | |
| membarrier | yes | impl | — | |
| mkdir | yes | impl | — | |
| mmap | yes | impl | — | |
| mprotect | yes | impl | — | |
| munmap | yes | impl | — | |
| open | yes | impl | — | |
| pipe | yes | impl | — | |
| pipe2 | yes | impl | — | |
| poll | yes | impl | — | |
| prctl | yes | impl | — | |
| pread64 | yes | impl | — | |
| prlimit64 | yes | impl | — | |
| read | yes | impl | — | |
| readlink | yes | impl | — | |
| readv | yes | impl | — | |
| recvfrom | yes | impl | — | |
| recvmsg | yes | impl | — | |
| rename | yes | impl | — | |
| rt_sigaction | yes | impl | — | |
| rt_sigprocmask | yes | impl | — | |
| rt_sigreturn | yes | impl | — | |
| sched_getaffinity | yes | impl | — | |
| sched_yield | yes | impl | — | |
| select | yes | impl | — | |
| sendmsg | yes | impl | — | |
| set_tid_address | yes | impl | — | |
| setsid | yes | impl | — | |
| setsockopt | yes | impl | — | |
| shutdown | yes | impl | — | |
| sigaltstack | yes | impl | — | |
| socket | yes | impl | — | |
| socketpair | yes | impl | — | |
| stat | yes | impl | — | |
| symlink | yes | impl | — | |
| sysinfo | yes | impl | — | |
| tgkill | yes | impl | — | |
| umask | yes | impl | — | |
| uname | yes | impl | — | |
| unlink | yes | impl | — | |
| utimensat | yes | impl | — | |
| wait4 | yes | impl | — | |
| write | yes | impl | — | |
| writev | yes | impl | — | |

## Structural mismatches (not just missing syscalls)

These are the real L16 cost — none shows up as an ENOSYS row:

1. **MAP_FIXED low Win32 address-space reservation.** wineboot does `mmap(0x10000, 1MiB, PROT_NONE, MAP_FIXED|MAP_NORESERVE)`, `mmap(0x110000, ~1.66GiB, PROT_NONE, MAP_FIXED|MAP_NORESERVE)`, `mmap(0x7f000000, 16MiB, …)`, `mmap(0x7ffffe000000, 32MiB, …)` — reserving the Windows address layout. sotOs `handlers_mem.c` lays mmaps out from MMAP_BASE and does not honor arbitrary low MAP_FIXED; the giant PROT_NONE NORESERVE reservation also stresses the arena/page-table model (reserve-without-backing).
2. **MAP_FIXED file-backed segment mapping is the loader's default.** musl's loader maps EVERY `.so` segment with MAP_FIXED inside a reserved range (ntdll.so, libgcc_s.so.1, ld-musl itself — see startup-notes.txt). The N3 lazy file-backed mmap path must honor MAP_FIXED-within-prior-reservation for the load to even begin.
3. **Wine's Win32 exception model = SIGSEGV/SIGTRAP/SIGBUS/SIGILL/SIGFPE handlers (18 installs each) + sigaltstack.** Wine expects to RECEIVE and HANDLE its own faults; sotOs's fault-loop owns faults and treats a VMFault as containment input. Delivering synchronous faults back into the sotbox as signals is a structural piece (rt_sigaction is impl, but fault→signal delivery fidelity is the question).
4. **Threads at scale: 94 clone() calls in wineboot.** The clone/futex path is impl (CPython precedent), but Wine also reads `/proc/<pid>/task/<tid>/comm` (thread naming — 38 distinct paths) and uses `tgkill` across threads; `/proc` fidelity for *threads* is thinner than for processes.
5. **Multi-process bring-up.** wineboot spawns wineserver + services; the trace shows execve/fork/wait4/socketpair/sendmsg(SCM_RIGHTS?) coordination — fd-passing over unix sockets is the wineserver protocol's backbone (sendmsg/recvmsg impl; SCM_RIGHTS fidelity unverified).

## HORIZON L16 cross-check

- **Predicted-but-already-impl:** the entire L11 carryover (clone/futex/epoll/poll/sigaltstack/statfs/getdents64/ftruncate/ioctl/sched_getaffinity/tgkill/pread64/readv/writev…) — landed during L11/Doom/SDL2/busybox arcs.
- **Predicted-and-confirmed-gap:** `sched_setaffinity` (in the L11 appendix list), `pwrite64` (ditto). That's it — 2 of the predicted list.
- **Not-predicted-but-gap (NEW):** `fremovexattr`, `set_thread_area` (WoW64), `timerfd_create`.
- **Predicted-and-NOT-seen (overestimate):** all of the L16 appendix (~50+): io_uring_*, clone3, openat2, ptrace, process_vm_*, userfaultfd, epoll_pwait2, futex_waitv, landlock_*, seccomp, personality, pidfd_*, kcmp, mincore, msync, mlockall, inotify_* — wine-9.0/musl uses none at startup.
- **Verdict on "~50 stubs / 8–12 weeks": TOO HIGH on syscall count (50+ → 5, only 1 moderate), but the count was never the real cost.** The real cost is the 5 structural mismatches above (MAP_FIXED address-space model, fault→signal delivery, /proc thread fidelity, wineserver multi-process fd-passing). Effort re-estimate belongs to the gap report after Phase 3 confirms which wall bites first on metal.

## Caveats
- alpine wine-9.0 is a musl build that calls `open`/`stat` (not `openat`/`newfstatat`) — a glibc Wine would shift some names.
- Startup-only surface: a real PE running real Win32 work (γ/δ) will widen the set (e.g. `msync`, inotify for file watchers). The spike scope is startup.
- `safe_noop[]` membership produced 0 rows because none of the 7 safe-noop syscalls appear in Wine's startup set.
