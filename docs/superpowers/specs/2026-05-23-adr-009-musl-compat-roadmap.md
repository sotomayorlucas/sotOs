# ADR-009 · musl Compatibility Roadmap (MS-M1..MS-M5)

## Date
2026-05-23

## Status
Accepted · 2026-05-23

## Context

LUCAS · the Linux User Compatibility Adapter for seL4 · exists to run unmodified Linux binaries on top of sotOs without recompilation.  The dominant production libc on small static-friendly distributions (Alpine, OpenWrt, the official musl test corpus) is **musl**, and the historical scaffolding inside `src/lucas/` has accreted musl-specific glue piecewise across v0.5 → v0.7 without a written contract describing the end-state.

A user-supplied milestone breakdown (MS-M1 → MS-M5) crystallized during the 2026-05-23 session and aligned with what was already partially shipped in v0.6, v0.7, and the in-flight L11-β-2 push.  Concretely:

- v0.6 landed ~50 syscall handlers in `src/lucas/handlers_*.c`, covering most of the static POSIX surface that musl actually exercises during a typical `sed`/`awk`/`tar`/`busybox` invocation.
- v0.7 added the `lucas_sys_clone` → `lucas_thread_clone` path in `src/lucas/threading.c`, which issues `seL4_TCB_Configure` against the parent's vspace and calls `seL4_TCB_SetTLSBase`, giving us spec-compliant `CLONE_VM | CLONE_THREAD` semantics.  The Python interpreter's pthread bring-up still hadn't been end-to-end verified.
- L11-β-2 brought `lucas_sys_arch_prctl` (`src/lucas/handlers_proc.c:75-95`) inline with a direct `seL4_TCB_SetTLSBase`, which was simpler and correct compared to the IPC-delegated design originally sketched.

Without a written roadmap, the next batches of work (PT_INTERP scaffold, auxv enrichment, `/lib` mount, MAP_PRIVATE file-backed mmap) risk drifting · and reviewers can't tell which deferred items are intentional vs. forgotten.  ADR-009 fixes the contract.

## Decision

We formalize the five musl-compat milestones as **MS-M1 through MS-M5**, with the following status matrix as of v0.8 + L11-β-2:

| Milestone | Phase | Status | Mechanism |
|---|---|---|---|
| **MS-M1** | Static POSIX | **mostly done** · 22 syscalls fully real, 25 plausible stubs, 0 MISS in the smoke corpus.  Remaining tar gaps: `fchmod` / `fchown` / `utimensat` / `mknod` (closing in U1 of this batch). | `src/lucas/handlers_fs.c` + `handlers_proc.c` · 50+ syscalls |
| **MS-M2** | Threading | **implemented, untested** · `lucas_sys_clone` dispatches to `lucas_thread_clone`, which issues `seL4_TCB_Configure` with the parent's vspace + `seL4_TCB_SetTLSBase`.  End-to-end verification via the U2 pthread fixture in this batch. | `src/lucas/threading.c` + futex shims in `handlers_python.c` |
| **MS-M3** | Dynamic ELF | **scaffold only** · `PT_INTERP` detection lands in U3 (`src/lucas/elf_loader.c`).  auxv slots `AT_BASE` / `AT_PHDR` / `AT_ENTRY` land in U4 (`src/lucas/stack_setup.c`).  Full ld-musl integration is multi-batch follow-up. | `elf_loader.c` PT_INTERP path capture + `stack_setup.c` auxv |
| **MS-M4** | arch_prctl FS_BASE | **done** · `lucas_sys_arch_prctl` at `src/lucas/handlers_proc.c:75-95` calls `seL4_TCB_SetTLSBase` directly.  The original spec proposed delegating via an IPC roundtrip; the direct seL4 call is cleaner and works. | `seL4_TCB_SetTLSBase` · no IPC required |
| **MS-M5** | Dynamic shared VFS | **partial** · `/lib` mount + `ld-musl-x86_64.so.1` placeholder land in U6.  File-backed `mmap` with `MAP_PRIVATE` lands in U5 (`handlers_mem.c`).  Real musl `.so` binaries (`ld-musl` + `libc.so`) deferred · PIC rebuild required. | `vfs.c` + `backends_static.c` + `handlers_mem.c` |

The matrix is the contract.  Future batches MUST cite the milestone they are advancing.

## Consequences

**Already done in v0.6 + v0.7 + L11-β-2 (NOT in this batch):**
- MS-M1 (mostly · 50+ syscalls)
- MS-M2 implementation (threading.c)
- MS-M4 (arch_prctl direct)

**This batch closes (U1..U8):**
- MS-M1 tar gaps · `fchmod` / `fchown` / `utimensat` / `mknod` (U1)
- MS-M2 verification · pthread end-to-end fixture (U2)
- MS-M3 scaffold · PT_INTERP detect (U3) + auxv slots (U4)
- MS-M5 partial · MAP_PRIVATE file-backed mmap (U5) + `/lib` mount + ld-musl placeholder (U6)
- Documentation · this ADR (U7) + smoke wiring (U8)

**Multi-batch follow-up (out of scope for this batch):**
- MS-M3 full · actual ld-musl runtime · loader-on-loader bring-up
- MS-M5 full · real `.so` files staged under `/lib` · requires PIC libc build
- Dynamic frame allocator (kernel-level refactor) · prerequisite for large dynamic-binary mmap budgets · separate ADR when scoped

**What this enables when this batch ships:**
- Most **static** musl binaries execute out of the box: `sed`, `awk`, `tar` (after U1), `busybox-static`, Python core (after U2 verifies pthread).
- **Dynamic** binaries (Alpine packages, `busybox-dynamic`, anything `ldd`-able) still don't work · they require MS-M3 full + MS-M5 full + the dynamic frame allocator.

**What this does NOT do:**
- It does not commit to glibc compatibility (see Alternatives).
- It does not enable Wine, Wayland clients, or anything pulling shared libraries · those are downstream of MS-M3 full.

## Alternatives considered

- **Pivot to glibc / GNU userspace**: rejected.  glibc is significantly larger, has more nonstandard NSS / NIS / locale entry points, and Alpine's ecosystem (our primary target for static binaries) is musl-native.  Our existing musl integration is also deep enough that a pivot would discard months of handler work.
- **Stay static forever · skip MS-M3 and MS-M5**: rejected.  Downstream LUCAS milestones (L12 Wayland client, L16 Wine bring-up) require shared-library loading.  Deferring dynamic forever would block those.
- **Use a different libc · newlib, picolibc**: rejected.  Neither has a package ecosystem comparable to Alpine.  newlib targets embedded baremetal; picolibc is even smaller.  Neither buys us a useful binary corpus.
- **IPC-delegated `arch_prctl` (the original MS-M4 design)**: rejected during L11-β-2.  Direct `seL4_TCB_SetTLSBase` from inside the syscall handler is faster, simpler, and avoids a roundtrip for a per-thread bring-up operation.

## References

- Operator spec authored 2026-05-23 (this session) · MS-M1..MS-M5 breakdown
- ADR-007 · Path D · sibling-spawn (the cleanest ADR template in the repo · format followed here)
- ADR-008 · NBSend over Call (orch concurrency · adjacent runtime concern)
- Code paths:
  - `src/lucas/elf_loader.c` · PT_INTERP detection (MS-M3 scaffold)
  - `src/lucas/stack_setup.c` · auxv slots (MS-M3 scaffold)
  - `src/lucas/threading.c` · `lucas_thread_clone` (MS-M2 impl)
  - `src/lucas/handlers_mem.c` · MAP_PRIVATE file-backed mmap (MS-M5 partial)
  - `src/lucas/handlers_proc.c:75-95` · `lucas_sys_arch_prctl` (MS-M4 done)
  - `src/lucas/handlers_fs.c` · static POSIX syscalls (MS-M1)
- Prereqs for MS-M3 full / MS-M5 full: dynamic frame allocator (kernel-level refactor · separate ADR when scoped)
