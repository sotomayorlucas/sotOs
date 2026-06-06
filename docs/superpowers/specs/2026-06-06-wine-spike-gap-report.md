# Wine-on-sotOs Spike — Gap Report

## Date
2026-06-06

## TL;DR
- First wall: `wine: could not load ntdll.so ... No such file or directory` —
  Wine's own launcher ran on sotOs (N3 linker + musl TLS init + launcher code
  all executed) and died gracefully on the **missing Wine `.so` tree**, because
  sotOs's `/lib` is a zero-byte placeholder scaffold, not a real-file backend.
- HORIZON L16 estimate (~50 syscalls / 8–12 weeks): **RECALIBRATED to 5
  syscalls (3 trivial, 1 moderate, 1 avoidable) + 5 structural items / ~4–8
  weeks**, dominated by a real-file VFS backend + the MAP_FIXED address-space
  model + fault→signal delivery — NOT by syscall count.
- Wine go/no-go: **GO-after-prereq** — the gating prerequisite is a real
  file-backed VFS for the Wine/host `.so` tree (39 libs needed at startup, 138
  paths probed), which is also the single highest-leverage item for the whole
  v2 "host-usable" ladder, Wine or no Wine.

## Method
- Phase 1: `strace -f` of `wine --version` / `wineboot --init` / `wine cmd /c
  ver` on alpine:3.20 (wine-9.0-r0, musl-1.2.5-r3, podman rootless). 2.3M-line
  wineboot trace; `wine cmd /c ver` completed for real (`Microsoft Windows
  10.0.19043`). See `2026-06-06-wine-spike-artifacts/phase1-host-characterization.md`.
- Phase 2: diff of the 93-syscall union vs `src/lucas/dispatch.c` via
  `scripts/wine-spike/phase2-diff.py`. See `…/phase2-gap-table.md`.
- Phase 3: bounded load attempt, Approach B only (pack the 14 KB `wine.bin`
  launcher + reuse the already-packed `ld-musl-x86_64.so.1`); Approach A
  deliberately NOT escalated (blocked by a structural VFS gap, not a packing
  gap). See `…/phase3-load-attempt.md`.

## The gap (recalibrated)
- Wine startup needs **93 distinct syscalls**; sotOs already implements **88**,
  no-ops **0**, gaps **5**.
- Of the 5 gaps, **3 are trivial** (`fremovexattr` → -ENODATA stub, `pwrite64`
  → symmetric to impl'd `pread64`, `sched_setaffinity` → no-op 0 on a
  single-vCPU sotbox), **1 moderate** (`timerfd_create` — same fd-sink pattern
  as the impl'd `eventfd2`/`epoll_*` + a deadline), **1 structural but
  avoidable** (`set_thread_area` — WoW64 32-bit TLS GDT setup; a 64-bit-only
  prefix avoids it entirely).
- `wine --version` uses NONE of the 5 → the pure loader path is, on paper,
  already inside the implemented surface. Phase 3 confirmed this on metal.
- ZERO of HORIZON's predicted L16 stub list (`io_uring_*`, `clone3`, `openat2`,
  `ptrace`, `process_vm_*`, `userfaultfd`, `epoll_pwait2`, `futex_waitv`,
  `seccomp`, `personality`, `pidfd_*`, …) appears in any startup trace —
  wine-9.0/musl uses none of it at startup.
- Structural items (the real cost, beyond syscall count, in the order they
  bite):
  1. **Real-file VFS backend for the `.so` tree** (THE first wall on metal).
     `/lib` today is the MS-M5 zero-byte placeholder
     (`src/lucas/backends_static.c:106`, `src/lucas/vfs.c:143`). Wine resolves
     `/usr/lib/wine/x86_64-unix/*.so` + 25 host libs via filesystem open, not
     via the binstore-INTERP path the N3 linker uses. 39 libs needed, 138 paths
     probed.
  2. **MAP_FIXED address-space model** (first structural symptom on metal,
     pre-wall). Observed: `vspace_reserve_range_at failed at 0x180000000` (the
     Win64 ntdll image base; Wine tolerated it at this stage). The full
     wine-preloader does `mmap(0x110000, 1.74GB, PROT_NONE,
     MAP_FIXED|MAP_NORESERVE)` + low reservations at `0x10000`/`0x7f000000` —
     `handlers_mem.c` allocates from MMAP_BASE upward and honors neither
     arbitrary low MAP_FIXED nor reserve-without-backing at that scale. Also:
     musl's loader maps every `.so` segment MAP_FIXED *inside a prior
     reservation* — N3's lazy file-backed mmap must honor that for any dynamic
     load beyond the interpreter.
  3. **Win32 exception model = fault→signal delivery.** wineboot installs
     SIGSEGV/SIGBUS/SIGILL/SIGFPE/SIGTRAP ×18 each + `sigaltstack`, and
     *expects to receive its own faults*. sotOs's fault-loop owns VMFaults as
     containment input; delivering synchronous faults back into the sotbox as
     signals is new mechanism (ADR-006 forwards syscalls, not exceptions).
  4. **wineserver multi-process architecture.** Every Wine process talks to
     wineserver over unix sockets with SCM_RIGHTS fd passing
     (`socketpair`/`sendmsg`/`recvmsg`) — first thing after the preloader, not
     optional. `sendmsg`/`recvmsg` are impl; SCM_RIGHTS fidelity is unverified.
  5. **Thread-scale /proc fidelity.** 94 `clone` calls in wineboot;
     `/proc/<pid>/task/<tid>/comm` read/written per thread (38 distinct paths),
     `tgkill` cross-thread. The clone/futex path is impl (CPython precedent);
     per-thread /proc is thinner.

## First wall (empirical, on metal)

```
│guest:1│ wine: could not load ntdll.so: Error loading shared library
         /bin/../lib/wine/x86_64-unix/ntdll.so: No such file or directory
```

Reached AFTER the loader did real work — the strongest-possible positive signal
short of Wine running:
1. `spawn_load_elf("wine.bin")` from binstore (14248 B, PIE/DYN, interp
   `/lib/ld-musl-x86_64.so.1`).
2. The N3 dynamic linker resolved + loaded ld-musl (4 segs at `0x140000000`,
   control to `entry=0x140062a62`).
3. musl `__init_tls` ran (`arch_prctl SET_FS`); the launcher executed.
4. Non-fatal structural symptom: `sys_mmap: vspace_reserve_range_at failed at
   0x180000000` (Win64 ntdll image base) — Wine tolerated it.
5. Fatal wall: missing `ntdll.so` → Wine's own graceful error → clean
   `exit_group(1)`, arena revoked, zero abnormal faults in the spawn window.

## Recalibrated L16 estimate
- Syscalls: **was ~50+ → now 5** (and only 1 moderate; 1 avoidable via
  64-bit-only config). The HORIZON appendix list was a 10× overestimate —
  the L11/Doom/SDL2/busybox/CPython arcs already landed the real surface.
- Effort: **was 8–12 wk → now ~4–8 wk**, dominated by the structural items
  (real-file VFS ≈ the new α, MAP_FIXED vspace model, fault→signal delivery)
  not raw syscall count. The syscall leg alone is ~days.
- Sub-milestone re-ordering (vs HORIZON L16 α/β/γ/δ):
  - **α (was: static Wine build `--without-x`) → REPLACE**: alpine's *dynamic*
    wine-9.0 already boots through N3 on sotOs; a static build fights Wine's
    architecture (preloader + dlopen'd builtin tree) for no measured benefit.
    New α = real-file VFS backend serving the 39-lib tree + MAP_FIXED-within-
    reservation in the N3 lazy-mmap path.
  - **β (was: ~50 stubs) → SHRINK to the 5-handler patch** (+SCM_RIGHTS
    verification). Days, not weeks.
  - **γ (first Win32 hello) → ADD prereqs**: low-address MAP_FIXED reservations
    + fault→signal delivery land here, *before* PE code runs.
  - **δ (attacker-emu fixture) unchanged.**
  - X11 confirmed optional at startup (winex11/libX11 probed, absent, Wine
    continues headless) → the graphics rung stays AFTER γ, as planned.

## Recommended v2 ladder ordering
1. **Real-file VFS backend** (`/usr/lib`, `/lib` serving actual bytes) — gates
   Wine AND every dynamically-linked Linux binary; the single
   highest-leverage v2 item. Do this first regardless of Wine.
2. **MAP_FIXED honoring** in the N3/lazy-mmap path (within-reservation first,
   then arbitrary low reservations + PROT_NONE NORESERVE at GB scale).
3. **5-syscall patch** (`fremovexattr`, `pwrite64`, `sched_setaffinity`,
   `timerfd_create`; skip `set_thread_area` via 64-bit-only) — cheap, do
   opportunistically.
4. **Re-run this spike's Phase 3** (same scaffold) → expect `wine --version`
   to print. That is the new L16-α exit criterion.
5. **fault→signal delivery + wineserver SCM_RIGHTS** — only then attempt
   wineboot/PE execution (γ).

## Wine go/no-go
- **GO-after-prereq.** The prerequisite is the real-file VFS backend (item 1
  above) — without it no escalation is even measurable; with it, the next wall
  is predicted to be MAP_FIXED (item 2), already characterized here. No
  evidence of any wall that contradicts Wine-on-sotOs feasibility; every layer
  that could run, ran.

## Limits / honesty
- Scaled host strace (3 probes, startup-only; a real PE doing Win32 work will
  widen the set — e.g. `msync`, inotify watchers).
- alpine wine-9.0 is a musl build calling `open`/`stat` (not
  `openat`/`newfstatat`); a glibc Wine shifts some names.
- sotOs judged by regression-delta vs parent boot, not a green gate (deep boot
  gates don't fire in this sandbox).
- Approach B only; the 138-lib tree was NOT packed (Approach A = a feature,
  not a measurement — see phase3 escalation decision).
- SCM_RIGHTS fd-passing fidelity and fault→signal delivery are *predicted*
  walls (characterized on host, not yet hit on metal — the VFS wall masks
  them).
