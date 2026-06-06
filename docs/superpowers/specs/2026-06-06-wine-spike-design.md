# Wine-on-sotOs Spike — Design (de-risk L16 / v2 ladder)

## Date
2026-06-06

## Status
Approved (brainstorming) — plan pending.

## Context

After v1.4.0-labyrinth-validation the program pivots to **v2.x = compatibility-host**:
return to the Linux ABI → Wayland → Wine → Win32 ladder, reframed so compatibility is
the force-multiplier of deception (run the attacker's tooling *unmodified*, no special
cases).

In that conversation **Wine was identified as THE swamp** — Wine CLI alone demands a
large Linux-ABI surface (signals, fine `mmap`/`mprotect` semantics, threads+futex,
heavy dynamic linking, `/proc`), larger than everything before it combined. The agreed
de-risk is to **spike Wine first**, before committing the v2 ladder, so milestones are
calibrated against what Wine *actually* demands rather than estimates.

Prior art already exists in-repo:
- `docs/HORIZON.md` **L16 · Wine on LUCAS** — sub-milestones α/β/γ/δ, prereqs, and an
  estimate of "~50 syscalls extra / 8–12 weeks". This spike validates/corrects that.
- A substantial syscall surface is already implemented (`src/lucas/dispatch.c`, ~90
  syscalls: `mmap`/`mprotect`, `clone`/`fork`/`execve`/`wait4`, full signals
  `rt_sigaction`/`rt_sigprocmask`/`rt_sigreturn`/`sigaltstack`, `ptrace`, `poll`/`select`,
  `getrandom`, `rseq`, …).
- A working **dynamic linker** (N3 D1–D3; see `src/test/sotOs-hello-dyn/` +
  `src/test/sotOs-hello-ssl/`): real ld-musl 1.2.5 interpreter, lazy file-backed `mmap`,
  DT_RELR, loads real OpenSSL libcrypto. Wine on Alpine is musl-dynamic → this is the
  load path.

## Goal

NOT "make Wine run". The spike's deliverable is **a reality-checked gap report** that:
1. Confirms or corrects HORIZON's L16 estimate (syscall count + effort).
2. Identifies the **first concrete wall** empirically (on metal).
3. Recommends the v2 ladder ordering and a Wine go/no-go.

Success = the report exists, backed by (a) a real strace of Wine startup, (b) a diff
against `dispatch.c`, and (c) at least one real sotOs load attempt that reaches a
documented first wall (first ENOSYS or `faultIP`).

## Non-goals

- Making `wine hello.exe` complete (that is L16-γ, the milestone, not the spike).
- Any GUI / graphics path (CLI-first; Wayland/X11 for Wine is a later ladder rung).
- Implementing the missing syscalls (the spike *finds* them; implementing is v2 work).
- Packaging the full Alpine wine `.so` tree unless Phase 3-B clears early (see below).

## Approach — three phases

### Phase 1 — Characterize (host, Alpine container) — cheap, high-info
- podman: `alpine:3.20` + `wine` (community repo). **Pin the exact wine + musl version**
  in the report.
- Minimal target: a tiny `hello.exe` (`WriteConsoleA` + `ExitProcess`) cross-compiled,
  or Wine's own probes (`wine --version`, `wineboot`, `wine cmd /c ver`).
- `strace -f` (all syscalls, follow threads) of startup. Capture:
  - the **real syscall set + ordering**,
  - the **`.so` dependency chain** (from `openat` of `*.so`),
  - **`mmap` patterns** — especially `MAP_FIXED` at low addresses (Win32 address space),
  - `clone`/thread count, signal setup, `/proc` reads, first failures.
- Deliverable: syscall histogram + `.so` list + "startup critical path".

### Phase 2 — Diff against sotOs (repo) — cheap
- Enumerate implemented syscalls from `src/lucas/dispatch.c` (+ the no-op and ENOSYS
  sets) and the handlers.
- Diff vs the Phase-1 set → **gap table**: `{syscall, needed-at-startup?, sotOs status
  (impl / no-op / ENOSYS / missing), implementation difficulty}`.
- Cross-check against HORIZON L16's ~50 list — confirm/correct.

### Phase 3 — Load attempt (sotOs) — expensive, BOUNDED
- Approach **B (minimal) first**: pack only the `wine` loader ELF + ld-musl, attempt a
  spawn, find the first missing-`.so` / first ENOSYS / first `faultIP`. Mirror the D2/D3
  lazy file-backed mmap packing pattern (`src/CMakeLists.txt` sysroot/binstore entries,
  `src/test/sotOs-hello-ssl/` precedent).
- Escalate to **A (full `.so` tree via lazy mmap)** only if B clears early.
- Bounded to a small number of boot iterations — we want the **first wall**, not a
  working Wine.

> Honest note: Phase 1 likely already reveals the first *conceptual* wall (something in
> Wine's `mmap`/futex/threads model sotOs cannot do) before the full pack is needed.
> Phase 3 confirms it on metal.

## Output

`docs/superpowers/specs/2026-06-06-wine-spike-gap-report.md` — the recalibrated L16
estimate, the first wall, the recommended v2 ladder ordering, and the Wine go/no-go.

## Constraints / environment

- Build/boot via the existing sotOs flow; **do not clobber a running operator QEMU**
  (it holds the `build/images/sotfs.img` write-lock). Use `just run-headless`/`run-churn`
  (they don't `pkill`), never `just run`/`run-tpm`; gate every boot on
  `pgrep -af qemu-system-x86_64`. At spike start no QEMU was running.
- Judge sotOs boots by **regression-delta vs parent**, not exit-0 — deep boot gates do
  not fire in this sandbox.
- Prebuilt `*.bin` fixtures need `git add -f`; `just build` won't rebuild committed
  fixtures (rebuild with the fixture Makefile).
- `LC_ALL=C grep -a` the serial (UTF-8 locale + truncated multibyte → empty greps).

## Risks

- Alpine wine is the "new WoW64" architecture — a large dynamic binary set; the full
  pack (Phase 3-A) may be infeasible in the static allocman → that is itself a finding.
- Wine reserves the low Win32 address space with `MAP_FIXED`; sotOs's mmap base layout
  (`MMAP_BASE`, D3 lazy regions, SHM bases) may collide → likely first wall.
- Wine installs its own SIGSEGV handler for the Windows exception model; sotOs's
  fault-loop owns faults → a structural mismatch, not just a missing syscall.
