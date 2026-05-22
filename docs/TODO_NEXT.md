# sotOs · next TODO list

> Generated 2026-05-22 after killer-feature L1-L8 complete.  Order = priority/feasibility per the "sensible movements" review.

## Tier A · "fix what's tight, ship what's almost there" (autonomous-feasible)

### A1. Allocman pool dynamic alloc (post-L8 cleanup)
- **What:** orch's `ORCH_ALLOCMAN_POOL_BYTES` is a static 256 KiB BSS array.  Bumping it bloats orch's binary (root can't load it).  Solution: bootstrap allocman with a tiny initial pool, then add a frame-backed pool extension carved from delegated untypeds at runtime.
- **Demo:** single QEMU boot exercises all L1-L8 milestone signatures (currently L2 + L3b demos get truncated by pool exhaustion).
- **Estimate:** 1-2 dispatches.

### A2. L4-Phase-B · console driver for sotShell
- **What:** sotShell currently auto-runs `sotinfo` once and suspends.  Add an actual interactive read loop: poll serial 0x3F8 line-status, accumulate bytes into a line buffer, parse first word as command, dispatch.  Commands: `sotinfo`, `list`, `kill <pid>`, `promote <pid> <tier>`, `quit`.
- **Demo:** type `sotinfo` + Enter at the QEMU console, see the table; type `promote 1 1` to ghost-mode an active sotBox at runtime.
- **Estimate:** 2-3 dispatches.

### A3. L6-Phase-B · sentinel process + runtime tier promotion
- **What:** Add `sotOs-sentinel` as a separate process.  Orch streams per-syscall events to sentinel via a notification + shared ring buffer.  Sentinel evaluates rules (e.g. "write to /etc/passwd by non-root pid → promote tier 1").  Sentinel sends `ORCH_OP_PROMOTE_TIER` back to orch.  Orch's fault loop polls a control queue between Recv calls.
- **Demo:** A sotBox writes /etc/passwd; sentinel detects, promotes to Tier 1; subsequent writes silenced.
- **Estimate:** 4-5 dispatches.

### A4. L7-Phase-B · shadow STO server (real cap swap)
- **What:** Spawn a second STO server process (`sotOs-sto-shadow`) with its own state.  Each sotBox holds an STO cap; tier promotion to 2 swaps the cap from real → shadow.  Currently L7-minimal swaps content tables in static_vfs; this extends to actual STO_File when sotFS exists.
- **Demo:** Tier 2 sotBox's STO operations go to shadow server; real STO state never touched.
- **Estimate:** 4-6 dispatches.  Bigger than A3 because it needs sotFS scaffolding (post-killer-feature work).
- **Status:** deferred · revisit once A3 lands and sotFS planning starts.

## Tier B · "new horizons" (per Lucas's vote 2026-05-22)

### B1. L9 · True concurrency
- **What:** Multi-threaded orch (one thread per active sotBox's fault loop, OR a single thread with epoll-style multiplexing on multiple EPs).  Multi-CPU seL4 kernel (`KernelMaxNumNodes = 2+`).  Demo: 4 sotBoxes computing simultaneously, all log progress concurrently.
- **Risk:** seL4 SMP support is well-tested but our cap-delegation and sotbox_table assume single-CPU.  Locking story needs designing.

### B2. L10 · Interactive terminal apps (nano / vim)
- **What:** Implement a pty layer: when a sotBox opens /dev/ptmx + grants /dev/pts/N to a child, LUCAS routes bytes between them via an in-orch ring buffer.  termios state machine (raw mode, canonical mode).  SIGWINCH delivery when console size changes.  Curses-compatible line discipline.
- **Demo:** `busybox nano /tmp/test.txt`, edit, save, exit.  Or `busybox vi`.  These exercise nearly all the L3/L5 features at once + terminal-specific bits.
- **Note:** busybox has nano + vi applets compiled in.

### B3. L11 · Python on LUCAS
- **What:** Static-built CPython 3 needs: AF_UNIX sockets (orch-internal), threading (clone(CLONE_VM | CLONE_FILES | CLONE_FS | CLONE_SIGHAND)), futex (FUTEX_WAIT/WAKE), getrandom, epoll/poll, sigaltstack, statfs, getdents64 with newer flags.  We have a chunk of these already.
- **Demo:** `python3 -c 'import sys; print(sys.version); print(2+2)'` runs; later `python3 helloworld.py`.
- **Status:** static-built Python is hard to come by · may need to build from upstream.

### B4. L12-L14 · sotBox Gráfico (Wayland)
- See spec §12.5 for the architecture sketch.  Major.

### B5. L15 · sotBoot · TPM measured boot
- **What:** Use TPM PCR extension to attest the boot chain.  GRUB → kernel → root → orch all measured.  sotShell `sotinfo` shows attested hash chain.  Optional: sealed sotBox capabilities (only release a cap if TPM quote matches).
- **Risk:** seL4 has no TPM driver out of the box.  We'd need to write one.  Big.

### B6. L16 · Wine on LUCAS
- **What:** Wine itself is a Linux ABI binary that emulates the Win32 API.  If LUCAS supports enough of the Linux ABI (sockets, threading, mmap, signals, ptrace?), Wine should run.  Demo: a static-Windows hello.exe runs inside a Wine-inside-sotBox.
- **Risk:** Wine pulls in a lot of Linux features we haven't done.  Realistically L10 + L11 + L9 are prerequisites.

## Autonomous-execution plan (this session)

Order:
1. **A1** (allocman dynamic pool) · attempt.
2. **A2** (interactive console) · attempt if A1 lands clean.
3. **A3** (sentinel) · attempt if A2 lands clean, otherwise stop.

A4 (shadow STO real), B1-B6 deferred to future sessions with strategic direction.

Stop at any regression that breaks the L1-L8 14/14 smoke baseline.
