# Linux-ABI Interactive Shell — Design Spec

> sotOs · Arc: "interactive busybox honey shell under LUCAS / seL4↔Linux syscall-ABI
> collision fix". Parent: main = v0.81.0-arena-cslot-reclaim. Branch: `linux-abi-shell`.
> Builds on the deferred WIP in branch `interactive-honey-shell`. See [[project_interactive_shell]].

## Goal

A fully working **interactive `busybox sh -i` honey shell** over the serial console at Tier-2
(prompt → typed input → honey reads → clean `exit`), by fixing the **seL4/Linux syscall-ABI
collision** at the kernel level (the central blocker) and completing the interactive session.

The arena cslot-reclaim prerequisite already shipped (v0.81.0). The interactive plumbing
(read-park, console flush, `bbsh` launcher, job-control fix) exists as WIP on the
`interactive-honey-shell` branch; this arc rehydrates it on top of the kernel fix.

## The central problem (root-caused)

On x86_64 seL4, `c_handle_syscall(cptr, msgInfo, syscall)` takes the syscall selector from
**RDX** (`traps.S`: `push %rdx # save RDX (syscall number)`). A Linux syscall whose 3rd arg
(rdx) lands in seL4's negative selector range collides: `poll(fds, nfds, timeout=-1)` →
rdx = -1 = `seL4_SysCall` → `c_handle_syscall` takes the `CONFIG_FASTPATH` `fastpath_call(cptr,…)`
branch with cptr = rdi = the pollfds pointer as the "capability" → invalid cap → CapFault →
SIGSEGV. busybox's interactive ash hits this on its blocking input poll.

Post-collision thread/stack state cannot be reliably reconstructed in userspace (the deferred
WIP's CapFault→syscall reinterpret popped a `0xffffffff` return address). The clean fix is at
the kernel: stop the collision from happening.

## Architecture — the kernel fix (ADR-006)

A per-TCB flag marks LUCAS-managed (Linux) threads; the kernel routes their syscalls
**unconditionally** to `handleUnknownSyscall`, bypassing both the seL4 fastpath and the
seL4-syscall dispatch. LUCAS already services UnknownSyscall (and the ADR-005 patch already
restores user RSP on that path), so flagged threads' syscalls all land where they already work.
Native seL4 threads (orch, sotShell, procd, …) are **not** flagged and keep the full seL4
fastpath. This eliminates the collision at the source — no fragile userspace recovery.

This reuses existing kernel machinery: the `seL4_TCBFlag` bitfield (`tcb.tcbFlags`, today only
`fpuDisabled`) and the existing `seL4_TCB_SetFlags` invocation.

## Components

### C1 · Kernel patch `patches/kernel/0002-x86_64-linux-abi-syscall-route.patch`
`external/kernel` is gitignored → ships as a tracked patch applied by `bootstrap.sh` (same
mechanism as ADR-005 `0001-*` and `patches/bearssl/`).
- **`libsel4/include/sel4/constants.h`**: add `seL4_TCBFlag_linuxABI = 0x2` to the `seL4_TCBFlag`
  enum AND to `seL4_TCBFlag_MASK` (UNconditionally — `invokeSetFlags` does
  `flags |= set & seL4_TCBFlag_MASK`, so a bit absent from MASK is silently dropped).
- **`src/arch/x86/c_traps.c`** (`c_handle_syscall`): after the `FaultIP`/`NextIP` setup and
  before the `CONFIG_FASTPATH` `SysCall`/`SysReplyRecv` checks, add:
  ```c
  if (NODE_STATE(ksCurThread)->tcbFlags & seL4_TCBFlag_linuxABI) {
      handleUnknownSyscall(syscall);
      restore_user_context();
      UNREACHABLE();
  }
  ```
  (Mirrors `slowpath`'s `handleUnknownSyscall(...); restore_user_context();` tail. Placed so
  FaultIP is already correct for the UnknownSyscall fault delivery.)

### C2 · LUCAS flags every sotbox TCB
In the client-TCB creation path (`src/lucas/client_setup.c`, after the TCB is configured and
BEFORE the client is resumed), call
`seL4_TCB_SetFlags(client_tcb, /*clear*/0, /*set*/seL4_TCBFlag_linuxABI)`. Apply to **every**
TCB LUCAS creates for a Linux client — the main sotbox TCB AND each `clone`/pthread child TCB
(`src/lucas/threading.c`) — since any of them can issue a colliding syscall.

### C3 · Rehydrate the interactive plumbing (from `interactive-honey-shell`)
Bring over (cherry-pick / re-apply) the WIP pieces, MINUS the now-obsolete CapFault reinterpret:
- `read(fd0)` → UART poll-or-PARK with a reusable per-sotbox reply cslot (handlers_fs.c).
- console resume in the orch idle pump (handlers_fs.c + orch/fault_loop.c).
- `console_interactive` per-write serial flush (handlers_fs.c) — prompt has no trailing `\n`.
- `bbsh` launcher: orch shell-window handler (spawns `busybox sh -i` Tier-2, runs the fault
  loop, replies AFTER exit) + sotShell `bbsh` builtin (blocking Call).
- job-control: `TIOCGPGRP` returns the same value as `getpgrp()` (handlers_proc.c) — without
  this, ash's `setjobctl` spins `while(tcgetpgrp(tty)!=getpgrp()) killpg(SIGTTIN)`.
- poll fd0 readability: `iomux_fd_ready` reports stdin readable when the UART has a byte.
- **DROP** the `LUCAS_FAULT_CAP`→syscall reinterpret in fault_loop.c (the kernel fix obsoletes
  it; keeping it would mask real cap faults).

### C4 · poll(timeout<0) blocking semantics
Once `poll(-1)` traps cleanly to UnknownSyscall, the current `iomux_poll_scan` returns
immediately (ignores timeout) → 0 when nothing is ready → busybox busy-loops. For a clean
interactive shell, **park** a blocking poll (timeout < 0) whose only fd of interest is stdin
until the UART has a byte, then wake it (reuse the console park/resume + the orch idle pump),
instead of spin-returning 0. Scope: only the blocking-on-stdin case needs parking for v1;
poll with a finite timeout or non-stdin fds keeps the current immediate-scan behaviour.

## Error handling / edge cases

- A flagged thread that genuinely needs a seL4 syscall: never happens — LUCAS children are
  sandboxed Linux processes that never legitimately invoke seL4 caps. Forcing UnknownSyscall is
  strictly correct for them.
- Flag must be set before the client's first instruction (client_setup, pre-resume).
- pthread children inherit nothing automatically — each `clone`-created TCB must be flagged.
- poll-park must not starve orch (mirror the console read-park: park + idle-pump wake).
- The kernel patch must re-apply cleanly across `external/kernel` rebuilds (bootstrap step).

## Testing / gates

- **Kernel build:** patch applies; kernel + image rebuild clean.
- **Collision gone (primary):** a Linux `poll(timeout=-1)` (busybox interactive, or a tiny
  fixture) traces as an UnknownSyscall dispatch, NOT `Invocation of invalid cap` / CapFault.
- **Interactive session (end-to-end):** boot with `bbsh` first in the demo (throwaway) + inject
  `id\nwhoami\ncat /etc/passwd\ncat /tmp/honey-aws-creds\necho X > /tmp/p\nexit\n` via QEMU
  `-serial stdio`; assert (LC_ALL=C grep -a, presence-only — busybox echoes input): prompt,
  `uid=`, honey `/etc/passwd` + `/tmp/honey-aws-creds`, the mirror-drop `Permission denied`, and
  a clean return to sotShell after `exit`.
- **Regression-delta vs v0.81.0** (the kernel gate now routes EVERY Linux child's syscalls
  through UnknownSyscall): true-baseline rebuild + autonomous-demo boot — churn 250/250,
  fork-bomb frozen, validate, hello-dyn/hello-ssl, wayland must all still fire; no new faults.
- **Operator constraints:** NEVER pkill operator QEMU (`ps -C qemu-system-x86_64`); judge by
  regression-delta; `LC_ALL=C grep -a`; `rm build/images/sotfs.img && just build` for binstore;
  one boot/verify/commit at a time; prebuilt `*.bin` with `git add -f`.

## Risks (for the 5-critic adversarial review)

1. **The kernel gate touches EVERY syscall of EVERY Linux child** (all forced to
   UnknownSyscall). The rdx≥0 ones already trapped there, so it should be behaviour-neutral —
   but this is the highest-blast-radius change; the regression-delta gate is the safeguard.
2. **Gate placement / FaultIP correctness** in `c_handle_syscall` (must set FaultIP before the
   UnknownSyscall delivery, like `slowpath`).
3. **`seL4_TCBFlag_MASK`** must include the new bit (else `invokeSetFlags` drops it silently).
4. **Every TCB flagged** — main + pthread/clone children (timing: before resume).
5. **poll-park** correctness (no starve, wakes on UART input, doesn't break finite-timeout poll
   or non-stdin poll).
6. **Kernel patch durability** across the podman/external-kernel rebuild (bootstrap apply +
   verify the flag bit is in the built libsel4 headers + the kernel image).
7. **In-sandbox verification reach** — the post-demo interactive window isn't reached in the
   QEMU timeout; use the throwaway-`bbsh`-first + serial-injection harness (per
   [[project_interactive_shell]]).

## Deliverable

One super-PR `v0.82.0-linux-abi-shell` off main = v0.81.0. Memory: update
`project_interactive_shell` (shell COMPLETE; the kernel ADR-006 ABI fix) +
`project_v1_0_manifesto` (Fase-7 interactive shell done; the seL4/Linux syscall-ABI collision
resolved at the kernel). Roadmap: Fase-0 ~85%, Fase-7 ~55→~70%, north-star advanced (a real
interactive honey shell an attacker can poke).
