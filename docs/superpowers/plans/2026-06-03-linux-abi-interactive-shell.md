# Linux-ABI Interactive Shell — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development.
> Spec: `docs/superpowers/specs/2026-06-03-linux-abi-interactive-shell-design.md`.
> Parent: main = v0.81.0-arena-cslot-reclaim. Branch: `linux-abi-shell`. Rehydrates WIP from
> branch `interactive-honey-shell`. One super-PR → `v0.82.0-linux-abi-shell`.

**Goal:** A fully working interactive `busybox sh -i` honey shell under LUCAS, by fixing the
seL4/Linux syscall-ABI collision at the kernel (a per-TCB "Linux-ABI" flag that routes a
flagged thread's syscalls unconditionally to UnknownSyscall) and completing the interactive
session (prompt → typed input → honey → clean exit).

**Architecture:** Kernel patch ADR-006 adds `seL4_TCBFlag_linuxABI`; `c_handle_syscall` routes
flagged threads to `handleUnknownSyscall` (bypassing the seL4 fastpath/dispatch), where LUCAS +
the ADR-005 RSP-save already work — eliminating the `poll(-1)` (rdx=-1==seL4_SysCall) collision
at the source. LUCAS sets the flag on every sotbox TCB. The interactive plumbing (read-park,
console flush, bbsh, job-control) is rehydrated from `interactive-honey-shell`, minus the
now-obsolete CapFault reinterpret. A blocking poll(-1) on stdin parks instead of spinning.

**Tech stack:** seL4 x86_64 kernel (`external/kernel`, patched via `patches/kernel/`), the
`seL4_TCBFlag`/`seL4_TCB_SetFlags` machinery, LUCAS fault loop + iomux + console park.

---

## File structure

- `external/kernel/libsel4/include/sel4/constants.h` — add `seL4_TCBFlag_linuxABI` + MASK (live edit).
- `external/kernel/src/arch/x86/c_traps.c` — `c_handle_syscall` Linux-ABI gate (live edit).
- `patches/kernel/0002-x86_64-linux-abi-syscall-route.patch` — tracked record of the kernel edit.
- `bootstrap.sh` — add a `patches/kernel/*.patch` apply loop (mirror the bearssl loop).
- `src/lucas/client_setup.c` — `seL4_TCB_SetFlags` on the main sotbox TCB.
- `src/lucas/threading.c` — `seL4_TCB_SetFlags` on each clone/pthread child TCB.
- `src/lucas/{handlers_fs.c,handlers_proc.c,iomux.c,state.h}`, `src/orch/{main.c,fault_loop.c}`,
  `src/sotshell/main.c` — rehydrated interactive plumbing (from `interactive-honey-shell`).
- `tools/bbsh-gate.sh` — end-to-end interactive gate.

> NOTE: `external/kernel` is gitignored (its own git clone, with ADR-005 0001 already applied).
> Edit it live for the build; capture the diff as `patches/kernel/0002-*.patch` (the tracked
> artifact that ships in the PR). `git -C external/kernel diff` generates the patch.

---

### Task 1: Kernel ADR-006 — the Linux-ABI syscall route

**Files:** `external/kernel/libsel4/include/sel4/constants.h`,
`external/kernel/src/arch/x86/c_traps.c`, `patches/kernel/0002-*.patch`, `bootstrap.sh`.

- [ ] **Step 1: Add the flag bit.** In `external/kernel/libsel4/include/sel4/constants.h`, the
  `seL4_TCBFlag` enum (currently `NoFlag=0x0`, `fpuDisabled=0x1`, then `MASK`):
```c
    seL4_TCBFlag_NoFlag = 0x0,
    seL4_TCBFlag_fpuDisabled = 0x1,
    seL4_TCBFlag_linuxABI = 0x2,   /* sotOs ADR-006: route ALL of this thread's syscalls to
                                    * UnknownSyscall (Linux-ABI sandbox; avoids the rdx==seL4-
                                    * selector collision, e.g. poll(timeout=-1) → rdx=-1). */

    SEL4_FORCE_LONG_ENUM(seL4_TCBFlag),
    seL4_TCBFlag_MASK = seL4_TCBFlag_NoFlag
#ifdef CONFIG_HAVE_FPU
                        | seL4_TCBFlag_fpuDisabled
#endif
                        | seL4_TCBFlag_linuxABI
```
  The `| seL4_TCBFlag_linuxABI` on MASK is REQUIRED — `invokeSetFlags` does
  `flags |= set & seL4_TCBFlag_MASK`, so a bit absent from MASK is silently dropped.

- [ ] **Step 2: The gate.** In `external/kernel/src/arch/x86/c_traps.c`, `c_handle_syscall`,
  AFTER the `FaultIP`/`NextIP` setup block (the `if (config_set(CONFIG_SYSENTER)) … else …`
  that sets FaultIP) and BEFORE the `#ifdef CONFIG_FASTPATH` `if (syscall == SysCall)` block:
```c
    /* sotOs ADR-006 · Linux-ABI sandbox: a flagged thread NEVER makes seL4 syscalls;
     * route every syscall to UnknownSyscall (where LUCAS dispatches it and ADR-005
     * restores user RSP), bypassing the fastpath + seL4-syscall dispatch. This stops a
     * Linux syscall whose rdx lands in seL4's selector range (poll(timeout=-1) → rdx=-1
     * == SysCall) from being mis-executed as a cap invocation. */
    if (NODE_STATE(ksCurThread)->tcbFlags & seL4_TCBFlag_linuxABI) {
        handleUnknownSyscall(syscall);
        restore_user_context();
        UNREACHABLE();
    }
```
  (Mirrors `slowpath`'s `handleUnknownSyscall(...); restore_user_context();` tail.) The
  ADR-005 RSP-save (`x64KS_user_rsp_save`, read in `handleUnknownSyscall`) covers this path:
  it is written in `handle_fastsyscall` (traps.S), and only the LSTAR path
  (`handle_fastsyscall`) is wired (`IA32_LSTAR_MSR` in `64/kernel/vspace.c`) — `handle_syscall`
  is unreachable in this config (5-critic verified). The gate runs after `NODE_LOCK_SYS` is held
  and is a plain `tcbFlags` read (flag set once pre-resume, never mutated) — no lock/race issue.

- [ ] **Step 3: Capture the patch.** From the repo root:
  `git -C external/kernel diff > patches/kernel/0002-x86_64-linux-abi-syscall-route.patch`
  Verify it contains both hunks (constants.h + c_traps.c) and no unrelated changes.

- [ ] **Step 4: Make it reproducible.** In `bootstrap.sh`, after the bearssl patch loop
  (line ~95-100), add a kernel-patch loop (idempotent via `--forward`):
```bash
    for p in "$SCRIPT_DIR"/patches/kernel/*.patch; do
        [ -e "$p" ] || continue
        log "Applying kernel patch $(basename "$p")..."
        ( cd "$EXT_DIR/kernel" && patch -p1 --forward --silent < "$p" ) || true
    done
```
  (`|| true` + `--forward`: a patch already baked into the clone is skipped, not fatal.)

- [ ] **Step 5: Build the kernel + image.** `ps -C qemu-system-x86_64 --no-headers` first
  (BLOCKED if operator QEMU holds the `sotfs.img` lock). Then `rm build/images/sotfs.img && just
  build`. Expected: kernel + image rebuild clean (the new enum value + the gate compile).

- [ ] **Step 6: Commit.** `git add patches/kernel/0002-*.patch bootstrap.sh` (NOT external/) +
  `git commit -m "feat(kernel-adr006): seL4_TCBFlag_linuxABI routes Linux threads to UnknownSyscall"`.

---

### Task 2: LUCAS flags every sotbox TCB

**Files:** `src/lucas/client_setup.c`, `src/lucas/threading.c`.

- [ ] **Step 1: Flag the main TCB.** In `src/lucas/client_setup.c`, AFTER `seL4_TCB_Configure`
  (line ~157) succeeds and BEFORE `lucas_client_resume`/the initial WriteRegisters, add:
```c
    /* ADR-006 · mark this as a Linux-ABI thread so the kernel routes ALL its
     * syscalls to UnknownSyscall (LUCAS dispatches; avoids the seL4 syscall-selector
     * collision on e.g. poll(timeout=-1)). clear=0, set=linuxABI. */
    err = seL4_TCB_SetFlags(st->client_tcb, 0, seL4_TCBFlag_linuxABI);
    if (err) printf("[lucas] SetFlags(linuxABI) failed (err=%d) on main tcb\n", err);
```
  `seL4_TCB_SetFlags(tcb, clear, set)` is declared in the generated `sel4_client.h` (already
  available); `seL4_TCBFlag_linuxABI` comes from the patched `constants.h`.

- [ ] **Step 2: Flag clone/pthread child TCBs.** In `src/lucas/threading.c`, where a child
  thread TCB is created/configured for `clone` (find the `seL4_TCB_Configure`/`seL4_TCB_Resume`
  of the new thread), add the SAME `seL4_TCB_SetFlags(child_tcb, 0, seL4_TCBFlag_linuxABI)`
  before the child is resumed. (Each thread can issue a colliding syscall independently.)
  > Use the ACTUAL child-TCB cap variable name found in threading.c.

- [ ] **Step 3: Build.** (`ps -C` guard.) `just build`. Expected: clean.

- [ ] **Step 4: Commit.** `feat(shell): flag LUCAS sotbox + pthread TCBs as Linux-ABI`.

---

### Task 3: Verify the collision is gone (CONTROLLER-run)

- [ ] **Step 1 (CONTROLLER):** `ps -C qemu-system-x86_64 --no-headers` (BLOCKED if operator
  QEMU). The fastest probe: the autonomous demo already runs Linux binaries that issue
  `poll`/`ppoll` (the dynamic linker, wayland). Boot `just run` (or a 120s direct QEMU,
  `< /dev/null`, explicit log). Assert with `LC_ALL=C grep -a`:
  - NO `Invocation of invalid cap` / `[lucas] FAULT CapFault` regressions vs the v0.81.0
    baseline (a flagged thread can no longer trigger the cap-invocation path);
  - the demo still progresses (hello-dyn OK, wayland markers) — i.e. forcing UnknownSyscall did
    not break the working syscalls.
  Judge by regression-delta, not exit 0. (The definitive poll(-1) proof comes in Task 6 with
  busybox interactive; this is the early smoke that the kernel gate is live + non-breaking.)

---

### Task 4: Rehydrate the interactive plumbing (from `interactive-honey-shell`)

**Files:** `src/lucas/handlers_fs.c`, `src/lucas/state.h`, `src/lucas/handlers_proc.c`,
`src/lucas/iomux.c`, `src/orch/fault_loop.c`, `src/orch/main.c`, `src/sotshell/main.c`.

- [ ] **Step 1: Bring the self-contained shell pieces.** These files' shell changes do NOT
  exist on `main` (only the arena fix shipped). Apply the branch's versions of the
  self-contained pieces — **including `include/orch/proto.h`** (the `ORCH_OP_BBSH 38` define
  that `orch/main.c` references; omitting it breaks the build — 5-critic blocker):
```bash
git checkout interactive-honey-shell -- include/orch/proto.h
git checkout interactive-honey-shell -- src/orch/main.c src/sotshell/main.c
git checkout interactive-honey-shell -- src/lucas/handlers_proc.c src/lucas/iomux.c
```
  (`proto.h` = `ORCH_OP_BBSH 38`; `orch/main.c` = the `bbsh` shell-window handler;
  `sotshell/main.c` = the `cmd_bbsh` builtin; `handlers_proc.c` = the `TIOCGPGRP`==`getpgrp`
  job-control fix; `iomux.c` = poll fd0 readability.) Verify proto.h gained ONLY the
  `ORCH_OP_BBSH` define (no other op renumbering) with `git diff main -- include/orch/proto.h`.

- [ ] **Step 2: state.h console fields.** Add to the sotbox state struct (from the branch):
  `console_buf_vaddr`, `console_interactive`, `console_reply_cslot`, and the
  `SOTBOX_STATE_WAITING_FOR_CONSOLE = 10` enum value. Take them from
  `git show interactive-honey-shell:src/lucas/state.h` (the lines added there).

- [ ] **Step 3: handlers_fs.c — read-park + console helpers + flush.** Bring from the branch:
  `lucas_console_getbyte`, `lucas_console_data_ready`, `lucas_console_read_or_park` (the reusable
  per-sotbox reply-cslot version), `lucas_console_resume_parked`, the `read(fd0)` STDIO routing,
  and the `console_interactive` per-write `serial_putc` flush in `write_serial`. Easiest:
  `git checkout interactive-honey-shell -- src/lucas/handlers_fs.c` then DELETE the two leftover
  `[console-dbg]` printf lines if present (they were removed on the branch; verify none remain).

- [ ] **Step 4: orch/fault_loop.c — ONLY the console resume call, NOT the reinterpret.**
  `git diff main interactive-honey-shell -- src/lucas/fault_loop.c` shows TWO additions:
  (a) `lucas_console_resume_parked()` in the `badge==0` idle branch (+ its extern decl), and
  (b) the `LUCAS_FAULT_CAP`→syscall reinterpret block. **Apply ONLY (a); DO NOT bring (b)** — the
  ADR-006 kernel fix obsoletes the reinterpret, and keeping it would mask genuine cap faults.
  Hand-apply: add the `extern void lucas_console_resume_parked(void);` decl and the
  `lucas_console_resume_parked();` call before `seL4_Yield()` in the idle branch (mirror the
  spec C3). Leave the non-syscall CapFault path exactly as `main` has it.

- [ ] **Step 5: Build.** (`ps -C` guard.) `just build`. Expected: clean. Confirm
  `git diff main -- src/lucas/fault_loop.c` shows the resume call but NO CapFault reinterpret.

- [ ] **Step 6: Commit.** `feat(shell): rehydrate interactive plumbing (read-park, console flush, bbsh, job-control) sans CapFault reinterpret`.

---

### Task 5: poll(timeout<0) blocking park on stdin

**Files:** `src/lucas/state.h`, `src/lucas/handlers_proc.c` (`lucas_sys_poll`), `src/lucas/iomux.c`,
`src/lucas/handlers_fs.c` (the resume).

- [ ] **Step 0: state.h fields for poll-park (5-critic blocker — these don't exist yet).** Add
  to the interactive-console field cluster in the sotbox state struct (alongside the rehydrated
  `console_buf_vaddr`/`console_interactive`/`console_reply_cslot`):
```c
    uint8_t  console_wait_kind;       /* 0 = read-park (1 byte), 1 = poll-park (revents+count) */
    uint64_t console_poll_fds_vaddr;  /* poll-park: client pollfds array vaddr */
    uint32_t console_poll_nfds;       /* poll-park: nfds */
```
  Define the discriminator values (e.g. `#define LUCAS_CONSOLE_WAIT_READ 0` /
  `LUCAS_CONSOLE_WAIT_POLL 1`). The read-park path sets `console_wait_kind = READ`; the
  poll-park path sets `POLL`. Both reuse `console_reply_cslot` + `SOTBOX_STATE_WAITING_FOR_CONSOLE`.

- [ ] **Step 1: Park a blocking stdin poll.** `lucas_sys_poll` currently calls
  `iomux_poll_scan` and ignores `timeout`. busybox's interactive `poll(stdin, -1)` then returns
  0 immediately → busy-loop. Make `lucas_sys_poll`: run `iomux_poll_scan` first; if it returns
  > 0, return it (something ready). If it returns 0 AND `timeout < 0` (infinite) AND the only
  polled fd with `POLLIN` is a STDIO fd, **park** (reuse the console park: alloc/reuse
  `console_reply_cslot`, SaveCaller, set `SOTBOX_STATE_WAITING_FOR_CONSOLE`, stash the pollfds
  vaddr+nfds, return `LUCAS_WAIT4_DEFERRED`). The existing `lucas_console_resume_parked` idle
  pump already polls the UART; extend it so a poll-parked box, on UART data, re-runs
  `iomux_poll_scan` (writing `revents`) and wakes with the ready-count in RAX (same
  Read/WriteRegisters epilogue). For non-negative timeout or non-stdin polls, keep the current
  immediate-scan behaviour (YAGNI — busybox interactive only needs the stdin-blocking case).
  > Implementer: factor the wake so BOTH a parked `read(fd0)` and a parked `poll(stdin,-1)`
  > resume from the same idle-pump UART check; distinguish them by a small `console_wait_kind`
  > (read vs poll) on the sotbox so resume delivers the right thing (1 byte vs poll revents+count).

- [ ] **Step 2: Build.** (`ps -C` guard.) `just build`. Expected: clean.

- [ ] **Step 3: Commit.** `feat(shell): block poll(stdin,-1) via the console park (no busy-spin)`.

---

### Task 6: End-to-end interactive gate (CONTROLLER-run)

**Files:** `tools/bbsh-gate.sh`.

- [ ] **Step 1: Gate script.** `tools/bbsh-gate.sh`:
  - Operator-QEMU guard FIRST: `if ps -C qemu-system-x86_64 --no-headers >/dev/null; then echo
    '[bbsh-gate] BLOCKED: operator QEMU live'; exit 1; fi` (NO pkill).
  - The post-demo interactive window isn't reachable in the QEMU timeout, so verify via the
    THROWAWAY route: temporarily insert `"bbsh",` as the FIRST entry of `demo_commands[]` in
    `src/sotshell/main.c`, `rm build/images/sotfs.img && just build`, then boot with QEMU
    `-serial stdio`, the input stream feeding (after ~25s): `id\nwhoami\ncat /etc/passwd\ncat
    /tmp/honey-aws-creds\necho CORRUPTED > /tmp/probe\nexit\n`, capturing to
    `/tmp/sotos-bbsh-gate.log`. (See [[project_interactive_shell]] for the harness.) Use plain
    **`-serial stdio`** (NOT the justfile `run` target's `mon:stdio` — the monitor mux interferes
    with injected stdin; 5-critic note). The throwaway `"bbsh",` line is a LOCAL uncommitted edit
    to `src/sotshell/main.c` — NOT part of the gate script; `git checkout src/sotshell/main.c`
    reverts it before any commit.
  - Assert (`LC_ALL=C grep -a`, presence-only — busybox echoes input): the busybox prompt
    appears; `uid=` (id); honey from `/etc/passwd` AND `/tmp/honey-aws-creds`; the mirror-drop
    `Permission denied`/`[mirror]` on the write; `[orch] bbsh: fault loop returned · busybox
    exited` after `exit`; and crucially NO `Invocation of invalid cap` / CapFault / `cspace
    exhausted` during the session.
  - The throwaway `"bbsh",` line MUST be reverted before shipping (`git checkout`).

- [ ] **Step 2 (CONTROLLER):** run it. Failure triage: `Invocation of invalid cap` still →
  the TCB flag isn't set (Task 2) or the gate isn't hit (Task 1 placement); busybox spins →
  poll-park (Task 5); no prompt → console flush / isatty.

- [ ] **Step 3:** Commit `tools/bbsh-gate.sh` (the throwaway demo edit stays reverted/uncommitted).

---

### Task 7: Regression-delta vs v0.81.0 (CONTROLLER-run)

- [ ] **Step 1 (CONTROLLER):** The ADR-006 gate routes EVERY Linux child's syscalls through
  UnknownSyscall — confirm no regression. With the throwaway `bbsh` line reverted, boot the
  autonomous demo (`< /dev/null`, ~205s, explicit log). Assert the same markers as the v0.81.0
  baseline: churn 250/250 survived, fork-bomb frozen, validate, hello-dyn OK, wayland; and
  `cspace exhausted` count not worse than baseline (~35). If a true baseline is needed, rebuild
  main (v0.81.0) and compare counts (per the v0.81.0 ship process). Judge by delta, not exit 0.

---

### Task 8: Super-PR + tag + memory

- [ ] Push `linux-abi-shell`; PR → main; squash-merge; tag `v0.82.0-linux-abi-shell`.
- [ ] Memory: update `project_interactive_shell` (shell COMPLETE; ADR-006 kernel fix resolved
  the seL4/Linux syscall-ABI collision; the WIP branch is now merged) + `project_v1_0_manifesto`
  (Fase-7 interactive honey shell done; roadmap Fase-7 ↑). Update `MEMORY.md`. Note the kernel
  patch lives in `patches/kernel/0002-*` (external/kernel gitignored).

---

## Risks (the 5-critic reviews this plan before execution)

1. **Highest blast radius:** the ADR-006 gate routes EVERY flagged thread's EVERY syscall to
   UnknownSyscall. rdx≥0 syscalls already trapped there, so it should be behaviour-neutral —
   Task 7 regression-delta is the safeguard; if churn/validate/dynamic-linker regress, the gate
   placement or an unflagged-vs-flagged assumption is wrong. **VERIFIED (5-critic): the guest
   never executes a real seL4 syscall** — all seL4 IPC (incl. the Wayland `seL4_Call` at
   `handlers_net.c:849` and the futex `seL4_Send`) runs in the ORCH thread via
   `orch_fault_loop → lucas_handle_one_fault → lucas_dispatch_call` while the guest is blocked in
   its fault. orch is native + UNflagged, so flagging the guest does not touch those. The
   guest-only-Linux-syscalls assumption holds → no Wayland/futex breakage from the flag.
2. **Gate placement** — must be after the FaultIP/NextIP setup (so the UnknownSyscall fault
   carries the right FaultIP) and before the FASTPATH check. Wrong order → wrong FaultIP or the
   fastpath still catches SysCall.
3. **MASK** — `seL4_TCBFlag_linuxABI` MUST be in `seL4_TCBFlag_MASK` or `invokeSetFlags` drops it.
4. **Every TCB flagged before resume** — main + each clone/pthread child; missing one → that
   thread still collides.
5. **poll-park** — must not starve orch, must wake on UART input, must NOT change finite-timeout
   or non-stdin poll behaviour; the read-park and poll-park share the idle-pump wake (distinguish
   by `console_wait_kind`).
6. **Do NOT bring the CapFault reinterpret** (Task 4 Step 4) — the kernel fix obsoletes it and it
   would mask real cap faults.
7. **Kernel patch durability** — `patches/kernel/0002-*` is the tracked artifact (external/kernel
   gitignored); the bootstrap loop applies it idempotently. The PR ships the patch, not the
   kernel tree.
8. **In-sandbox verification** — the interactive window needs the throwaway-`bbsh`-first +
   serial-injection harness; revert the throwaway before shipping.
