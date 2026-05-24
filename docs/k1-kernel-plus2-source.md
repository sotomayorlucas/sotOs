# K1 · Locate kernel `+2` source in seL4 iretq path

**Date:** 2026-05-24
**Branch:** `worktree-agent-a4fc9e35ec887aca0` (off `main` @ `d6aaaa9`)
**Build:** `just build` clean. Smoke `bash scripts/smoke-l1-l8.sh` → 46/46 PASS.
**Classification:** **Investigation memo · root cause NOT YET PINPOINTED by static analysis. Next step is mechanical (additional in-kernel printfs).**

Companion to: `docs/python-entry2-mystery-kernel-trace-v2.md` (PR #49).
Empirical baseline established there: `irqstack[1] = LUCAS-written RIP + 2`
immediately before the `iretq` asm. **The +2 is in `NextIP` before iretq
runs · CPU is innocent.** This memo traces every kernel write that can
land on `NextIP` / `FaultIP` of the dest TCB between LUCAS's
`seL4_TCB_WriteRegisters` invocation and Python's resume, ranks the
suspects, and recommends the next diagnostic step.

---

## 1 · Reference path · LUCAS reply → Python iretq

### 1.1 LUCAS user-side sequence (`src/lucas/fault_loop.c:104-236`)

For an UnknownSyscall fault:

```c
seL4_TCB_ReadRegisters(client_tcb, false, 0, 20, &regs);
/* ... dispatch syscall, possibly set regs.rip = popped_rip ... */
regs.rcx = regs.rip;          /* mirror for sysret-style resume */
regs.r11 = regs.rflags;
seL4_TCB_WriteRegisters(client_tcb, /*resume=*/false, 0, 18, &regs);
seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
```

Two separate syscalls from LUCAS: `WriteRegisters` then `Reply`. Both
take the slowpath (`fastpath_reply_recv` bails on non-null `tcbFault`
of the caller at `fastpath.c:343`).

### 1.2 Kernel-side ordering

For each line below `kSrc:line` references `external/kernel/`.

#### A · LUCAS's WriteRegisters syscall

| Step | Source | Effect on Python (dest) |
|------|--------|-------------------------|
| `handle_fastsyscall` entry | `src/arch/x86/64/traps.S:596-632` | none (LUCAS context save only) |
| `c_handle_syscall` | `src/arch/x86/c_traps.c:142-182` | none (only mutates LUCAS: `FaultIP = NextIP-2` line 164) |
| `slowpath(SysSend)` → `handleSyscall` → `decodeInvocation` → `decodeWriteRegisters` | `src/object/tcb.c:1043-1078` | `setThreadState(NODE_STATE(ksCurThread)=LUCAS, ThreadState_Restart)` line 1074 → still none for Python |
| `invokeTCB_WriteRegisters` loop | `src/object/tcb.c:2033-2038` | **`FaultIP := popped_rip`** (frameRegisters[0]) |
| `setNextPC(getRestartPC(dest))` | `src/object/tcb.c:2047-2048` + `src/arch/x86/machine/hardware.c:30-38` | **`NextIP := FaultIP = popped_rip`** |
| `Arch_postModifyRegisters → Mode_postModifyRegisters` | `src/arch/x86/64/kernel/thread.c:65-73` | `Error := 0` (forces iretq path) · NextIP/FaultIP untouched |
| `resumeTarget=false` so `restart()` is **not** called | `src/object/tcb.c:2052-2054` | none |
| `schedule(); activateThread()` (in `handleSyscall`) | `src/api/syscall.c:651-652` | ksCurThread is still LUCAS · LUCAS state = `Restart` (set line 1074) → `activateThread()` runs the `Restart` arm for LUCAS only |
| `restore_user_context()` returns LUCAS to user-mode | `src/arch/x86/64/c_traps.c:213-496` | reads LUCAS NextIP, not Python |

**At this point Python's `FaultIP == NextIP == popped_rip` and Python
is still `BlockedOnReply` with `tcbFault.type = UnknownSyscall`.**

#### B · LUCAS's Reply syscall

| Step | Source | Effect on Python |
|------|--------|-----------------------------------|
| `c_handle_syscall` | `src/arch/x86/c_traps.c:142-182` | LUCAS only |
| `slowpath(SysReply)` → `handleSyscall` → `handleReply()` | `src/api/syscall.c:405-438` | extracts `caller = TCB(replyCap.tcb) = Python` |
| `doReplyTransfer(LUCAS, Python, slot, grant)` | `src/kernel/thread.c:131-200` | `fault_type = UnknownSyscall` (line 157) → goes to `else` branch (line 168) |
| `handleFaultReply(Python, LUCAS)` | `src/api/faults.c:114-189` | switch case `seL4_Fault_UnknownSyscall`: `copyMRsFaultReply(LUCAS, Python, MessageID_Syscall, MIN(length=0, 18))` → **inner loop runs 0 times** because length=0 (the `seL4_MessageInfo_new(0,0,0,0)` literal) → returns `(label == 0)` = **true** |
| Back in `doReplyTransfer` | `src/kernel/thread.c:174-178` | `Python.tcbFault = NullFault; setThreadState(Python, ThreadState_Restart); possibleSwitchTo(Python)` (enqueues Python) |
| Return to `handleSyscall` | `src/api/syscall.c:651-652` | `schedule()` may select Python → ksCurThread = Python · `activateThread()` for Python in `ThreadState_Restart` arm: |
| `activateThread` Restart arm | `src/kernel/thread.c:54-61` | `pc = getRestartPC(Python) = Python.FaultIP; setNextPC(Python, pc);` → re-applies `NextIP := FaultIP` (no value change · already equal) |
| `restore_user_context()` for Python | `src/arch/x86/64/c_traps.c:213-496` | `irqstack[1] = getRegister(Python, NextIP)` line 410 → `[k:iretq]` print fires here when Python text in range · `iretq` asm executes line 484 |

**By static analysis, `irqstack[1]` should equal `popped_rip`.
Empirically it equals `popped_rip + 2`. The +2 is unaccounted for.**

---

## 2 · Suspect catalogue · each location that *could* introduce a +2

Exhaustive grep of `setRegister(_, NextIP, _)` / `setRegister(_, FaultIP, _)`
/ `setNextPC` / `setFaultIP` across the kernel's reachable C source on
the path described above:

| Site | File:line | Action | Affects Python? | Verdict |
|------|-----------|--------|-----------------|---------|
| Syscall entry FaultIP fixup | `src/arch/x86/c_traps.c:164` | `FaultIP = NextIP - 2` | Only modifies `ksCurThread`. Between WriteRegisters and Reply, ksCurThread = LUCAS. After Reply when ksCurThread switches to Python, this code is not re-entered (Python is not entering via syscall trap, it's resuming from a prior fault). | NOT the source |
| `c_handle_syscall` SYSENTER branch | `src/arch/x86/c_traps.c:160-161` | `NextIP += 2` | Gated on `config_set(CONFIG_SYSENTER)`. sotOs uses `syscall` instruction (settings.cmake / KernelSyscall=syscall, `src/arch/x86/config.cmake:103-109`). | **Compiled out** · NOT the source |
| Interrupt entry NextIP save | `src/arch/x86/64/c_traps.c:511-512` | `NextIP := irq_stack[1]; FaultIP := irq_stack[1]` (snapshot CPU-pushed RIP) | Only writes ksCurThread. Python is not ksCurThread between WriteRegisters and resume. | NOT the source |
| `setNextPC` in `invokeTCB_WriteRegisters` | `src/object/tcb.c:2048` | `NextIP := getRestartPC(dest) = FaultIP` | Writes `popped_rip` we just wrote. Value-preserving. | NOT the source · part of the model |
| `setNextPC` in `activateThread` Restart arm | `src/kernel/thread.c:58` | `NextIP := getRestartPC(cur) = FaultIP` | Value-preserving (FaultIP was set to `popped_rip` by WriteRegisters and is **not modified** between the two events under static analysis). | Innocent IF FaultIP truly is `popped_rip` at this point |
| `setNextPC` in `invokeTCB_CopyRegisters` | `src/object/tcb.c:1924` | same | not on WriteRegisters path | NOT the source |
| `setNextPC` in `fastpath_reply_recv` exception arm | `src/fastpath/fastpath.c:520` | `NextIP := getRestartPC(caller)` | Gated on `CONFIG_EXCEPTION_FASTPATH` (config default OFF · `external/kernel/config.cmake:132` `KernelExceptionFastpath DEFAULT OFF` · sotOs does not override) | **Compiled out** · NOT the source |
| `updateRestartPC` in `suspend` | `include/kernel/thread.h:212-215` + `src/kernel/thread.c:81` | `FaultIP := NextIP` | Only called if `target.tcbState == ThreadState_Running` AND someone explicitly invokes `seL4_TCB_Suspend`/equivalent. No LUCAS path between WriteRegisters and Reply does this. | NOT the source |
| `Mode_postModifyRegisters` | `src/arch/x86/64/kernel/thread.c:65-73` | `Error := 0` | Does not touch IP registers | NOT the source |
| `Mode_sanitiseRegister` | `src/arch/x86/64/machine/registerset.c:57-67` | clamps non-canonical to 0 | `popped_rip` is canonical (e.g. `0x120eff4`) · sanitise returns unchanged | NOT the source |
| `copyMRsFaultReply` | `src/api/faults.c:74-97` | writes `receiver.[FaultIP,RSP,FLAGS,RAX..R15]` from `sender`'s MRs *if* `length > 0` | LUCAS Reply has `length = 0` (`seL4_MessageInfo_new(0,0,0,0)`) → inner loop body never executes | NOT the source IF length is genuinely 0 in MR1's encoded msgInfo word |
| ADR-005 user-RSP patch | `src/api/syscall.c:251-258` + `src/arch/x86/64/c_traps.c:14-19` + `src/arch/x86/64/traps.S:597-601` | `RSP := x64KS_user_rsp_save` once per syscall entry | Only touches `RSP`, no IP registers | NOT the source |

After triage, **every static-analyzable site is ruled out**.

---

## 3 · Ranked hypotheses for what static analysis is missing

### H1 · `[k:iretq]` may be firing on a stale `irqstack` AFTER Python ran briefly (HIGH suspicion)

The trace gate prints whenever the kernel is about to iretq into the
Python-text range. But Python's text range covers many runtime addresses
beyond just `popped_rip` · for instance, the instruction one byte past
the syscall site is at `popped_rip + 2`. **What if the first `[k:iretq]`
is *not* the resume after LUCAS Reply, but the very next fault delivery
loop after Python has executed exactly the post-syscall instruction
boundary?**

Sequence:
1. LUCAS Reply → Python resumes at `popped_rip`. Trace prints
   `popped_rip`. NOT in the v2 capture window (trace is gated on
   `0x01000000..0x01300000` · the arch_prctl case has `popped_rip =
   0x120eff4` which IS in range, so the print should fire).
2. Python executes the next instruction. If that instruction is a no-op
   prefix or NX-page boundary etc., a trap occurs.
3. The trap path enters `c_handle_interrupt` / `handle_fastsyscall`,
   builds a new fault, sends it to LUCAS. While doing so,
   `c_x64_handle_interrupt` line 511 sets `Python.NextIP := irq_stack[1]`
   = the CPU-pushed RIP from the trap (which is `popped_rip + 2` if the
   trap fires at the next instruction byte).
4. LUCAS reads the fault, replies, and Python resumes again. **NOW** the
   trace prints `popped_rip + 2`.

Under H1, the `[k:iretq]` lines in v2's `/tmp/PYtrace2b.log` are NOT
the moment-of-first-resume but instead **second-and-later resume
attempts** after Python re-faulted at the bumped RIP. The actual
first-resume after LUCAS Reply may have correctly used `popped_rip`,
fired a trace too, but is buried in the log somewhere we haven't
isolated.

**Quick falsification test**: count `[k:iretq]` lines in the v2 log
versus the count of `[lucas] FAULT` lines for the same tcb. If they
match 1:1 in lockstep, H1 is correct (every iretq is preceded by a
fault delivery). If `[k:iretq]` lines significantly exceed fault lines,
something else is at play.

### H2 · WriteRegisters is racing with an in-flight fault-IPC reply (MEDIUM suspicion)

LUCAS calls `WriteRegisters; Reply` as two distinct syscalls. Between
them, technically the kernel could be preempted by an IRQ that walks the
scheduler and resumes some OTHER thread that ALSO has a pending reply
to this fault TCB (it doesn't here, but the abstraction is suspect).
More plausibly: `decodeWriteRegisters` (`src/object/tcb.c:1074`) sets
**LUCAS** (`NODE_STATE(ksCurThread)`) to `ThreadState_Restart`. On
return through `handleSyscall → schedule → activateThread`, the
activateThread restart arm runs for LUCAS and sets `NextPC := FaultIP`
where FaultIP was just set to `NextIP - 2` at line 164 of c_traps.c.
**This is for LUCAS, not Python**, so it shouldn't affect the bug ·
but it is the only `setNextPC` that runs between LUCAS's WriteRegisters
and Reply, and it operates on a TCB whose ID we should re-confirm.

If by some pointer mishap (e.g., the same TCB being viewed via two
different aliases) the LUCAS write here lands on Python, it would
explain the +2 perfectly: LUCAS's syscall_addr is exactly
LUCAS_syscall_caller + 2, and the value pattern matches.

**Quick falsification test**: in the trace, also log `cur_thread`'s
address whenever `setNextPC` is called on `dest != ksCurThread`. If a
spurious cross-TCB setNextPC ever fires, H2 is correct.

### H3 · `Mode_sanitiseRegister` quirk (LOW suspicion, but cheap to rule out)

`Mode_sanitiseRegister` for x86_64 (`src/arch/x86/64/machine/registerset.c:57-67`)
clamps non-canonical RIPs to 0. `popped_rip` values seen (`0x120eff4`,
`0x400185`) are canonical, so should pass through. But: the function
is invoked via `sanitiseRegister(frameRegisters[i], getSyscallArg(i+2),
archInfo)` and on `(reg == FaultIP || reg == NextIP)`. We only set
FaultIP in WriteRegisters (frameRegister index 0), not NextIP directly.
Sanitise on FaultIP runs once with the canonical value · no +2 path.

### H4 · CONFIG_HARDWARE_DEBUG_API or TF / single-step interaction (LOW)

`python-entry2-mystery.md` §6 ("Hypotheses still standing") flagged
`FLAGS_TF` as a candidate. PY-trace v2 observes `flags=0x246` (no TF)
on the bug-zone iretq frames. So TF is not set at iretq time.

But: `restore_user_context` at `src/arch/x86/64/c_traps.c:267-269` has a
special case "if returning from sysenter but currently single-stepping,
do a full interrupt-style return". Inverse condition · we're not on
sysenter, irrelevant. Not a candidate.

### H5 · busybox-does-not-trigger explanation (UNCERTAIN)

PY-trace v2's narrowed gate `0x01000000..0x01300000` deliberately
**excludes** busybox text (`0x00400000..0x008f6000`). So we don't have
trace evidence that busybox itself doesn't suffer the same +2. Earlier
docs (`python-entry2-mystery.md` §5.5) merely note "busybox progresses
fine through arch_prctl, ret, next syscall" · but that may simply be
that busybox's libc syscall wrappers happen to have a `0xc3` byte at
exactly `syscall_addr + 2` (the LUCAS `c3` heuristic kicks in and does
the manual stack-pop bypass), masking the kernel bug. **The bug almost
certainly affects busybox too · we just haven't observed it because
the byte-pattern triggers PY6's userspace workaround in
`src/lucas/fault_loop.c:177-189`.**

The wider gate trial (`/tmp/PYtrace2.log`) recorded 60 k iretq events
across all root userspace, dominated by orch/sotShell/busybox before
Python ever launched. If we re-narrow the gate to busybox-only AND
ensure busybox issues at least one syscall, we could test this · but
it's tangential to the K1 unit's goal.

---

## 4 · Why the v2 conclusion ("`+2` is in NextIP before iretq") is consistent with H1

PY-trace v2 read `irqstack[1] = getRegister(cur_thread, NextIP)` and
proved the value pushed to the IRET frame already had the +2. That is
the value the CPU reads. It does NOT prove WHEN the +2 was introduced
into `NextIP`; only that by the time of any captured `[k:iretq]` line,
the +2 is present.

If H1 is correct, the kernel's first iretq-after-WriteRegisters loads
the CORRECT `popped_rip` into `irqstack[1]`, the CPU executes the
post-syscall byte at `popped_rip` (which may trigger a fresh fault),
the trap handler at `c_traps.c:511` writes Python's NextIP =
CPU-pushed-RIP = `popped_rip + 2` (the instruction the CPU faulted at),
the second iretq pushes that into `irqstack[1]`, the trace fires,
prints `popped_rip + 2`. The 11 trace lines we captured are all
post-fault-recapture, not first-resume.

---

## 5 · Recommended next step (smoking-gun probe)

Add a SECOND in-kernel printf, gated on the same Python text range,
inside `invokeTCB_WriteRegisters` immediately after the
`setNextPC(dest, pc)` call at `src/object/tcb.c:2048` :

```c
#ifdef CONFIG_LUCAS_KERNEL_TRACE
    {
        word_t _wr_pc = getRegister(dest, NextIP);
        if (_wr_pc >= 0x01000000UL && _wr_pc <= 0x01300000UL) {
            printf("[k:wreg ] dest=%p new-NextIP=0x%lx (FaultIP=0x%lx)\n",
                   dest, _wr_pc, getRegister(dest, FaultIP));
        }
    }
#endif
```

And a THIRD inside `c_x64_handle_interrupt` after line 511:

```c
#ifdef CONFIG_LUCAS_KERNEL_TRACE
    if (irq_stack[1] >= 0x01000000UL && irq_stack[1] <= 0x01300000UL) {
        printf("[k:intr ] tcb=%p pushed-NextIP=0x%lx vec=%d\n",
               NODE_STATE(ksCurThread), irq_stack[1], irq);
    }
#endif
```

Re-run the v2 boot scenario. Expected outcomes:

- **If H1 is correct**: We will see `[k:wreg ]` with `popped_rip`,
  immediately followed by `[k:iretq]` also with `popped_rip` (the
  resume), then `[k:intr ]` with `popped_rip + 2` (the post-syscall
  fault), then `[k:iretq]` with `popped_rip + 2` (the second resume).
  The +2 originates in the user-mode RIP advance by the CPU when it
  executes the byte at `popped_rip` · or by the trap microcode pushing
  `next-RIP-after-fault` onto the IRET frame.

- **If something else writes NextIP between** `[k:wreg ]` **and**
  `[k:iretq]` we will see `[k:wreg ]=popped_rip` then immediately
  `[k:iretq]=popped_rip + 2` with no `[k:intr ]` in between · proving
  some unaccounted kernel C path is adding the +2. Use that to narrow
  the search further (next probe inside `activateThread` Restart arm).

This probe should be K2's first task (kernel investigation) or a small
follow-up to this K1 memo. **DO NOT** apply a `--no-magic-plus2`-style
patch yet · without the smoking-gun diff we don't know what to patch.

---

## 6 · Patch recommendation

**LUCAS-side compensation (K2) is the pragmatic path forward** for
the following reasons:

1. The kernel-side root cause is not yet known with the certainty
   needed to write a non-regressing patch. Even if H1 is right and
   the trap microcode is the +2 source, "fixing" it would require
   either kernel reverse-engineering of the iretq-then-fault loop or
   a probably-disruptive change to NextIP-reload semantics.

2. PY6's `0xc3` heuristic already demonstrates that a LUCAS-side
   "advance differently" knob works for `syscall;ret` patterns; M2's
   pthread fixture shows it fails for non-`ret` post-bytes only because
   the userspace bypass mis-treats the stack contents. A K2-style
   `--no-magic-plus2` would presumably keep `regs.rip = popped_rip`
   (for the canonical `c3` case) AND introduce a sister knob for the
   `test rax,rax` case: read `popped_rip` from a known-safe location
   (the return-address stack slot pushed by `_start_c` or the clone
   thunk · M2 documented these locations).

3. A kernel patch, even when the root cause is known, has a long
   review cycle (this kernel is shared with seL4 upstream's
   verification target). LUCAS lives in sotOs userspace and can be
   iterated cheaply.

If kernel patching is unavoidable, the most likely target (per H1) is
`c_x64_handle_interrupt` at `src/arch/x86/64/c_traps.c:511-512`:

```c
setRegister(NODE_STATE(ksCurThread), NextIP, irq_stack[1]);
setRegister(NODE_STATE(ksCurThread), FaultIP, irq_stack[1]);
```

Pushing the IRET frame's RIP into NextIP/FaultIP is correct for genuine
interrupts but possibly wrong for instruction-fault traps that fire
between two LUCAS-managed faults. **However** seL4 specifically requires
this for correct fault delivery (the userspace needs to see "where it
faulted"), so a one-line "fix" would break the fault-IPC contract. The
right fix probably requires distinguishing the two cases, which is a
non-trivial change to traps.S.

---

## 7 · Verification

- Smoke: `bash scripts/smoke-l1-l8.sh` → **46/46 PASS** (no code change in
  this unit).
- No kernel file modified · the memo is investigation-only.
- `KernelLucasTrace` default in `settings.cmake:40` remains `OFF` ·
  byte-identical kernel for production smoke.

---

## 8 · References

| Source | Lines | Role |
|--------|-------|------|
| `external/kernel/src/arch/x86/64/c_traps.c` | 213-496 | `restore_user_context` iretq path · trace site at 410-428 |
| `external/kernel/src/arch/x86/c_traps.c` | 142-182 | `c_handle_syscall` · syscall-trap FaultIP fixup at 164 |
| `external/kernel/src/object/tcb.c` | 1043-1078, 2014-2063 | `decodeWriteRegisters` + `invokeTCB_WriteRegisters` |
| `external/kernel/src/kernel/thread.c` | 38-69, 130-200 | `activateThread`, `doReplyTransfer` |
| `external/kernel/src/api/faults.c` | 74-189 | `copyMRsFaultReply`, `handleFaultReply` |
| `external/kernel/src/arch/x86/64/kernel/thread.c` | 65-73 | `Mode_postModifyRegisters` |
| `external/kernel/src/arch/x86/machine/hardware.c` | 30-38 | `getRestartPC`, `setNextPC` |
| `external/kernel/src/arch/x86/64/machine/registerset.c` | 20-67 | `frameRegisters[]`, `Mode_sanitiseRegister` |
| `external/kernel/include/arch/x86/arch/64/mode/machine/registerset.h` | 23-138 | register enum, `SYSCALL_MESSAGE` |
| `external/kernel/src/fastpath/fastpath.c` | 240-549 | fastpath bailout on `caller->tcbFault != NullFault` (line 343) |
| `external/kernel/src/api/syscall.c` | 75-95, 405-438, 645-655 | `handleInterruptEntry`, `handleReply`, post-syscall schedule+activate |
| `src/lucas/fault_loop.c` | 104-236 | LUCAS WriteRegisters + Reply choreography |
| `docs/python-entry2-mystery-kernel-trace-v2.md` | full | empirical baseline (PR #49) |
| `docs/python-entry2-mystery.md` | full | earlier read-back verification (point §6.1: WriteRegisters write lands correctly) |
| `docs/M2-bug-3-parent-rax-investigation.md` | 100-145 | parallel +2 case for pthread fixture |
| `settings.cmake` | 38-41 | `KernelLucasTrace` toggle (OFF default) |

---

## 9 · TL;DR

| Question | Answer |
|----------|--------|
| Does kernel add +2 between WriteRegisters and iretq? | **Empirically yes** (PR #49 trace) · **statically no obvious site** · most likely H1: the trace lines we captured are post-fault re-resumes, not first-resumes, and the +2 enters NextIP via `c_x64_handle_interrupt:511` when Python faults at `popped_rip+2` immediately after its first correct resume to `popped_rip`. |
| Where to patch | Postpone kernel patch until next-probe printfs (§5) confirm H1 vs alternative. K2 (LUCAS-side compensation) is the pragmatic immediate path. |
| Why busybox doesn't visibly hit it | Speculative: busybox's libc syscall wrappers have `0xc3` immediately after `syscall`, triggering LUCAS's PY6 manual-pop bypass that bypasses the buggy resume entirely. Not yet verified · would need a busybox-text-gated re-run of `KernelLucasTrace`. |
| Risk to smoke | None · this is investigation-only. Smoke 46/46 confirmed. |
